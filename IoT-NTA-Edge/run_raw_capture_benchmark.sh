#!/usr/bin/env bash
# Generate a classifier-independent, immutable five-scenario raw-window corpus.
#
# Preconditions (intentionally kept outside this script):
#   * a fresh, isolated compose project has mosquitto/timescaledb/gateway running;
#   * the host-native dashboard ingestion binary is healthy with LLM_ENABLED=false;
#   * /tmp/capture is built from iot-dashboard/cmd/capture.
#
# This driver never starts an LLM and never reads llm_classifications.  It records bounded
# packet-time ranges while producing traffic, then delegates immutable source construction to
# run_replay_capture_suite.sh, which calls cmd/capture in raw-window mode.  Its default profile is
# deliberately modest (two independent runs) but contains every CoAP intensity bucket and all
# three routed protocols.  Pass a larger N for narrower run-clustered intervals.
#
# Example:
#   NTA_LIVE_CAPTURE_DIR=data/live_captures/2026-07-10-canonical-01 \
#     ./run_raw_capture_benchmark.sh 2
set -euo pipefail

readonly WINDOW_NS=2000000000
readonly SCENARIOS=(coap_chaos mqtt_dos mqtt_malformed tcp_scan telnet_bf)

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
STACK_ROOT=${NTA_STACK_ROOT:-"$ROOT/.."}
CAPTURE_BIN=${CAPTURE_BIN:-/tmp/capture}
CAPTURE_DB=${CAPTURE_DB:-${DATABASE_URL:-postgres://postgres:password@localhost:5432/iotdb?sslmode=disable}}
DASHBOARD_URL=${NTA_DASHBOARD_URL:-http://localhost:${DASHBOARD_HOST_PORT:-8085}}
N=${1:-2}

die() { echo "raw-capture-benchmark: $*" >&2; exit 1; }
compose() { (cd "$STACK_ROOT" && docker compose "$@"); }
now_ns() { date +%s%N; }
floor_window() { local x=$1; echo $(( (10#$x / WINDOW_NS) * WINDOW_NS )); }
ceil_window() { local x=$1; echo $(( ((10#$x + WINDOW_NS - 1) / WINDOW_NS) * WINDOW_NS )); }

[[ ${NTA_LIVE_CAPTURE_DIR:-} ]] || die "set NTA_LIVE_CAPTURE_DIR to a new durable output directory"
[[ $N =~ ^[1-9][0-9]*$ ]] || die "run count must be a positive integer"
[[ -x $CAPTURE_BIN ]] || die "capture executable is not executable: $CAPTURE_BIN"
[[ -r "$ROOT/run_replay_capture_suite.sh" ]] || die "missing run_replay_capture_suite.sh"
[[ -d "$STACK_ROOT" ]] || die "stack root does not exist: $STACK_ROOT"

# The target must not exist because the freezer atomically creates it.  This guard also stops a
# mistaken benchmark from silently changing a prior canonical corpus.
if [[ ${NTA_LIVE_CAPTURE_DIR} = /* ]]; then OUT=$NTA_LIVE_CAPTURE_DIR; else OUT="$ROOT/$NTA_LIVE_CAPTURE_DIR"; fi
[[ ! -e $OUT ]] || die "refusing to alter existing capture output: $OUT"

for service in mosquitto timescaledb gateway; do
  compose ps --status running --services | grep -qx "$service" || \
    die "required isolated capture service is not running: $service"
done
curl -fsS "$DASHBOARD_URL/api/health" >/dev/null || \
  die "LLM-disabled dashboard ingestion service is not healthy at $DASHBOARD_URL"

WORK=$(mktemp -d /tmp/nta-gb-raw-capture.XXXXXX)
RANGES="$WORK/capture_ranges.tsv"
TRAFFIC="$WORK/traffic_config.md"
# Keep the small staging directory for audit/recovery rather than removing it automatically.  The
# immutable freezer copies both source files into the durable snapshot on success.
printf '%s\n' "[raw-capture] staging metadata: $WORK"

# A human-readable companion to the cryptographic run manifests written by the freezer.  Record
# only public commands/configuration; database credentials are intentionally not copied here.
{
  printf '# Raw capture traffic configuration\n\n'
  printf 'This corpus was generated with `LLM_ENABLED=false`; the dashboard only ingested traffic.\n\n'
  printf -- '- UTC started: %s\n' "$(date -u +%FT%TZ)"
  printf -- '- compose project: %s\n' "${COMPOSE_PROJECT_NAME:-default}"
  printf -- '- capture binary: %s\n' "$CAPTURE_BIN"
  printf -- '- capture binary SHA-256: %s\n' "$(sha256sum "$CAPTURE_BIN" | awk '{print $1}')"
  printf -- '- gateway image: %s\n' "$(docker image inspect --format '{{index .RepoDigests 0}}' "${COMPOSE_PROJECT_NAME:-default}-gateway" 2>/dev/null || echo local-build)"
  printf -- '- simulator image: %s\n' "$(docker image inspect --format '{{index .RepoDigests 0}}' "${COMPOSE_PROJECT_NAME:-default}-simulator" 2>/dev/null || echo local-build)"
  printf '\n## Profiles\n\n'
  printf -- '- CoAP: 20 s benign then four 20 s attacks: stealth (40 pps, 5 reflectors, 50%% decoy), low (150 pps, 8), mid (1000 pps, 20), flood (8000 pps, 50).\n'
  printf -- '- MQTT: 20 s benign MQTT, then an isolated 45 s attack (DoS at 2000 pps or malformed at 35 pps).\n'
  printf -- '- TCP: an isolated 30 s TCP scan or Telnet brute-force simulation; no benign TCP class exists.\n'
  printf -- '- Each scenario/run is separated by a quiet 4 s gap and bounded on a 2 s wall-clock grid.\n'
} > "$TRAFFIC"

stop_generators() {
  compose stop simulator simulator-mqtt-benign simulator-chaos >/dev/null 2>&1 || true
}
# A failed profile must not keep producing traffic outside its recorded range.  Gateway, broker,
# database, and the host ingestion service are intentionally left running for inspection/replay.
trap 'stop_generators' EXIT

assert_scenario_packets() {
  local from=$1 to=$2 scenario=$3 run=$4 n
  n=$(compose exec -T timescaledb psql -U postgres -d iotdb -tAc \
    "SELECT COUNT(*) FROM coap_packets WHERE timestamp_ns >= $from AND timestamp_ns < $to AND is_dropped = false" \
    2>/dev/null || true)
  [[ ${n:-0} =~ ^[1-9][0-9]*$ ]] || die "$scenario run $run produced no captured packets in [$from,$to)"
  printf '%s\n' "[raw-capture] $scenario run $run: $n packets [$from,$to)"
}

record_range() {
  local scenario=$1 run=$2 begin=$3 end=$4 from to
  from=$(floor_window "$begin")
  to=$(ceil_window "$end")
  ((to > from)) || die "invalid rounded range for $scenario run $run"
  assert_scenario_packets "$from" "$to" "$scenario" "$run"
  printf '%s %s %s %s\n' "$scenario" "$run" "$from" "$to" >> "$RANGES"
}

run_coap() {
  local run=$1 begin end
  stop_generators; sleep 4; begin=$(now_ns)
  compose up -d simulator >/dev/null
  sleep 20
  compose run --rm --no-deps simulator -mode=attack -victim-ip=gateway -reflectors=5 -rate=40 -duration=20s -amp-decoy-ratio=0.5 >/dev/null
  sleep 4
  compose run --rm --no-deps simulator -mode=attack -victim-ip=gateway -reflectors=8 -rate=150 -duration=20s >/dev/null
  sleep 4
  compose run --rm --no-deps simulator -mode=attack -victim-ip=gateway -reflectors=20 -rate=1000 -duration=20s >/dev/null
  sleep 4
  compose run --rm --no-deps simulator -mode=attack -victim-ip=gateway -reflectors=50 -rate=8000 -duration=20s >/dev/null
  compose stop simulator >/dev/null 2>&1 || true
  sleep 4; end=$(now_ns)
  record_range coap_chaos "$run" "$begin" "$end"
}

run_mqtt() {
  local kind=$1 run=$2 begin end rate
  stop_generators; sleep 4; begin=$(now_ns)
  compose --profile mqtt-benign up -d simulator-mqtt-benign >/dev/null
  sleep 20
  compose stop simulator-mqtt-benign >/dev/null 2>&1 || true
  if [[ $kind == dos ]]; then rate=2000; else rate=35; fi
  compose --profile mqtt-flood run --rm --no-deps simulator-mqtt-flood \
    -mode=mqtt-flood -mqtt-broker=tcp://mosquitto:1883 -mqtt-attack-type="$kind" \
    -mqtt-clients=5 -mqtt-rate="$rate" -mqtt-duration=45s >/dev/null
  sleep 4; end=$(now_ns)
  record_range "mqtt_$kind" "$run" "$begin" "$end"
}

run_tcp() {
  local kind=$1 run=$2 begin end service mode
  stop_generators; sleep 4; begin=$(now_ns)
  if [[ $kind == scan ]]; then
    service=simulator-tcp-scan; mode=tcp-scan
    compose --profile tcp-scan run --rm --no-deps "$service" -mode="$mode" \
      -mqtt-broker=tcp://mosquitto:1883 -scan-subnet=192.168.20 -scan-ports=23,2323 \
      -scan-rate=200 -scan-targets=254 -scan-duration=30s >/dev/null
    sleep 4; end=$(now_ns); record_range tcp_scan "$run" "$begin" "$end"
  else
    service=simulator-telnet-bf; mode=telnet-bf
    compose --profile telnet-bf run --rm --no-deps "$service" -mode="$mode" \
      -mqtt-broker=tcp://mosquitto:1883 -telnet-attempts=5 -telnet-duration=30s >/dev/null
    sleep 4; end=$(now_ns); record_range telnet_bf "$run" "$begin" "$end"
  fi
}

printf '%s\n' "[raw-capture] generating $N independent runs x ${SCENARIOS[*]}"
for ((run = 1; run <= N; run++)); do
  run_coap "$run"
  run_mqtt dos "$run"
  run_mqtt malformed "$run"
  run_tcp scan "$run"
  run_tcp telnet "$run"
done
stop_generators

printf '%s\n' "[raw-capture] freezing immutable raw-window corpus -> $OUT"
NTA_LIVE_CAPTURE_DIR="$NTA_LIVE_CAPTURE_DIR" CAPTURE_BIN="$CAPTURE_BIN" CAPTURE_DB="$CAPTURE_DB" \
  "$ROOT/run_replay_capture_suite.sh" --ranges "$RANGES" --traffic-config "$TRAFFIC"
printf '%s\n' "[raw-capture] complete: $OUT"
