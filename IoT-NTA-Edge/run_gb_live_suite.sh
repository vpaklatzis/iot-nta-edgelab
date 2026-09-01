#!/usr/bin/env bash
# Run the optional, in-loop classical-model deployment benchmark.
#
# Unlike the frozen-window replay path, this script exercises the dashboard's GB
# classifier backend.  It is deliberately opt-in because every run TRUNCATEs the
# live benchmark tables and recreates the dashboard to reset its in-memory HWM.
# The normal compose stack remains the llama.cpp/GPU deployment; this suite uses
# the `gb` profile plus `dashboard --no-deps`, so it never starts llama-cpp.
#
# Usage:
#   ./run_gb_live_suite.sh --yes-reset
#   ./run_gb_live_suite.sh --yes-reset --runs 2 --scenarios 'coap_chaos mqtt_dos'
#   GB_BUNDLE_DIR=artifacts/gb/robust_v2_dev \
#     GB_LIVE_MODEL_KEY=gb_robust_v2_dev_inloop \
#     GB_LIVE_EXPECTED_ARM=gb_robust_v2_dev \
#     GB_LIVE_EXPECTED_MODEL_NAME=gb-robust-v2-dev \
#     ./run_gb_live_suite.sh --yes-reset
#   CLASSICAL_ALGORITHM=rf \
#     GB_BUNDLE_DIR=artifacts/rf/robust_v2_dev \
#     GB_LIVE_MODEL_KEY=rf_robust_v2_dev_inloop \
#     GB_LIVE_EXPECTED_ALGORITHM=rf \
#     GB_LIVE_EXPECTED_ARM=rf_robust_v2_dev \
#     GB_LIVE_EXPECTED_MODEL_NAME=rf-robust-v2-dev \
#     ./run_gb_live_suite.sh --yes-reset
#   ./run_gb_live_suite.sh --dry-run
#
# Outputs are durable run captures and manifests under results/live_gb_inloop by
# default.  Their deployed predictions are then aggregated as
# results/aggregate_<scenario>_gb_inloop.json by default.  The canonical
# frozen-window replay key `gb` is intentionally never overwritten here.
set -euo pipefail

readonly EDGE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly ROOT=$(dirname -- "$EDGE_ROOT")
readonly DASHBOARD_ROOT="$ROOT/iot-dashboard"
readonly REQUIRED_SCENARIOS=(coap_chaos mqtt_dos mqtt_malformed tcp_scan telnet_bf)

RUNS=5
SCENARIOS="${REQUIRED_SCENARIOS[*]}"
OUT="${NTA_GB_LIVE_OUT:-$EDGE_ROOT/results/live_gb_inloop/$(date -u +%Y%m%dT%H%M%SZ)}"
RESET_APPROVED=0
DRY_RUN=0
ALLOW_STOP_LLM="${GB_LIVE_ALLOW_STOP_LLM:-0}"
CAPTURE_BIN="${CAPTURE_BIN:-/tmp/capture}"
CAPTURE_DB="${GB_LIVE_CAPTURE_DB:-${DATABASE_URL:-postgres://postgres:password@localhost:${TIMESCALEDB_HOST_PORT:-5432}/iotdb?sslmode=disable}}"
PYTHON_BIN="${GB_LIVE_PYTHON:-python3}"
MODEL_KEY="${GB_LIVE_MODEL_KEY:-gb_inloop}"
GB_BUNDLE_DIR="${GB_BUNDLE_DIR:-artifacts/gb/parity_v1}"
CLASSICAL_ALGORITHM="${CLASSICAL_ALGORITHM:-gb}"
EXPECTED_ALGORITHM="${GB_LIVE_EXPECTED_ALGORITHM:-$CLASSICAL_ALGORITHM}"
EXPECTED_ARM="${GB_LIVE_EXPECTED_ARM:-gb}"
EXPECTED_MODEL_NAME="${GB_LIVE_EXPECTED_MODEL_NAME:-gb-parity-v1}"
EXPECTED_FEATURE_SCHEMA_VERSION="${GB_LIVE_EXPECTED_FEATURE_SCHEMA_VERSION:-parity_v1}"
DASHBOARD_HOST_PORT="${GB_LIVE_DASHBOARD_PORT:-8085}"
DASHBOARD_URL="${NTA_DASHBOARD_URL:-http://127.0.0.1:${DASHBOARD_HOST_PORT}}"
BUNDLE_MANIFEST=""
BUNDLE_ARM=""
BUNDLE_MODEL_NAME=""
BUNDLE_FEATURE_SCHEMA_VERSION=""
BUNDLE_ALGORITHM=""
BUNDLE_MANIFEST_SHA=""
BUNDLE_TREE_SHA=""

usage() {
  cat <<'USAGE'
Usage: ./run_gb_live_suite.sh --yes-reset [options]

Run the profile-gated classical sidecar through the actual dashboard
classification loop for all five scenarios. The normal LLM/GPU compose stack
is not started. GB parity-v1 remains the default.

Options:
  --yes-reset           Required acknowledgement: every scenario/run TRUNCATEs
                        coap_packets and llm_classifications.
  --runs N              Independent runs per scenario (default: 5).
  --scenarios STRING    Space-separated subset of: coap_chaos mqtt_dos
                        mqtt_malformed tcp_scan telnet_bf (default: all five).
  --out DIR             Capture/manifest output directory (default:
                        results/live_gb_inloop/<UTC timestamp>).
  --dry-run             Validate configuration and print the plan; make no
                        Docker, database, traffic, capture, or aggregation changes.
  -h, --help            Show this help.

Environment:
  GB_LIVE_ALLOW_STOP_LLM=1  Explicitly stop an already-running llama-cpp service.
  CAPTURE_BIN=PATH          cmd/capture binary (default: /tmp/capture).
  GB_LIVE_CAPTURE_DB=URL    Host-reachable PostgreSQL URL used by cmd/capture.
                            Defaults to DATABASE_URL or the local dev database.
  GB_LIVE_PYTHON=COMMAND    Python used for manifest checks and aggregation
                            (default: python3; no sklearn needed on the host).
  NTA_GB_LIVE_OUT=DIR       Default output directory if --out is not supplied.
  GB_LIVE_MODEL_KEY=KEY     Aggregate key (default: gb_inloop).  Keep the
                            canonical frozen-replay `gb` key reserved.
  GB_BUNDLE_DIR=DIR         Bundle directory relative to IoT-NTA-Edge (default:
                            artifacts/gb/parity_v1). Absolute paths and '.'/'..'
                            components are rejected.
  CLASSICAL_ALGORITHM=ID    Estimator artifact key: gb, rf, or nb (default: gb).
  GB_LIVE_EXPECTED_ALGORITHM=ID
                            Explicit expected manifest/loader algorithm (default:
                            CLASSICAL_ALGORITHM).
  GB_LIVE_EXPECTED_ARM=ARM  Persisted classical manifest arm (default: gb).
  GB_LIVE_EXPECTED_MODEL_NAME=NAME
                            Persisted GB sidecar model name (default:
                            gb-parity-v1); capture refuses mixed model rows.
  GB_LIVE_EXPECTED_FEATURE_SCHEMA_VERSION=VERSION
                            Persisted feature schema (default: parity_v1).
  GB_LIVE_DASHBOARD_PORT=PORT
                            Host port mapped to dashboard's container port 8080
                            (default: 8085; useful when another dashboard is active).
  NTA_DASHBOARD_URL=URL     Host-reachable dashboard base URL (default:
                            http://127.0.0.1:<GB_LIVE_DASHBOARD_PORT>).

The script intentionally does not silently stop an existing GPU LLM service.
USAGE
}

die() {
  echo "gb-live-suite: $*" >&2
  exit 1
}

require_value() {
  (($# >= 2)) || die "$1 requires a value"
}

validate_bundle_dir() {
  local component
  local -a components
  [[ -n $GB_BUNDLE_DIR ]] || die "GB_BUNDLE_DIR must not be empty"
  [[ $GB_BUNDLE_DIR != /* ]] || \
    die "GB_BUNDLE_DIR must be relative to IoT-NTA-Edge, not absolute: $GB_BUNDLE_DIR"
  [[ $GB_BUNDLE_DIR =~ ^[A-Za-z0-9._/-]+$ ]] || \
    die "GB_BUNDLE_DIR contains unsupported characters: $GB_BUNDLE_DIR"
  [[ $GB_BUNDLE_DIR != *//* && $GB_BUNDLE_DIR != */ ]] || \
    die "GB_BUNDLE_DIR must not contain empty path components: $GB_BUNDLE_DIR"
  [[ $GB_BUNDLE_DIR == artifacts/* ]] || \
    die "GB_BUNDLE_DIR must stay under artifacts: $GB_BUNDLE_DIR"
  IFS='/' read -r -a components <<< "$GB_BUNDLE_DIR"
  for component in "${components[@]}"; do
    [[ -n $component && $component != . && $component != .. ]] || \
      die "GB_BUNDLE_DIR must not contain empty, '.' or '..' components: $GB_BUNDLE_DIR"
  done
  case "$GB_BUNDLE_DIR" in
    artifacts/gb/parity_v1|artifacts/gb/robust_v2_dev|artifacts/rf/robust_v2_dev|artifacts/nb/robust_v2_dev)
      ;;
    *)
      die "GB_BUNDLE_DIR is not in the Docker build-context allowlist: $GB_BUNDLE_DIR"
      ;;
  esac
}

while (($#)); do
  case "$1" in
    --yes-reset)
      RESET_APPROVED=1; shift ;;
    --runs)
      require_value "$@"; RUNS=$2; shift 2 ;;
    --scenarios)
      require_value "$@"; SCENARIOS=$2; shift 2 ;;
    --out)
      require_value "$@"; OUT=$2; shift 2 ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die "unknown argument: $1 (use --help)" ;;
  esac
done

[[ $RUNS =~ ^[1-9][0-9]*$ ]] || die "--runs must be a positive integer"
[[ $MODEL_KEY =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || \
  die "GB_LIVE_MODEL_KEY must use letters, digits, '.', '_' or '-' and cannot start with punctuation"
[[ $MODEL_KEY != gb ]] || \
  die "GB_LIVE_MODEL_KEY=gb is reserved for canonical frozen-window replay; use gb_inloop or another distinct key"
[[ $EXPECTED_ARM =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || \
  die "GB_LIVE_EXPECTED_ARM must use letters, digits, '.', '_' or '-'"
[[ $DASHBOARD_HOST_PORT =~ ^[1-9][0-9]*$ ]] && ((DASHBOARD_HOST_PORT <= 65535)) || \
  die "GB_LIVE_DASHBOARD_PORT must be an integer from 1 to 65535"
[[ $EXPECTED_MODEL_NAME =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || \
  die "GB_LIVE_EXPECTED_MODEL_NAME must use letters, digits, '.', '_' or '-'"
[[ $EXPECTED_FEATURE_SCHEMA_VERSION =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || \
  die "GB_LIVE_EXPECTED_FEATURE_SCHEMA_VERSION must use letters, digits, '.', '_' or '-'"
[[ $CLASSICAL_ALGORITHM == gb || $CLASSICAL_ALGORITHM == rf || $CLASSICAL_ALGORITHM == nb ]] || \
  die "CLASSICAL_ALGORITHM must be exactly one of: gb, rf, nb"
[[ $EXPECTED_ALGORITHM == gb || $EXPECTED_ALGORITHM == rf || $EXPECTED_ALGORITHM == nb ]] || \
  die "GB_LIVE_EXPECTED_ALGORITHM must be exactly one of: gb, rf, nb"
[[ $CLASSICAL_ALGORITHM == "$EXPECTED_ALGORITHM" ]] || \
  die "CLASSICAL_ALGORITHM=$CLASSICAL_ALGORITHM does not match GB_LIVE_EXPECTED_ALGORITHM=$EXPECTED_ALGORITHM"
validate_bundle_dir
case "$GB_BUNDLE_DIR:$CLASSICAL_ALGORITHM" in
  artifacts/gb/parity_v1:gb|artifacts/gb/robust_v2_dev:gb|artifacts/rf/robust_v2_dev:rf|artifacts/nb/robust_v2_dev:nb)
    ;;
  *)
    die "unsupported GB_BUNDLE_DIR/CLASSICAL_ALGORITHM pair: $GB_BUNDLE_DIR:$CLASSICAL_ALGORITHM"
    ;;
esac
if [[ $EXPECTED_MODEL_NAME != gb-parity-v1 && $MODEL_KEY == gb_inloop ]]; then
  die "non-default bundles require a distinct GB_LIVE_MODEL_KEY, not the parity-v1 default gb_inloop"
fi
export GB_BUNDLE_DIR CLASSICAL_ALGORITHM
read -r -a SCENARIO_LIST <<< "$SCENARIOS"
((${#SCENARIO_LIST[@]} > 0)) || die "--scenarios must not be empty"

is_known_scenario() {
  local candidate=$1 scenario
  for scenario in "${REQUIRED_SCENARIOS[@]}"; do
    [[ $candidate == "$scenario" ]] && return 0
  done
  return 1
}

for scenario in "${SCENARIO_LIST[@]}"; do
  is_known_scenario "$scenario" || die "unsupported scenario: $scenario"
done

if [[ $OUT != /* ]]; then
  OUT="$EDGE_ROOT/$OUT"
fi

cd "$ROOT"

dc() {
  docker compose "$@"
}

dc_gb() {
  docker compose --profile gb "$@"
}

db_psql() {
  dc exec -T timescaledb sh -c \
    'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' sh "$@"
}

sha256_file() {
  sha256sum "$1" | awk '{print $1}'
}

load_bundle_identity() {
  local identity
  if ! identity=$("$PYTHON_BIN" - "$BUNDLE_MANIFEST" "$EXPECTED_ALGORITHM" \
      "$EXPECTED_ARM" "$EXPECTED_MODEL_NAME" "$EXPECTED_FEATURE_SCHEMA_VERSION" <<'PY'
import json
import sys
from pathlib import Path

manifest_path, expected_algorithm, expected_arm, expected_name, expected_schema = sys.argv[1:]


def fail(message: str) -> None:
    print(f"gb-live-suite: invalid bundle manifest: {message}", file=sys.stderr)
    raise SystemExit(1)


try:
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    fail(str(exc))
if not isinstance(manifest, dict):
    fail("top level must be a JSON object")
if manifest.get("kind") != "classical_tabular":
    fail("kind must be 'classical_tabular'")

supported = {
    "gb": ("gb-parity-v1", "gb"),
    "gb_robust_v2_dev": ("gb-robust-v2-dev", "gb"),
    "gb_robust_v2": ("gb-robust-v2", "gb"),
    "rf_robust_v2_dev": ("rf-robust-v2-dev", "rf"),
    "nb_robust_v2_dev": ("gaussian-nb-robust-v2-dev", "nb"),
}
arm = manifest.get("arm")
if not isinstance(arm, str) or arm not in supported:
    fail(f"unsupported arm {arm!r}")
required_name, required_algorithm = supported[arm]
if "model_name" not in manifest:
    if arm != "gb":
        fail(f"arm {arm!r} must explicitly declare model_name")
    model_name = required_name
else:
    model_name = manifest.get("model_name")
    if not isinstance(model_name, str) or model_name != required_name:
        fail(
            f"arm/model_name mismatch: {arm!r} requires {required_name!r}, "
            f"got {model_name!r}"
        )

schema = manifest.get("feature_schema_version")
if schema != "parity_v1":
    fail(f"feature_schema_version must be 'parity_v1', got {schema!r}")
algorithms = manifest.get("algorithms")
valid_algorithms = {"gb", "rf", "nb"}
if (
    not isinstance(algorithms, list)
    or not algorithms
    or any(item not in valid_algorithms for item in algorithms)
    or len(set(algorithms)) != len(algorithms)
):
    fail("algorithms must contain unique supported IDs")
if arm == "gb":
    if required_algorithm not in algorithms:
        fail("legacy GB manifest must declare 'gb'")
elif algorithms != [required_algorithm]:
    fail(f"versioned arm must declare exactly algorithms={[required_algorithm]!r}")
declared_algorithm = manifest.get("algorithm")
if declared_algorithm is not None and declared_algorithm != required_algorithm:
    fail(
        f"singular algorithm mismatch: expected {required_algorithm!r}, "
        f"got {declared_algorithm!r}"
    )

actual = (required_algorithm, arm, model_name, schema)
expected = (expected_algorithm, expected_arm, expected_name, expected_schema)
if actual != expected:
    fail(f"identity {actual!r} does not match explicit expected identity {expected!r}")
print("\t".join(actual))
PY
  ); then
    die "bundle identity validation failed: $BUNDLE_MANIFEST"
  fi
  IFS=$'\t' read -r BUNDLE_ALGORITHM BUNDLE_ARM BUNDLE_MODEL_NAME BUNDLE_FEATURE_SCHEMA_VERSION <<< "$identity"
  [[ -n $BUNDLE_ALGORITHM && -n $BUNDLE_ARM && -n $BUNDLE_MODEL_NAME && -n $BUNDLE_FEATURE_SCHEMA_VERSION ]] || \
    die "bundle identity validator returned incomplete metadata"
}

service_container() {
  dc_gb ps -q "$1" 2>/dev/null || true
}

service_is_running() {
  local service=$1 id status
  id=$(service_container "$service")
  [[ -n $id ]] || return 1
  status=$(docker inspect --format '{{.State.Running}}' "$id" 2>/dev/null || true)
  [[ $status == true ]]
}

wait_healthy() {
  local service=$1 attempts=${2:-40} id status
  for _ in $(seq 1 "$attempts"); do
    id=$(service_container "$service")
    if [[ -n $id ]]; then
      status=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" 2>/dev/null || true)
      [[ $status == healthy ]] && return 0
    fi
    sleep 2
  done
  dc_gb logs --tail=80 "$service" >&2 || true
  die "service did not become healthy: $service"
}

assert_sidecar_identity() {
  # Validate the artifact actually loaded inside the rebuilt image, including
  # its manifest digest. This catches a stale image or build-argument mismatch
  # before any traffic or database reset begins.
  local loaded_bundle_sha
  if ! loaded_bundle_sha=$(dc_gb exec -T gb-classifier python - \
      "$BUNDLE_ALGORITHM" "$BUNDLE_ARM" "$BUNDLE_MODEL_NAME" "$BUNDLE_FEATURE_SCHEMA_VERSION" \
      "$BUNDLE_MANIFEST_SHA" <<'PY'
import json
import re
import sys
import urllib.request

expected_algorithm, expected_arm, expected_name, expected_schema, expected_manifest_sha = sys.argv[1:]
with urllib.request.urlopen("http://127.0.0.1:8090/health", timeout=3) as response:
    payload = json.load(response)
model = payload.get("model")
if payload.get("status") != "ok" or not isinstance(model, dict):
    raise SystemExit(f"classical sidecar is not ready: {payload!r}")
expected = {
    "algorithm_key": expected_algorithm,
    "arm": expected_arm,
    "model_name": expected_name,
    "feature_schema_version": expected_schema,
    "manifest_sha256": expected_manifest_sha,
}
mismatches = {
    key: {"expected": value, "actual": model.get(key)}
    for key, value in expected.items()
    if model.get(key) != value
}
if mismatches:
    raise SystemExit(f"classical sidecar loaded the wrong bundle: {mismatches!r}")
bundle_sha = model.get("bundle_sha256")
if not isinstance(bundle_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", bundle_sha):
    raise SystemExit(f"classical sidecar returned an invalid bundle_sha256: {bundle_sha!r}")
print(bundle_sha)
PY
  ); then
    die "running classical sidecar identity validation failed"
  fi
  [[ $loaded_bundle_sha =~ ^[0-9a-f]{64}$ ]] || \
    die "running classical sidecar returned malformed bundle identity output"
  BUNDLE_TREE_SHA=$loaded_bundle_sha
}

wait_dashboard() {
  for _ in $(seq 1 45); do
    curl --fail --silent --show-error "$DASHBOARD_URL/api/health" >/dev/null 2>&1 && return 0
    sleep 2
  done
  dc logs --tail=120 dashboard >&2 || true
  die "dashboard did not become healthy at $DASHBOARD_URL/api/health"
}

ensure_capture_bin() {
  [[ -d $DASHBOARD_ROOT ]] || die "dashboard source is missing: $DASHBOARD_ROOT"
  command -v go >/dev/null || die "cmd/capture is missing and Go is not on PATH"
  if [[ -x $CAPTURE_BIN ]] \
      && [[ -z $(find "$DASHBOARD_ROOT/cmd/capture" "$DASHBOARD_ROOT/internal/classify" \
                    -type f -name '*.go' -newer "$CAPTURE_BIN" -print -quit) ]] \
      && [[ ! "$DASHBOARD_ROOT/go.mod" -nt $CAPTURE_BIN ]] \
      && [[ ! "$DASHBOARD_ROOT/go.sum" -nt $CAPTURE_BIN ]]; then
    return 0
  fi
  echo "[gb-live] building current capture binary: $CAPTURE_BIN"
  (cd "$DASHBOARD_ROOT" && go build -buildvcs=false -o "$CAPTURE_BIN" ./cmd/capture)
  [[ -x $CAPTURE_BIN ]] || die "failed to build capture binary: $CAPTURE_BIN"
}

ensure_no_llama() {
  if ! service_is_running llama-cpp; then
    return 0
  fi
  if [[ $ALLOW_STOP_LLM != 1 ]]; then
    die "llama-cpp is already running; refusing to mix GB and GPU paths. Stop it first, or set GB_LIVE_ALLOW_STOP_LLM=1 explicitly."
  fi
  echo "[gb-live] stopping existing llama-cpp because GB_LIVE_ALLOW_STOP_LLM=1"
  dc stop llama-cpp
}

reset_database() {
  ((RESET_APPROVED)) || die "database reset requires --yes-reset"
  echo "[gb-live] TRUNCATE benchmark tables (scenario/run reset)"
  db_psql -v ON_ERROR_STOP=1 -c \
    "TRUNCATE coap_packets, llm_classifications RESTART IDENTITY CASCADE;" >/dev/null
}

stop_dashboard() {
  # Stop before the destructive reset: otherwise a tick already in flight can
  # repopulate llm_classifications after TRUNCATE and leave a mixed/HWM-racy run.
  dc stop dashboard >/dev/null 2>&1 || true
}

recreate_dashboard_gb() {
  # `dashboard` normally depends on llama-cpp.  --no-deps is intentional: the
  # profile-gated GB sidecar is healthy already and this prevents a GPU server
  # from being started.  Force recreation resets the classifier HWM in memory.
  echo "[gb-live] recreate dashboard with CLASSIFIER_BACKEND=gb algorithm=$BUNDLE_ALGORITHM (HWM reset)"
  CLASSIFIER_BACKEND=gb \
  GB_CLASSIFIER_URL=http://gb-classifier:8090 \
  LLM_ENABLED=true \
  DASHBOARD_HOST_PORT="$DASHBOARD_HOST_PORT" \
    dc up -d --no-deps --force-recreate dashboard >/dev/null
  wait_dashboard
}

stop_background_traffic() {
  dc stop simulator simulator-mqtt-benign simulator-attack simulator-chaos \
    simulator-mqtt-flood simulator-tcp-scan simulator-telnet-bf >/dev/null 2>&1 || true
}

cleanup() {
  local status=$?
  trap - EXIT
  stop_background_traffic
  if ((status != 0)); then
    stop_dashboard
    echo "gb-live-suite: failed; stopped traffic generators and dashboard, retained output for inspection: $OUT" >&2
  fi
  exit "$status"
}

run_amp() {
  dc_gb run --rm --no-deps simulator \
    -mode=attack -victim-ip=gateway -victim-port=5683 "$@" >/dev/null
}

run_mqtt_flood() {
  docker compose --profile gb --profile mqtt-flood run --rm --no-deps simulator-mqtt-flood \
    -mode=mqtt-flood -mqtt-broker=tcp://mosquitto:1883 "$@" >/dev/null
}

run_tcp_scan() {
  docker compose --profile gb --profile tcp-scan run --rm --no-deps simulator-tcp-scan \
    -mode=tcp-scan -mqtt-broker=tcp://mosquitto:1883 "$@" >/dev/null
}

run_telnet_bf() {
  docker compose --profile gb --profile telnet-bf run --rm --no-deps simulator-telnet-bf \
    -mode=telnet-bf -mqtt-broker=tcp://mosquitto:1883 "$@" >/dev/null
}

drain_classifier() {
  # A GB worker is normally fast, but use the same completion criterion as the
  # LLM suite: no new persisted classifications for three 5s polls.  This keeps
  # captures complete even if sidecar retries temporarily delay a batch.
  local previous=-1 stable=0 current
  for _ in $(seq 1 144); do
    current=$(db_psql -tAc \
      "SELECT COUNT(*) FROM llm_classifications" 2>/dev/null || true)
    if [[ -n $current && $current == "$previous" ]]; then
      stable=$((stable + 1))
      ((stable >= 3)) && return 0
    else
      stable=0
    fi
    previous=$current
    sleep 5
  done
  die "classifier did not drain within 12 minutes"
}

assert_gb_classifications() {
  # A capture with even one retained LLM row is scientifically unusable for the
  # classical in-loop arm. Check both a nonzero count and the exact sidecar model name
  # before cmd/capture reads the persisted classifier table.
  local count models
  count=$(db_psql -v ON_ERROR_STOP=1 -tAc \
    "SELECT COUNT(*) FROM llm_classifications")
  [[ $count =~ ^[1-9][0-9]*$ ]] || die "no persisted classical classifications to capture (count=$count)"
  models=$(db_psql -v ON_ERROR_STOP=1 -tAc \
    "SELECT COALESCE(string_agg(model_name, ',' ORDER BY model_name), '') FROM (SELECT DISTINCT model_name FROM llm_classifications) AS models")
  [[ $models == "$EXPECTED_MODEL_NAME" ]] || \
    die "refusing mixed/non-classical capture: model_name set is ${models:-<empty>}, expected $EXPECTED_MODEL_NAME"
}

run_scenario() {
  local scenario=$1
  case "$scenario" in
    coap_chaos)
      dc up -d --force-recreate simulator >/dev/null
      sleep 60  # benign baseline establishes the CoAP FAR denominator.
      run_amp -reflectors=5  -rate=40   -duration=40s -amp-decoy-ratio=0.5; sleep 16  # stealth
      run_amp -reflectors=8  -rate=150  -duration=40s;                    sleep 16  # low
      run_amp -reflectors=20 -rate=1000 -duration=40s;                    sleep 16  # mid
      run_amp -reflectors=50 -rate=8000 -duration=40s;                    sleep 30  # flood
      dc stop simulator >/dev/null
      ;;
    mqtt_dos)
      run_mqtt_flood -mqtt-attack-type=dos -mqtt-clients=5 -mqtt-rate=2000 -mqtt-duration=90s
      sleep 35
      ;;
    mqtt_malformed)
      run_mqtt_flood -mqtt-attack-type=malformed -mqtt-malformed-rate=35 -mqtt-duration=90s
      sleep 35
      ;;
    tcp_scan)
      run_tcp_scan -scan-subnet=192.168.20 -scan-ports=23,2323 -scan-rate=200 \
        -scan-targets=254 -scan-duration=30s
      sleep 20
      ;;
    telnet_bf)
      run_telnet_bf -telnet-attempts=5 -telnet-duration=30s
      sleep 20
      ;;
    *)
      die "internal error: unsupported scenario $scenario"
      ;;
  esac
}

write_run_manifest() {
  local manifest_path=$1 scenario=$2 run=$3 capture_path=$4 capture_sha=$5 windows=$6
  local sidecar_id sidecar_image
  sidecar_id=$(service_container gb-classifier)
  sidecar_image=$(docker inspect --format '{{.Image}}' "$sidecar_id" 2>/dev/null || printf 'unknown')

  python3 - "$manifest_path" "$scenario" "$run" "$(basename "$capture_path")" "$capture_sha" "$windows" \
    "$sidecar_image" "$BUNDLE_MANIFEST_SHA" "$BUNDLE_TREE_SHA" "$CAPTURE_BIN" "$MODEL_KEY" \
    "$EXPECTED_MODEL_NAME" "$GB_BUNDLE_DIR" "$BUNDLE_ALGORITHM" "$BUNDLE_ARM" \
    "$BUNDLE_MODEL_NAME" "$BUNDLE_FEATURE_SCHEMA_VERSION" <<'PY'
import json
import sys
from datetime import datetime, timezone

(
    path, scenario, run, capture_file, capture_sha, windows, sidecar_image,
    bundle_manifest_sha, bundle_sha, capture_binary, model_key, expected_model_name,
    bundle_dir, algorithm, bundle_arm, bundle_model_name, feature_schema_version,
) = sys.argv[1:]

record = {
    "manifest_version": 2,
    "kind": "gb_in_loop_live_run",
    "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "scenario": scenario,
    "run": int(run),
    "aggregate_model_key": model_key,
    "capture_file": capture_file,
    "capture_sha256": capture_sha,
    "windows": int(windows),
    "classifier": {
        "backend": "gb",
        "algorithm": algorithm,
        "arm": bundle_arm,
        "model_name": bundle_model_name,
        "expected_model_name": expected_model_name,
        "feature_schema_version": feature_schema_version,
        "service": "gb-classifier",
        "url": "http://gb-classifier:8090",
        "sidecar_image_id": sidecar_image,
        "bundle_dir": bundle_dir,
        "bundle_manifest_path": f"{bundle_dir}/manifest.json",
        "bundle_manifest_sha256": bundle_manifest_sha,
        "bundle_sha256": bundle_sha,
    },
    "dashboard": {
        "service": "dashboard",
        "recreated_before_run": True,
        "hwm_reset": "container recreation after TRUNCATE",
    },
    "capture": {
        "binary": capture_binary,
        "source": "llm_classifications (dashboard's persisted classifier output)",
    },
    "notes": [
        "This is an optional in-loop classical deployment run, not the canonical post-capture replay comparison.",
        "The database tables were truncated before this scenario/run by explicit operator acknowledgement.",
        "No llama-cpp/GPU service was started by this suite.",
    ],
}
with open(path, "w", encoding="utf-8") as handle:
    json.dump(record, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
}

preflight() {
  local artifact artifact_path artifacts_root resolved_bundle selected_bundle
  command -v docker >/dev/null || die "docker is required"
  command -v curl >/dev/null || die "curl is required"
  command -v realpath >/dev/null || die "realpath is required"
  command -v sha256sum >/dev/null || die "sha256sum is required"
  command -v python3 >/dev/null || die "python3 is required for manifests"
  if [[ $PYTHON_BIN == */* ]]; then
    [[ -x $PYTHON_BIN ]] || die "Python is not executable: $PYTHON_BIN"
  else
    command -v "$PYTHON_BIN" >/dev/null || die "Python command is not on PATH: $PYTHON_BIN"
    PYTHON_BIN=$(command -v "$PYTHON_BIN")
  fi
  [[ -f "$EDGE_ROOT/Dockerfile.gb" ]] || die "classical sidecar Dockerfile is missing: $EDGE_ROOT/Dockerfile.gb"
  artifacts_root=$(realpath -e -- "$EDGE_ROOT/artifacts") || \
    die "classical artifact root is missing: $EDGE_ROOT/artifacts"
  selected_bundle="$EDGE_ROOT/$GB_BUNDLE_DIR"
  [[ -d $selected_bundle ]] || die "classical model bundle directory is missing: $selected_bundle"
  resolved_bundle=$(realpath -e -- "$selected_bundle") || \
    die "cannot resolve classical model bundle directory: $selected_bundle"
  [[ $resolved_bundle == "$artifacts_root"/* ]] || \
    die "GB_BUNDLE_DIR resolves outside the classical artifact root: $GB_BUNDLE_DIR"
  for artifact in manifest.json "coap_${CLASSICAL_ALGORITHM}.joblib" \
      "mqtt_${CLASSICAL_ALGORITHM}.joblib" "tcp_${CLASSICAL_ALGORITHM}.joblib"; do
    [[ -f "$resolved_bundle/$artifact" ]] || \
      die "classical bundle is missing required deployment artifact: $resolved_bundle/$artifact"
    artifact_path=$(realpath -e -- "$resolved_bundle/$artifact") || \
      die "cannot resolve GB deployment artifact: $resolved_bundle/$artifact"
    [[ $artifact_path == "$resolved_bundle"/* ]] || \
      die "GB deployment artifact resolves outside its bundle: $artifact"
  done
  BUNDLE_MANIFEST="$resolved_bundle/manifest.json"
  load_bundle_identity
  BUNDLE_MANIFEST_SHA=$(sha256_file "$BUNDLE_MANIFEST")
  dc_gb config -q
}

if ((DRY_RUN)); then
  preflight
  cat <<EOF
[dry-run] classical in-loop live-suite plan
  runs/scenario: $RUNS
  scenarios:     ${SCENARIO_LIST[*]}
  output:        $OUT
  sidecar:       gb-classifier (profile=gb, http://gb-classifier:8090)
  bundle:        $GB_BUNDLE_DIR
  identity:      algorithm=$BUNDLE_ALGORITHM, arm=$BUNDLE_ARM, model_name=$BUNDLE_MODEL_NAME, schema=$BUNDLE_FEATURE_SCHEMA_VERSION
  manifest sha:  $BUNDLE_MANIFEST_SHA
  dashboard:     CLASSIFIER_BACKEND=gb, recreated with --no-deps
  dashboard URL: $DASHBOARD_URL/api/health
  reset:         would TRUNCATE coap_packets and llm_classifications before every run
  aggregate:     results/aggregate_<scenario>_${MODEL_KEY}.json
EOF
  exit 0
fi

((RESET_APPROVED)) || die "refusing to run without --yes-reset (the suite truncates live tables before every run)"
[[ ! -e $OUT ]] || die "refusing to write into an existing output directory: $OUT"

preflight
ensure_no_llama
ensure_capture_bin
mkdir -p "$OUT"
trap cleanup EXIT

echo "[gb-live] start core + gb-classifier profile algorithm=$BUNDLE_ALGORITHM (no llama-cpp/GPU)"
dc_gb up -d --build mosquitto timescaledb gateway gb-classifier >/dev/null
wait_healthy mosquitto
wait_healthy timescaledb
wait_healthy gb-classifier
assert_sidecar_identity

for run in $(seq 1 "$RUNS"); do
  for scenario in "${SCENARIO_LIST[@]}"; do
    printf '[gb-live] run %s/%s scenario=%s %s\n' "$run" "$RUNS" "$scenario" "$(date -u +%FT%TZ)"
    stop_background_traffic
    stop_dashboard
    reset_database
    recreate_dashboard_gb
    run_scenario "$scenario"
    drain_classifier
    assert_gb_classifications

    printf -v run_padded '%02d' "$run"
    capture_path="$OUT/${scenario}_run${run_padded}.jsonl"
    "$CAPTURE_BIN" -db "$CAPTURE_DB" -scenario "${scenario}_run${run_padded}" -out "$capture_path"
    [[ -s $capture_path ]] || die "capture is empty: $capture_path"
    capture_sha=$(sha256_file "$capture_path")
    windows=$(wc -l < "$capture_path")
    write_run_manifest "$OUT/manifest_${scenario}_run${run_padded}.json" "$scenario" "$run" \
      "$capture_path" "$capture_sha" "$windows"
  done
done

for scenario in "${SCENARIO_LIST[@]}"; do
  "$PYTHON_BIN" "$EDGE_ROOT/src/aggregate_runs.py" "$scenario" --model-key "$MODEL_KEY" \
    --capture-glob "$OUT/${scenario}_run*.jsonl"
done

echo "[gb-live] complete: captures/manifests=$OUT; aggregates=results/aggregate_<scenario>_${MODEL_KEY}.json"
