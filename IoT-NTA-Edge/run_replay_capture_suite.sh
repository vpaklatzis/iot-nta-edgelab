#!/usr/bin/env bash
# Freeze one durable, classifier-independent live-window corpus for replay evaluation.
#
# This script deliberately does NOT start, stop, truncate, build, or otherwise orchestrate the
# live stack.  Generate and settle the five traffic scenarios first, record their exact raw packet
# timestamp bounds in a ranges file, then invoke this script to tile those bounded ranges through
# cmd/capture's raw-window mode.  That mode reads coap_packets directly and has no dependency on
# llm_classifications, so the resulting JSONL is suitable for replaying GB and every LLM arm.
#
# Required environment:
#   NTA_LIVE_CAPTURE_DIR=data/live_captures/<immutable-snapshot-id>
#
# Example (does not generate traffic):
#   NTA_LIVE_CAPTURE_DIR=data/live_captures/2026-07-10-canonical-01 \
#     ./run_replay_capture_suite.sh --ranges /secure/capture_ranges.tsv \
#       --traffic-config /secure/traffic_config.md
#
# The range file has no header.  Each non-comment line is:
#   <scenario> <run> <from_ns> <to_ns>
# All five scenarios must appear at least once.  Every range must be a positive, exact multiple of
# the live 2 s window size.  A new snapshot directory is created atomically and never overwritten.
set -euo pipefail

readonly WINDOW_NS=2000000000
readonly REQUIRED_SCENARIOS=(coap_chaos mqtt_dos mqtt_malformed tcp_scan telnet_bf)

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
DASHBOARD_ROOT=${IOT_DASHBOARD_ROOT:-"$ROOT/../iot-dashboard"}
CAPTURE_BIN=${CAPTURE_BIN:-/tmp/capture}
CAPTURE_DB=${CAPTURE_DB:-${DATABASE_URL:-postgres://postgres:password@localhost:5432/iotdb?sslmode=disable}}
MIN_PACKETS=${MIN_PACKETS:-3}

RANGES_FILE=
TRAFFIC_CONFIG=
DRY_RUN=0

usage() {
  cat <<'USAGE'
Usage:
  NTA_LIVE_CAPTURE_DIR=data/live_captures/<snapshot-id> \
    ./run_replay_capture_suite.sh --ranges FILE --traffic-config FILE [options]

This script only freezes already-generated traffic. It never starts, stops, truncates, or builds
the live stack. It calls cmd/capture only in raw bounded mode:
  -from-ns <from_ns> -to-ns <to_ns>

Required:
  NTA_LIVE_CAPTURE_DIR  New durable snapshot directory (not /tmp).
  --ranges FILE         Whitespace-delimited, no-header rows:
                        <scenario> <run> <from_ns> <to_ns>
                        Required scenarios: coap_chaos, mqtt_dos, mqtt_malformed,
                        tcp_scan, telnet_bf. Every range must contain whole 2 s windows.
  --traffic-config FILE Redacted human-readable record of the traffic commands, image/config
                        revisions, timestamps, and any simulator seed/profile choices.

Options:
  --capture-bin PATH    cmd/capture executable (default: /tmp/capture).
  --db URL              DATABASE_URL passed to cmd/capture (default: $DATABASE_URL or local dev DB).
  --min-packets N       cmd/capture minimum packets per window (default: 3).
  --dry-run             Validate inputs and print planned captures without writing or invoking capture.
  -h, --help            Show this help.

The output contains immutable source JSONL files, per-run manifests, manifest.json,
capture_ranges.tsv, and traffic_config.source. Replay predictions belong elsewhere.
USAGE
}

die() {
  echo "capture-suite: $*" >&2
  exit 1
}

require_arg() {
  (($# >= 2)) || die "$1 requires a value"
}

while (($#)); do
  case "$1" in
    --ranges)
      require_arg "$@"; RANGES_FILE=$2; shift 2 ;;
    --traffic-config)
      require_arg "$@"; TRAFFIC_CONFIG=$2; shift 2 ;;
    --capture-bin)
      require_arg "$@"; CAPTURE_BIN=$2; shift 2 ;;
    --db)
      require_arg "$@"; CAPTURE_DB=$2; shift 2 ;;
    --min-packets)
      require_arg "$@"; MIN_PACKETS=$2; shift 2 ;;
    --dry-run)
      DRY_RUN=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die "unknown argument: $1 (use --help)" ;;
  esac
done

[[ -n ${NTA_LIVE_CAPTURE_DIR:-} ]] || die "set NTA_LIVE_CAPTURE_DIR to a new durable snapshot directory"
[[ -n $RANGES_FILE ]] || die "--ranges is required"
[[ -n $TRAFFIC_CONFIG ]] || die "--traffic-config is required"
[[ -r $RANGES_FILE ]] || die "cannot read ranges file: $RANGES_FILE"
[[ -r $TRAFFIC_CONFIG ]] || die "cannot read traffic config: $TRAFFIC_CONFIG"
[[ $MIN_PACKETS =~ ^[1-9][0-9]*$ ]] || die "--min-packets must be a positive integer"

# Resolve the project-owned output relative to IoT-NTA-Edge. Input files remain relative to the
# caller's working directory, matching normal command-line expectations.
if [[ $CAPTURE_BIN != /* && $CAPTURE_BIN == */* ]]; then
  CAPTURE_BIN="$ROOT/$CAPTURE_BIN"
fi
if [[ $RANGES_FILE != /* ]]; then
  RANGES_FILE="$PWD/$RANGES_FILE"
fi
if [[ $TRAFFIC_CONFIG != /* ]]; then
  TRAFFIC_CONFIG="$PWD/$TRAFFIC_CONFIG"
fi
if [[ ${NTA_LIVE_CAPTURE_DIR} != /* ]]; then
  OUT="$ROOT/${NTA_LIVE_CAPTURE_DIR}"
else
  OUT=${NTA_LIVE_CAPTURE_DIR}
fi

[[ -r $RANGES_FILE ]] || die "cannot read ranges file: $RANGES_FILE"
[[ -r $TRAFFIC_CONFIG ]] || die "cannot read traffic config: $TRAFFIC_CONFIG"

# Do not silently put a supposedly durable canonical source corpus in ephemeral storage.
case "$OUT" in
  /tmp|/tmp/*) die "NTA_LIVE_CAPTURE_DIR must be durable, not under /tmp" ;;
esac

OUT_PARENT=$(dirname -- "$OUT")
SNAPSHOT_ID=$(basename -- "$OUT")
[[ -n $SNAPSHOT_ID && $SNAPSHOT_ID != . && $SNAPSHOT_ID != .. && $SNAPSHOT_ID != / ]] || die "invalid snapshot directory: $OUT"
[[ ! -e $OUT ]] || die "refusing to alter existing snapshot directory: $OUT"

if [[ $CAPTURE_BIN == */* ]]; then
  [[ -x $CAPTURE_BIN ]] || die "capture executable is not executable: $CAPTURE_BIN"
else
  command -v "$CAPTURE_BIN" >/dev/null || die "capture executable not found on PATH: $CAPTURE_BIN"
  CAPTURE_BIN=$(command -v "$CAPTURE_BIN")
fi
[[ -r "$DASHBOARD_ROOT/cmd/capture/main.go" ]] || die "cannot find cmd/capture source under $DASHBOARD_ROOT"
[[ -r "$DASHBOARD_ROOT/internal/classify/capture.go" ]] || die "cannot find CaptureWindow source under $DASHBOARD_ROOT"
[[ -r "$DASHBOARD_ROOT/internal/classify/formatter.go" ]] || die "cannot find formatter source under $DASHBOARD_ROOT"

sha256_file() {
  sha256sum "$1" | awk '{print $1}'
}

git_revision() {
  git -C "$1" rev-parse HEAD 2>/dev/null || printf 'unknown'
}

is_required_scenario() {
  local candidate=$1 scenario
  for scenario in "${REQUIRED_SCENARIOS[@]}"; do
    [[ $candidate == "$scenario" ]] && return 0
  done
  return 1
}

declare -a ROW_SCENARIO=()
declare -a ROW_RUN=()
declare -a ROW_FROM=()
declare -a ROW_TO=()
declare -A SEEN_RUN=()
declare -A SEEN_SCENARIO=()

line_no=0
while IFS=$' \t' read -r scenario run from_ns to_ns extra; do
  line_no=$((line_no + 1))
  [[ -z ${scenario:-} || ${scenario:0:1} == "#" ]] && continue
  [[ -n ${run:-} && -n ${from_ns:-} && -n ${to_ns:-} && -z ${extra:-} ]] || \
    die "$RANGES_FILE:$line_no must have exactly: scenario run from_ns to_ns"
  is_required_scenario "$scenario" || die "$RANGES_FILE:$line_no has unsupported scenario: $scenario"
  [[ $run =~ ^[1-9][0-9]*$ ]] || die "$RANGES_FILE:$line_no has invalid run: $run"
  [[ $from_ns =~ ^[0-9]+$ && $to_ns =~ ^[0-9]+$ ]] || \
    die "$RANGES_FILE:$line_no bounds must be non-negative integer nanoseconds"

  # Bash arithmetic is signed 64-bit; current epoch nanoseconds fit safely. The 10# form prevents
  # an accidental leading zero from being interpreted as octal.
  from_i=$((10#$from_ns))
  to_i=$((10#$to_ns))
  ((to_i > from_i)) || die "$RANGES_FILE:$line_no must have to_ns > from_ns"
  span=$((to_i - from_i))
  ((span >= WINDOW_NS && span % WINDOW_NS == 0)) || \
    die "$RANGES_FILE:$line_no span must be an exact positive multiple of $WINDOW_NS ns"

  run_key="$scenario:$run"
  [[ -z ${SEEN_RUN[$run_key]:-} ]] || die "$RANGES_FILE:$line_no duplicates scenario/run $run_key"
  SEEN_RUN[$run_key]=1
  SEEN_SCENARIO[$scenario]=1
  ROW_SCENARIO+=("$scenario")
  ROW_RUN+=("$run")
  ROW_FROM+=("$from_ns")
  ROW_TO+=("$to_ns")
done < "$RANGES_FILE"

((${#ROW_SCENARIO[@]} > 0)) || die "ranges file has no capture rows: $RANGES_FILE"
for scenario in "${REQUIRED_SCENARIOS[@]}"; do
  [[ -n ${SEEN_SCENARIO[$scenario]:-} ]] || die "ranges file is missing required scenario: $scenario"
done

RANGES_SHA=$(sha256_file "$RANGES_FILE")
TRAFFIC_CONFIG_SHA=$(sha256_file "$TRAFFIC_CONFIG")
CAPTURE_BIN_SHA=$(sha256_file "$CAPTURE_BIN")
CAPTURE_MAIN_SHA=$(sha256_file "$DASHBOARD_ROOT/cmd/capture/main.go")
CAPTURE_WINDOW_SHA=$(sha256_file "$DASHBOARD_ROOT/internal/classify/capture.go")
FORMATTER_SHA=$(sha256_file "$DASHBOARD_ROOT/internal/classify/formatter.go")
DASHBOARD_REV=$(git_revision "$DASHBOARD_ROOT")
EDGE_REV=$(git_revision "$ROOT")
DB_URL_SHA=$(printf '%s' "$CAPTURE_DB" | sha256sum | awk '{print $1}')

if ((DRY_RUN)); then
  cat <<EOF
[dry-run] would create immutable raw-window snapshot:
  output:             $OUT
  snapshot_id:        $SNAPSHOT_ID
  capture binary:     $CAPTURE_BIN (sha256 ${CAPTURE_BIN_SHA:0:12})
  ranges:             $RANGES_FILE (sha256 ${RANGES_SHA:0:12})
  traffic config:     $TRAFFIC_CONFIG (sha256 ${TRAFFIC_CONFIG_SHA:0:12})
  min packets:        $MIN_PACKETS
  source revisions:   dashboard=$DASHBOARD_REV edge=$EDGE_REV
EOF
  for i in "${!ROW_SCENARIO[@]}"; do
    printf '  capture: %s run %s [%s, %s) -> %s_run%02d.jsonl\n' \
      "${ROW_SCENARIO[$i]}" "${ROW_RUN[$i]}" "${ROW_FROM[$i]}" "${ROW_TO[$i]}" \
      "${ROW_SCENARIO[$i]}" "${ROW_RUN[$i]}"
  done
  exit 0
fi

mkdir -p -- "$OUT_PARENT"
STAGING=$(mktemp -d "${OUT}.partial.XXXXXX")
cleanup() {
  local status=$?
  if ((status != 0)) && [[ -d ${STAGING:-} ]]; then
    echo "capture-suite: failed; incomplete staging directory retained for inspection: $STAGING" >&2
  fi
}
trap cleanup EXIT

cp -- "$RANGES_FILE" "$STAGING/capture_ranges.tsv"
cp -- "$TRAFFIC_CONFIG" "$STAGING/traffic_config.source"

write_run_manifest() {
  local manifest_path=$1 scenario=$2 run=$3 from_ns=$4 to_ns=$5 capture_file=$6 capture_sha=$7 windows=$8
  python3 - "$manifest_path" "$SNAPSHOT_ID" "$scenario" "$run" "$from_ns" "$to_ns" \
    "$capture_file" "$capture_sha" "$windows" "$MIN_PACKETS" "$WINDOW_NS" "$CAPTURE_BIN" \
    "$CAPTURE_BIN_SHA" "$CAPTURE_MAIN_SHA" "$CAPTURE_WINDOW_SHA" "$FORMATTER_SHA" \
    "$DASHBOARD_REV" "$EDGE_REV" "$DB_URL_SHA" "$RANGES_SHA" "$TRAFFIC_CONFIG_SHA" <<'PY'
import json
import sys
from datetime import datetime, timezone

(
    manifest_path, snapshot_id, scenario, run, from_ns, to_ns, capture_file, capture_sha,
    windows, min_packets, window_ns, capture_bin, capture_bin_sha, capture_main_sha,
    capture_window_sha, formatter_sha, dashboard_rev, edge_rev, db_url_sha, ranges_sha,
    traffic_config_sha,
) = sys.argv[1:]

record = {
    "manifest_version": 1,
    "kind": "canonical_raw_window_capture",
    "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "snapshot_id": snapshot_id,
    "scenario": scenario,
    "run": int(run),
    "capture_file": capture_file,
    "capture_sha256": capture_sha,
    "windows": int(windows),
    "raw_bounds_ns": {"from": int(from_ns), "to": int(to_ns), "exclusive_to": True},
    "capture_config": {
        "raw_window_mode": True,
        "window_ns": int(window_ns),
        "min_packets": int(min_packets),
        "command": [
            capture_bin, "-db", "<redacted; sha256=" + db_url_sha + ">",
            "-min-packets", min_packets, "-from-ns", from_ns, "-to-ns", to_ns,
            "-scenario", scenario, "-out", capture_file,
        ],
        "capture_binary_sha256": capture_bin_sha,
        "cmd_capture_main_go_sha256": capture_main_sha,
        "capture_window_go_sha256": capture_window_sha,
        "formatter_go_sha256": formatter_sha,
        "dashboard_git_revision": dashboard_rev,
        "edge_git_revision": edge_rev,
    },
    "inputs": {
        "range_file": "capture_ranges.tsv",
        "range_file_sha256": ranges_sha,
        "traffic_config": "traffic_config.source",
        "traffic_config_sha256": traffic_config_sha,
    },
    "notes": [
        "No LLM inference was run to create this JSONL.",
        "cmd/capture raw-window mode reconstructs the live FormatFlowWindow representation directly from coap_packets.",
        "Replay predictions must be stored outside this immutable source snapshot.",
    ],
}
with open(manifest_path, "w", encoding="utf-8") as handle:
    json.dump(record, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
}

for i in "${!ROW_SCENARIO[@]}"; do
  scenario=${ROW_SCENARIO[$i]}
  run=${ROW_RUN[$i]}
  from_ns=${ROW_FROM[$i]}
  to_ns=${ROW_TO[$i]}
  printf -v run_padded '%02d' "$run"
  capture_name="${scenario}_run${run_padded}.jsonl"
  final_path="$STAGING/$capture_name"
  temp_path="$STAGING/.${capture_name}.partial"

  echo "[capture] $scenario run $run [$from_ns, $to_ns) -> $capture_name"
  "$CAPTURE_BIN" -db "$CAPTURE_DB" -min-packets "$MIN_PACKETS" \
    -from-ns "$from_ns" -to-ns "$to_ns" -scenario "$scenario" -out "$temp_path"
  [[ -s $temp_path ]] || die "cmd/capture produced no windows for $scenario run $run; refusing empty canonical capture"
  mv -- "$temp_path" "$final_path"

  capture_sha=$(sha256_file "$final_path")
  windows=$(wc -l < "$final_path")
  write_run_manifest "$STAGING/manifest_${scenario}_run${run_padded}.json" "$scenario" "$run" \
    "$from_ns" "$to_ns" "$capture_name" "$capture_sha" "$windows"
done

python3 - "$STAGING/manifest.json" "$SNAPSHOT_ID" "$DASHBOARD_REV" "$EDGE_REV" <<'PY'
import glob
import json
import os
import sys
from datetime import datetime, timezone

manifest_path, snapshot_id, dashboard_rev, edge_rev = sys.argv[1:]
root = os.path.dirname(manifest_path)
runs = []
for path in sorted(glob.glob(os.path.join(root, "manifest_*_run*.json"))):
    with open(path, encoding="utf-8") as handle:
        run = json.load(handle)
    runs.append({
        "scenario": run["scenario"],
        "run": run["run"],
        "capture_file": run["capture_file"],
        "capture_sha256": run["capture_sha256"],
        "windows": run["windows"],
        "raw_bounds_ns": run["raw_bounds_ns"],
        "manifest": os.path.basename(path),
    })

snapshot = {
    "manifest_version": 1,
    "kind": "canonical_raw_window_capture_snapshot",
    "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "snapshot_id": snapshot_id,
    "required_scenarios": ["coap_chaos", "mqtt_dos", "mqtt_malformed", "tcp_scan", "telnet_bf"],
    "dashboard_git_revision": dashboard_rev,
    "edge_git_revision": edge_rev,
    "inputs": {
        "range_file": "capture_ranges.tsv",
        "traffic_config": "traffic_config.source",
    },
    "runs": runs,
    "source_immutability": "Do not edit source JSONL or manifests after capture; write model replays under results/replays/<model>/<snapshot-id>/.",
}
with open(manifest_path, "w", encoding="utf-8") as handle:
    json.dump(snapshot, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

mv -- "$STAGING" "$OUT"
STAGING=
trap - EXIT
echo "[capture] complete immutable canonical replay corpus: $OUT"
