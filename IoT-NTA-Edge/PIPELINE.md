# Training, evaluation, and benchmark runbook

Run the commands below from `IoT-NTA-Edge/`, unless stated otherwise. See the
[root setup](../README.md) for the Compose lab, [models](../docs/MODELS.md) for
checkpoint locations, and [datasets](../docs/DATASETS.md) for provenance and
external input requirements.

This runbook covers the committed v4/v5 pipeline and classical controls.
Source verification and published-table regeneration work without private
inputs. Training and inference require separately provisioned datasets/models;
new captures define a new experiment, not reconstruction of the paper's missing
original campaigns.

## Environments

For the complete offline tests and classical CPU tools, use Python 3.12:

```sh
python3.12 -m venv venv
venv/bin/python -m pip install -r requirements.gb-sidecar.txt -r requirements-dev.txt
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -m pytest -m offline -p no:cacheprovider -q
venv/bin/python -m pip check
```

`requirements-dev.txt` supplies pytest only; the full suite also imports the
numerical/classical dependencies. Offline tests use synthetic fixtures and skip
checks whose frozen inputs are absent. A passing suite verifies implementation
contracts, not the performance of an externally supplied trained model.

For QLoRA training, create a separate CUDA environment:

```sh
python3.12 -m venv venv-train
venv-train/bin/python -m pip install --no-cache-dir torch==2.10.0 \
  --index-url https://download.pytorch.org/whl/cu128
venv-train/bin/python -m pip install --no-cache-dir -r requirements.lock.txt
venv-train/bin/python -m pip check
```

This is the recorded Python/CUDA dependency snapshot. Training needs a compatible
NVIDIA GPU/driver and sufficient memory for the chosen student/teacher. The
teacher/evaluator uses Docker with GPU support and a llama.cpp CUDA server;
stop competing GPU workloads before invoking it. GGUF conversion additionally
requires a llama.cpp checkout with `convert_hf_to_gguf.py` and a built
`llama-quantize` in `build/bin/`, the checkout root, or `PATH`.

## Paths and input contract

`src/pipeline_config.py` and `src/llama_runtime.py` derive defaults from the
checkout and accept these overrides:

| Variable | Meaning |
|---|---|
| `NTA_EDGE_ROOT`, `NTA_WORKSPACE_ROOT` | Edge directory and repository root |
| `NTA_DATA_DIR` | Prepared input directory; default `data/` under Edge |
| `NTA_RESULTS_DIR` | Offline evaluator output; default `results/` under Edge |
| `NTA_BASE_MODEL` | Local HF student checkpoint, including its tokenizer |
| `NTA_ADAPTER_DIR`, `NTA_MERGED_DIR` | Training and merge destinations |
| `NTA_GGUF_DIR` | Exported student GGUF directory |
| `NTA_BASE_MODELS_DIR`, `NTA_EXTRA_MODELS_DIR` | Reference/teacher GGUF roots |
| `NTA_LLAMA_CPP` | llama.cpp conversion/quantization checkout |
| `NTA_LLAMA_IMAGE`, `NTA_LLAMA_PORT` | Evaluation server image and host port (default 8082) |
| `NTA_LLAMA_CONTAINER` | Evaluation container name (default `nta-eval`) |

Environment overrides are read at process startup. `NTA_RESULTS_DIR` is not a
universal output override: use each command's documented option. Versioned
artifact-producing stages require `NTA_VER=_vN`; `NTA_PROTOS` selects
`coap,mqtt,tcp`. Names are versioned but a repeated version can reuse an
existing output path, so choose separate destinations for a new experiment.
The runtime force-removes its named evaluation container before starting an arm
and during cleanup. Reserve that name/port for the experiment; separate
distillation/evaluation jobs need distinct names and ports as well as GPU
capacity. See the efficiency-tool exception below before overriding the name.

Prepared inputs are JSONL records with `messages[0].content` containing the
protocol prompt and rendered window, `messages[1].content` containing the
assistant JSON target (`Explanation`, `Label`), and `meta.label` /
`meta.protocol`. Frozen splits are `{coap,mqtt,tcp}_{train,val,test}.jsonl`.
Versioned student inputs are `<protocol>_train_v4.jsonl` or
`<protocol>_train_v5.jsonl`. Python prompts must remain byte-identical to
`../iot-dashboard/internal/classify/prompt.go`; tests enforce this contract.

Use a separately supplied experiment directory and a new evaluation destination:

```sh
export NTA_DATA_DIR=./data/my-experiment
export NTA_RESULTS_DIR=./results/local-evaluation
```

These paths must contain the appropriate licensed, audited inputs; the scripts
do not download them or replace missing files with unrelated data.

## Optional split preparation

`prepare_data.py` consumes already-rendered legacy JSONL and simulator
captures, not the original third-party PCAP/CSV datasets. For CoAP/MQTT, provide
`coap_binary_train.jsonl`, `coap_binary_test.jsonl`,
`mqtt_multiclass_train.jsonl`, and `mqtt_multiclass_test.jsonl` under the
explicit source directory. CoAP also requires fresh labeled capture JSONL:

```sh
venv/bin/python src/prepare_data.py --protocols coap,mqtt \
  --trainer-data ./data/legacy-source --capture-dir ./data/sim-captures \
  --output-dir "$NTA_DATA_DIR"
```

For TCP, provide `tcp_scan.jsonl` and `tcp_telnet.jsonl` under the capture
directory; this path does not require the legacy CoAP/MQTT source:

```sh
venv/bin/python src/prepare_data.py --protocols tcp \
  --capture-dir ./data/sim-captures --output-dir "$NTA_DATA_DIR"
```

The preparer pools the supplied source train/test files, deduplicates exact
window bodies, drops label conflicts, and creates deterministic 65/15/20
class-stratified splits. Thus it creates a new split; it does not preserve an
upstream dataset's original train/test assignment. Do not run it over a frozen
evaluation snapshot intended for comparison with existing cached predictions.
The historical v5 TCP input had 207 windows; different captures do not reproduce
that source population.

## v4: 31B-to-E2B distillation

Provision the HF student checkpoint and the `gemma4_31b_q4` teacher GGUF listed
in [models](../docs/MODELS.md). v4 is distilled from the 31B teacher on all three
protocols. The first v4 (June 2026) was trained on CoAP/MQTT only. It was
retrained in December 2026 with the TCP windows of v5 added; its CoAP/MQTT
targets are unchanged.

Distillation reads unversioned protocol training files and writes versioned
targets, raw copies, and provenance reports. CoAP/MQTT:

```sh
NTA_VER=_v4 NTA_PROTOS=coap,mqtt NTA_TEACHER=gemma4_31b_q4 \
  venv-train/bin/python src/distill_traces.py
NTA_VER=_v4 venv-train/bin/python src/fix_v3_targets.py
```

Distillation uses the student's truncation/token budget, strict JSON/label
checks, rejection sampling, and recorded fallback provenance. Despite its
historical filename, `fix_v3_targets.py` supports the reviewed v4 repairs.
Those repairs include positional exceptions tied to the audited source order;
they are not a generic correction recipe for newly generated datasets.

TCP uses the same 135 training windows as v5. The current `data/tcp_*.jsonl`
are a later, larger split. The original v5 TCP split (207 windows: 135 train,
31 val, 41 test) is rebuilt deterministically from the retained `.v5orig`
simulator captures. Distill it in its own directory: there the unversioned
`tcp_train.jsonl` is the v5 split, and the report does not overwrite the
CoAP/MQTT report.

```sh
mkdir -p data/v4_tcp/cap
cp data/sim_captures/tcp_scan.jsonl.v5orig data/v4_tcp/cap/tcp_scan.jsonl
cp data/sim_captures/tcp_telnet.jsonl.v5orig data/v4_tcp/cap/tcp_telnet.jsonl
venv/bin/python src/prepare_data.py --protocols tcp \
  --capture-dir data/v4_tcp/cap --output-dir data/v4_tcp
NTA_DATA_DIR=./data/v4_tcp NTA_VER=_v4 NTA_PROTOS=tcp NTA_TEACHER=gemma4_31b_q4 \
  venv-train/bin/python src/distill_traces.py --ctx 16384
cp data/v4_tcp/tcp_train_v4.jsonl data/
```

`--ctx 16384` (4 slots × 4,096 tokens) lets the 31B teacher fit on a 32 GB GPU
that also drives a desktop session. That is enough for the pre-truncated
windows (at most 2,176 tokens) plus the 256-token answer. After pre-truncation,
the TCP windows are identical to the user content of `tcp_train_v5.jsonl`.
Parallel llama.cpp decoding is not bit-deterministic: a repeat of this run
reproduced all 135 labels, but 26 explanations were worded differently.

```sh
NTA_VER=_v4 NTA_PROTOS=coap,mqtt,tcp venv-train/bin/python src/train.py
NTA_VER=_v4 venv-train/bin/python src/merge.py
NTA_VER=_v4 venv-train/bin/python src/export_gguf.py
```

Training applies the CoAP-amplification and Telnet class weights. Default
outputs are `NTA-E2B-Adapter_v4/`, `NTA-E2B-Merged_v4/`, and
`NTA-Final-GGUF/NTA-Gemma4-E2B-PerProto-v4-q4_k_m.gguf`. Configure
`NTA_LLAMA_CPP` before export if conversion tools are outside the searched
locations.

With the CoAP/MQTT test files added, `data/v4_tcp` reproduces the 424-window
snapshot of the cached v5 evaluation. The copied v5 cache is paired
automatically; every arm named on the command line is re-run.

```sh
cp data/coap_test.jsonl data/mqtt_test.jsonl data/v4_tcp/
mkdir -p results/v4_tcp
cp results/e2b_distilled_v5__test.jsonl results/v4_tcp/
NTA_DATA_DIR=./data/v4_tcp NTA_RESULTS_DIR=./results/v4_tcp \
  venv/bin/python src/eval.py e2b_distilled_v4
```

## v5: add the TCP arm

Supply the audited CoAP/MQTT targets as `coap_train_v5.jsonl` and
`mqtt_train_v5.jsonl`; the pipeline does not reconstruct those historical
targets automatically. Provision the `e4b_base_q4` teacher and distill TCP:

```sh
NTA_VER=_v5 NTA_PROTOS=tcp NTA_TEACHER=e4b_base_q4 \
  venv-train/bin/python src/distill_traces.py
NTA_VER=_v5 NTA_PROTOS=coap,mqtt,tcp venv-train/bin/python src/train.py
NTA_VER=_v5 venv-train/bin/python src/merge.py
NTA_VER=_v5 venv-train/bin/python src/export_gguf.py
```

All three selected versioned training files must exist. Training applies
completion-only loss, QLoRA, deterministic shuffling, and the v5
CoAP-amplification/Telnet class weights. Default artifact names follow the v4
pattern with `v5`.

## Offline inference and efficiency

Supply one frozen test snapshot and provision the requested GGUF:

```sh
NTA_RESULTS_DIR=./results/local-evaluation venv/bin/python src/eval.py e2b_distilled_v4
NTA_RESULTS_DIR=./results/local-evaluation venv/bin/python src/eval.py e2b_distilled_v5
```

The committed evaluator requires CoAP/MQTT rows, and TCP rows for v4 and v5.
It sends prepared user content verbatim, serves one model at a time, and writes
predictions, metrics, a Markdown report, and significance output. Paired
comparisons require identical ordered protocol/content/ground-truth rows;
misaligned caches are ignored. A missing GGUF is skipped, and an invocation with
no usable aligned results fails. Select explicit arms to make the requested
scope clear.

Evaluation defaults to four concurrent requests and a 32,768-token server
context; Nemotron has a 16,384-token/two-slot override. The dedicated efficiency
tool instead sends requests sequentially with the recorded 16,384-token
settings. These are different latency workloads. `--parallel 1` changes
evaluation concurrency, not the context size, and does not guarantee identical
results across different models, runtimes, or hardware.

`venv/bin/python src/measure_perf.py rf_robust_v2_dev nb_robust_v2_dev`
benchmarks the two supported robust CPU arms on held-out inputs: at most 50 CoAP
and 50 MQTT windows, with no TCP windows in this efficiency sample.
`venv/bin/python src/measure_perf.py v4 v5` measures provisioned LLMs.
This tool writes directly to Edge's `results/perf_<key>.json`, including
published filenames; use a disposable experiment checkout for fresh
measurements. Its `gb` key is parity-v1, not robust-v2 GB. Robust-v2 GB has only
the separately scoped 503-window evaluator latency record and no recorded RSS.
RSS sampling requires Linux `/proc` access; the LLM path additionally requires
host `nvidia-smi` and visibility of Docker's host PID. Its RSS helper hardcodes
container `nta-eval`, so retain the default `NTA_LLAMA_CONTAINER` for LLM
efficiency measurements and ensure that name is reserved. Otherwise RSS can be
missing or attributed to another container. The GPU helper reads the first GPU
reported by `nvidia-smi`; isolate that device for attributable memory results.
See the [results index](../docs/results/README.md) for the preserved workloads
and units. Real-device measurement is available through
`src/measure_footprint.py --help`; no physical Pi/Jetson measurements are
published here.

## Live captures and classical runs

Host-side runners require Bash, Python 3, curl, Docker/Compose, and Linux/GNU
utilities including `date`, `realpath`, `sha256sum`, `find`, and `awk`. Go
1.25.5+ is needed to build the capture binary. These tools run on the host even
when the classification services run in containers.

Use the [root setup](../README.md) for service configuration. The classical live
runner starts the CPU sidecar path, validates bundle identities, and uses the
real Go classifier. It defaults to parity-v1. For a new robust-v2 GB run:

```sh
export GB_BUNDLE_DIR=artifacts/gb/robust_v2_dev
export CLASSICAL_ALGORITHM=gb
export GB_LIVE_EXPECTED_ARM=gb_robust_v2_dev
export GB_LIVE_EXPECTED_MODEL_NAME=gb-robust-v2-dev
export GB_LIVE_MODEL_KEY=gb_robust_v2_dev_local_inloop
./run_gb_live_suite.sh --dry-run --runs 1 --scenarios 'tcp_scan'
```

Configure `GB_LIVE_CAPTURE_DB` with a host-reachable PostgreSQL URL matching
the lab credentials/port, and `NTA_DASHBOARD_URL` if needed. For an actual run,
replace `--dry-run` with `--yes-reset`: this explicitly authorizes truncating
`coap_packets` and `llm_classifications` before each scenario/run. The runner
recreates the dashboard, captures predictions, and writes a separate aggregate
key. It refuses to stop an existing llama.cpp service unless
`GB_LIVE_ALLOW_STOP_LLM=1` is explicitly set. RF/NB require matching
`CLASSICAL_ALGORITHM`, bundle, expected arm/name, and a distinct result key;
consult `./run_gb_live_suite.sh --help` and the bundle manifests.

For classifier-independent snapshots, `run_replay_capture_suite.sh` freezes
already-generated packet ranges. Build the capture binary from the repository
root with `go -C iot-dashboard build -o /tmp/capture ./cmd/capture`. Then, from
Edge, provide a no-header ranges file with
`scenario run from_ns to_ns` and a redacted traffic-configuration record:

```sh
NTA_LIVE_CAPTURE_DIR=data/live_captures/my-snapshot \
  ./run_replay_capture_suite.sh --ranges ./data/capture_ranges.tsv \
  --traffic-config ./data/traffic_config.md --dry-run
```

Remove `--dry-run` only after validating the plan. Every range must span an
exact positive multiple of two seconds, and all five scenarios must occur:
`coap_chaos`, `mqtt_dos`, `mqtt_malformed`, `tcp_scan`, `telnet_bf`.
The destination must be new and durable (not under `/tmp`). Use `--db` or
`CAPTURE_DB` for the host database URL. The freezer reads raw packets without
inference and records source/configuration hashes.

`run_raw_capture_benchmark.sh N` is an advanced traffic driver for that freezer.
It requires separately started broker/database/gateway services, ingestion with
`LLM_ENABLED=false`, and a built capture binary. Its internal SQL check
currently assumes PostgreSQL user `postgres` and database `iotdb`; do not
assume arbitrary credential/database overrides are supported. It does not create
a complete isolated lab on its own. Set `NTA_LIVE_CAPTURE_DIR` to a new durable
destination before invoking it. Unlike the freezer, this driver actively starts
and stops traffic generators; use a lab reserved for the capture experiment.

Replays belong outside immutable source directories. For example, replay the
tracked robust GB bundle and keep outputs separate from published records:

```sh
venv/bin/python src/aggregate_runs.py coap_chaos --replay gb \
  --gb-factory gb_robust:load_predictor --gb-model-dir artifacts/gb/robust_v2_dev \
  --capture-glob 'data/live_captures/my-snapshot/coap_chaos_run*.jsonl' \
  --model-key gb_robust_v2_dev_local_replay \
  --replay-dir results/local-replays/gb_robust_v2_dev \
  --output results/local-evaluation/coap_chaos_gb_replay.json
```

Use the same ordered capture corpus for cross-model comparisons. The published
classical comparison and its retrospective-development restrictions are
documented in [the per-class report](CLASSICAL_ROBUST_V2_PER_CLASS_METRICS.md).
For the existing CSV/TeX tables, run
`python3 scripts/export_paper_results.py --check` from the repository root;
this verifies included aggregate records without rerunning missing raw evidence.
