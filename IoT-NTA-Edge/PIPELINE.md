# IoT-NTA-Edge v4/v5 training and offline evaluation

This runbook covers the source-only pipeline used for the two versioned E2B experiments:

- **v4** distills Gemma 4 31B teacher traces into the E2B student for CoAP and MQTT.
- **v5** reuses the audited CoAP/MQTT targets and adds an E4B-distilled TCP arm for TCP Scan and
  Telnet Brute Force.

Datasets, base checkpoints, adapters, merged checkpoints, GGUFs, cached predictions, and reports are
generated or separately licensed inputs. They are intentionally excluded from Git. The commands below
fail closed when a required input is absent; they do not download or silently substitute training data.

## Environment

Run commands from `IoT-NTA-Edge/` with Python 3.12 and a CUDA-capable PyTorch installation:

```bash
python3.12 -m venv venv
venv/bin/pip install --no-cache-dir torch==2.10.0 \
  --index-url https://download.pytorch.org/whl/cu128
venv/bin/pip install --no-cache-dir -r requirements.lock.txt
venv/bin/pip install -r requirements-dev.txt
```

The source tree supplies portable defaults. Override local storage without editing code:

| Variable | Default | Purpose |
|---|---|---|
| `NTA_EDGE_ROOT` | repository `IoT-NTA-Edge/` directory | pipeline root |
| `NTA_WORKSPACE_ROOT` | parent of `IoT-NTA-Edge/` | Docker mount and sibling model root |
| `NTA_DATA_DIR` | `IoT-NTA-Edge/data/` | prepared JSONL inputs and reports |
| `NTA_RESULTS_DIR` | `IoT-NTA-Edge/results/` | evaluation output |
| `NTA_BASE_MODEL` | `IoT-NTA-Edge/base/gemma-4-E2B-it/` | local Hugging Face E2B checkpoint |
| `NTA_TRAINER_DATA` | sibling `IoT-NTA-Trainer/data/` | optional legacy CoAP/MQTT source |
| `NTA_CAPTURE_DIR` | `data/sim_captures/` | separately prepared labeled captures |
| `NTA_GGUF_DIR` | `IoT-NTA-Edge/NTA-Final-GGUF/` | exported GGUF directory |
| `NTA_LLAMA_CPP` | auto-detected sibling/user checkout | llama.cpp conversion tools |
| `NTA_LLAMA_IMAGE` | official llama.cpp CUDA server image | offline-evaluation server image |
| `NTA_LLAMA_PORT` | `8082` | throwaway evaluation-server port |

Every artifact-producing command requires a safe explicit suffix such as `NTA_VER=_v4` or
`NTA_VER=_v5`. Protocol selection is also explicit in the examples so a TCP input cannot be omitted
from a v5 run by accident.

## Input contract

Prepared files are newline-delimited JSON. A supervised row has this shape:

```json
{
  "messages": [
    {"role": "user", "content": "<protocol prompt>\n\n<FLOW_START>..."},
    {"role": "assistant", "content": "{\"Explanation\": \"...\", \"Label\": \"...\"}"}
  ],
  "meta": {"label": "CoAP Amplification", "protocol": "coap", "subtype": "..."}
}
```

The Python prompt constants must remain byte-identical to
`../iot-dashboard/internal/classify/prompt.go`. Tests enforce that train/serve contract. The public
repository does not redistribute the source datasets; provide inputs only when their licenses and
provenance permit it.

## Optional base split preparation

`prepare_data.py` deduplicates exact window text, drops label conflicts, creates deterministic
65/15/20 class-stratified splits, and checks that train/validation/test bodies do not overlap.

For CoAP and MQTT, point it at the legacy source and separately prepared captures:

```bash
NTA_PROTOS=coap,mqtt venv/bin/python src/prepare_data.py
```

For the v5 TCP source, provide `tcp_scan.jsonl` and `tcp_telnet.jsonl` in `NTA_CAPTURE_DIR` and build
only that arm:

```bash
NTA_PROTOS=tcp venv/bin/python src/prepare_data.py
```

The historical v5 result used its frozen 207-window TCP source. Rebuilding from a different capture
population creates a new experiment and must not be presented as reproduction of that denominator.

## v4: 31B-to-E2B distillation

The 31B teacher GGUF is registered as `gemma4_31b_q4` in `src/llama_runtime.py`. Stop any service
using the GPU, then distill the two protocol arms:

```bash
NTA_VER=_v4 NTA_PROTOS=coap,mqtt NTA_TEACHER=gemma4_31b_q4 \
  venv/bin/python src/distill_traces.py
```

Distillation pre-truncates each window with the same token-budget code used by training, performs
strict JSON and exact-label rejection sampling, and records teacher/fallback provenance. Apply the
reviewed v4 target repairs from the versioned `.raw.jsonl` copies:

```bash
NTA_VER=_v4 venv/bin/python src/fix_v3_targets.py
```

Train, merge, and export:

```bash
NTA_VER=_v4 NTA_PROTOS=coap,mqtt venv/bin/python src/train.py
NTA_VER=_v4 venv/bin/python src/merge.py
NTA_VER=_v4 venv/bin/python src/export_gguf.py
```

## v5: add the TCP arm

Supply the already-audited CoAP/MQTT targets as `coap_train_v5.jsonl` and
`mqtt_train_v5.jsonl`. Distill only the newly prepared TCP split with the E4B teacher:

```bash
NTA_VER=_v5 NTA_PROTOS=tcp NTA_TEACHER=e4b_base_q4 \
  venv/bin/python src/distill_traces.py
```

Verify that all three versioned training files are present, then build the TCP-aware artifact:

```bash
NTA_VER=_v5 NTA_PROTOS=coap,mqtt,tcp venv/bin/python src/train.py
NTA_VER=_v5 venv/bin/python src/merge.py
NTA_VER=_v5 venv/bin/python src/export_gguf.py
```

Training preserves completion-only loss, the published QLoRA hyperparameters, deterministic shuffling,
and the v5 CoAP-amplification/Telnet class weights. Missing selected datasets are fatal, and the final
partial gradient-accumulation group is stepped rather than discarded.

## Offline evaluation

Provide held-out `data/{coap,mqtt,tcp}_test.jsonl` files from one frozen snapshot. The evaluator
rejects empty inputs, stale/misaligned cached rows, and request failures. It serves one GGUF at a time
through a throwaway llama.cpp container and writes ignored outputs under `results/`:

```bash
python3 src/eval.py e2b_distilled_v4
python3 src/eval.py e2b_distilled_v5
```

The report includes per-class precision/recall/F1, CoAP benign false-alarm rate, MQTT subtype recall,
TCP Scan and Telnet Brute Force recall, confidence intervals, latency, strict snapshot alignment,
deployment gates, and paired McNemar comparisons when aligned reference rows are available. A test-set
change defines a new evaluation snapshot; do not combine cached rows from different snapshots.

## Source-only verification

These checks require no private data, cached predictions, GPU, or live Docker stack:

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -m pytest -m offline -p no:cacheprovider -q
venv/bin/python -m pip check
```

Generated paths are ignored by the repository. Before publishing a source commit, confirm that no
`data/`, `results/`, base model, adapter, merged checkpoint, or GGUF file is staged.
