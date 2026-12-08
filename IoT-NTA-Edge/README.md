# IoT-NTA-Edge

IoT-NTA-Edge contains the training, evaluation, and classical controls for the
[edge lab](../README.md). Each classifier consumes the rendered two-second
traffic window produced by the Go dashboard. Protocol routing selects a CoAP,
MQTT, or TCP prompt/model; classifiers do not receive additional database-only
features.

The repository contains the implementation and a compact set of reviewed
results. Original training snapshots and LLM weights are external inputs.
Passing source tests validates software contracts; it does not rerun the
paper's trained models or reproduce its original live campaigns.

## Experiments and scope

- **v4:** Gemma 4 31B teacher traces distilled into the E2B student for CoAP,
  MQTT, and TCP. The TCP windows are those of v5; the first v4 (June 2026) was
  trained on CoAP/MQTT only.
- **v5:** audited CoAP/MQTT targets plus an E4B-distilled TCP arm for TCP Scan and
  Telnet Brute Force.
- **Classical controls:** per-protocol Gradient Boosting, Random Forest, and
  GaussianNB operating on features parsed from the same rendered windows.

The tracked classical bundles include the parity-v1 reference and
`robust_v2_dev` GB/RF/GaussianNB controls. Robust-v2 controls remain
`development_only: true` and `headline_eligible: false`. They were developed
after earlier live failures were inspected; their evidence is not prospective
confirmation or a zero-shot TCP result.

The [published comparison](CLASSICAL_ROBUST_V2_PER_CLASS_METRICS.md) uses
1,348 aligned windows: GB predictions persisted by the Go path and RF/GaussianNB
artifact replays on those exact windows. The
[Go-results report](CLASSICAL_ROBUST_V2_GO_RESULTS.md) separates this comparison
from historical independent deployments. MQTT and TCP have attack-only ground
truth in the aligned cohort, so their scores describe subtype discrimination.

## Start here

| Task | Documentation |
|---|---|
| Start the simulator, gateway, database, and dashboard | [Repository setup](../README.md) |
| Prepare a Python environment; train or evaluate an arm | [Pipeline runbook](PIPELINE.md) |
| Provision checkpoints, GGUFs, or classical bundles | [Models](../docs/MODELS.md) |
| Understand dataset sources and missing frozen inputs | [Datasets](../docs/DATASETS.md) |
| Inspect or regenerate the compact CSV/TeX results | [Published results](../docs/results/README.md) |
| Review robust GB or RF/GaussianNB training policies | [GB policy](GB_ROBUST_V2.md), [RF/NB policy](RF_NB_ROBUST_V2.md) |

## Verify the source

From this directory, use Python 3.12 and the small CPU environment:

```sh
python3.12 -m venv venv
venv/bin/python -m pip install -r requirements.gb-sidecar.txt -r requirements-dev.txt
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -m pytest -m offline -p no:cacheprovider -q
venv/bin/python -m pip check
```

The full offline suite needs the classical numerical dependencies as well as
pytest. It uses synthetic/unit fixtures and skips checks that require absent
frozen inputs. It requires no GPU or running stack. Live checks are opt-in:

```sh
NTA_DASHBOARD_URL=http://127.0.0.1:8085 venv/bin/python -m pytest -m live -q
```

The live command requires a configured, running lab with traffic and
classifications. It is not a substitute for the five-scenario benchmark.

## Source map

`src/pipeline_config.py` and `src/llama_runtime.py` define portable paths and
the LLM arm registry. `prepare_data.py`, `distill_traces.py`,
`fix_v3_targets.py`, `train.py`, `merge.py`, and `export_gguf.py` implement
the versioned training stages. `eval.py`, `metrics.py`, and `stats.py`
provide offline scoring and aligned statistical comparisons.

`gb_features.py`, `gb_baseline.py`, `gb_robust.py`, and
`classical_robust.py` implement the classical controls; `gb_sidecar.py`
serves them to Go. The three committed runners are
`run_gb_live_suite.sh`, `run_raw_capture_benchmark.sh`, and
`run_replay_capture_suite.sh`; their prerequisites and output boundaries are
in the [runbook](PIPELINE.md#live-captures-and-classical-runs).

For existing paper summaries, run
`python3 scripts/export_paper_results.py --check` from the repository root.
The public package excludes raw captures/predictions and the unrecovered
original LLM live series. Real-device Pi/Jetson latency and energy measurements
are not included.
