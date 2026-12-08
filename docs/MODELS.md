# Model acquisition and deployment

The repository includes the reviewed classical bundles, but not LLM weights,
adapters, or merged training checkpoints. Run acquisition commands from the
repository root. Follow the linked providers' model cards, access requirements,
and license terms; this guide does not grant additional redistribution rights.
Keep credentials out of Git and shell command arguments.

## Included CPU bundles

`CLASSIFIER_BACKEND=gb` selects the dashboard's classical HTTP adapter for all
three algorithms. The bundle path and estimator key are a separate selection:

| Model | `GB_BUNDLE_DIR` (relative to `IoT-NTA-Edge/`) | `CLASSICAL_ALGORITHM` | Arm / served model name |
|---|---|---|---|
| Gradient Boosting parity-v1 (default) | `artifacts/gb/parity_v1` | `gb` | `gb` / `gb-parity-v1` |
| Gradient Boosting robust-v2 | `artifacts/gb/robust_v2_dev` | `gb` | `gb_robust_v2_dev` / `gb-robust-v2-dev` |
| Random Forest robust-v2 | `artifacts/rf/robust_v2_dev` | `rf` | `rf_robust_v2_dev` / `rf-robust-v2-dev` |
| GaussianNB robust-v2 | `artifacts/nb/robust_v2_dev` | `nb` | `nb_robust_v2_dev` / `gaussian-nb-robust-v2-dev` |

Set the matching pair in root `.env`, then follow the [CPU quickstart](../README.md#cpu-classification).
The selected bundle is copied into the image at build time, not mounted from
the host. Rebuild/recreate `gb-classifier` after changing the pair. The image
rejects unsupported pairs; the sidecar validates identities and schemas and
compares artifact hashes when the manifest declares them. The legacy parity-v1
manifest has no declared artifact hashes or model name; its served name is
inferred by the compatibility path. Only load trusted joblib bundles: pickle-based deserialization can
execute code, and a matching hash does not establish a publisher's trustworthiness.

The robust-v2 manifests retain `development_only: true` and
`headline_eligible: false`. These are retrospective controls developed after
live failures were inspected, not independently confirmed models. The
[aligned comparison](../IoT-NTA-Edge/CLASSICAL_ROBUST_V2_PER_CLASS_METRICS.md)
uses GB Go-persisted predictions and RF/GaussianNB replays on the same 1,348
windows. It is distinct from separate deployments and frozen-test evaluations.
No promoted `gb_robust_v2` bundle is included. Do not rename a development bundle
to claim that identity.

### Host-side sidecar

For a local Go backend, the Compose-only hostname `gb-classifier` is not a host
endpoint. Use the small CPU environment from [PIPELINE.md](../IoT-NTA-Edge/PIPELINE.md#environments).
From `IoT-NTA-Edge/`, serve a selected bundle on loopback:

```sh
venv/bin/python src/gb_sidecar.py --host 127.0.0.1 --port 8090 \
  --model-dir artifacts/rf/robust_v2_dev --algorithm rf
```

In another terminal, `curl --fail http://127.0.0.1:8090/health` checks bundle
readiness. Start the local Go backend with `LLM_ENABLED=true`,
`CLASSIFIER_BACKEND=gb`, and `GB_CLASSIFIER_URL=http://127.0.0.1:8090`, retaining
its database configuration. See the [dashboard guide](../iot-dashboard/README.md#local-development).
The sidecar is a local lab service, not an authenticated public API.

## Published v5 student

The public [v5 repository](https://huggingface.co/vpaklatzis/NTA-Gemma4-E2B-v5/tree/afcc330ca65fd7fe3fc109ea9e5e8796a6b2b1b7)
contains `NTA-Gemma4-E2B-PerProto-v5-q4_k_m.gguf` (3,427,878,176 bytes).
Its provider SHA-256 matches the local artifact checked during documentation
verification on 2026-09-14. This verifies artifact identity, not every historical
run's provenance. The repository has no model card at that revision; consult
the student model's upstream terms before use or redistribution.

Install the [Hugging Face CLI](https://huggingface.co/docs/huggingface_hub/guides/cli)
in a separate download environment. These commands download several gigabytes:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install huggingface_hub
.venv/bin/hf download vpaklatzis/NTA-Gemma4-E2B-v5 \
  NTA-Gemma4-E2B-PerProto-v5-q4_k_m.gguf \
  --revision afcc330ca65fd7fe3fc109ea9e5e8796a6b2b1b7 \
  --local-dir IoT-NTA-Edge/NTA-Final-GGUF
sha256sum IoT-NTA-Edge/NTA-Final-GGUF/NTA-Gemma4-E2B-PerProto-v5-q4_k_m.gguf
```

Expected SHA-256:
`7f5ff047d05e61d59dbf64ebdc2c5b7415ca126ba497d7250fd0a0931a1e1160`.
Stop if the checksum differs. Compose mounts `IoT-NTA-Edge/NTA-Final-GGUF/`
and selects this filename by default. `EDGE_MODEL_FILE` changes the
filename within that mount; it does not download or convert weights.

The retained local v4 file (retrained in December 2026 with TCP) is
`NTA-Gemma4-E2B-PerProto-v4-q4_k_m.gguf`, SHA-256
`47dc85ea36bf8f6b35f3e1bb460d3cf999a6a974bb2fdfdaa48629a08095c88c`.
It supersedes the June 2026 CoAP/MQTT-only v4, SHA-256
`55cca9e5db55f77e2e5362c6a938480319253447e4b0a5ba8d12c76a6e71dca5`.
No public download location for that exact file is verified here. Obtain the
matching artifact separately, or train/export a new v4 arm using the
[pipeline](../IoT-NTA-Edge/PIPELINE.md#v4-31b-to-e2b-distillation) and the required
external inputs. A newly trained model is not guaranteed to reproduce this hash
or the historical measurements.

## Teachers and reference GGUFs

The table maps the committed [arm registry](../IoT-NTA-Edge/src/llama_runtime.py)
to its default path relative to the repository root. Each source link pins a
provider revision verified against the retained download-cache identity.
Only acquire arms needed for the intended experiment; the files range from
about 3.1 GB to 24.6 GB, before runtime memory overhead.

| Evaluation arm | Default local file | Pinned provider repository |
|---|---|---|
| `e2b_base_q4` | `models_extra/gemma-4-E2B-it-GGUF/gemma-4-E2B-it-Q4_K_M.gguf` | [unsloth/gemma-4-E2B-it-GGUF](https://huggingface.co/unsloth/gemma-4-E2B-it-GGUF/tree/90f9618340396838ee7ff5b0ba2da27da62953d3) |
| `e4b_base_q4` | `models_base/gemma-4-E4B-it-Q4_K_M.gguf` | [unsloth/gemma-4-E4B-it-GGUF](https://huggingface.co/unsloth/gemma-4-E4B-it-GGUF/tree/653803f092503c04a65164346f3208a36e707693) |
| `gemma4_31b_q4` | `models_base/gemma-4-31B-it-Q4_K_M.gguf` | [unsloth/gemma-4-31B-it-GGUF](https://huggingface.co/unsloth/gemma-4-31B-it-GGUF/tree/f130ba51393346288f5862e30e9586b9b021513f) |
| `qwen36_27b_q4` | `models_extra/Qwen3.6-27B-GGUF/Qwen3.6-27B-Q4_K_M.gguf` | [unsloth/Qwen3.6-27B-GGUF](https://huggingface.co/unsloth/Qwen3.6-27B-GGUF/tree/1d6ab03427938c7514519b1a87814fae54fb57c9) |
| `nemotron30b_a3b_q4` | `models_extra/Nemotron-3-Nano-30B-A3B-GGUF/Nemotron-3-Nano-30B-A3B-Q4_K_M.gguf` | [unsloth/Nemotron-3-Nano-30B-A3B-GGUF](https://huggingface.co/unsloth/Nemotron-3-Nano-30B-A3B-GGUF/tree/75e0a0c5ab6d1645eb9b91fea3f9935d52008d64) |

For example, acquire the v5 TCP teacher with the same CLI:

```sh
.venv/bin/hf download unsloth/gemma-4-E4B-it-GGUF \
  gemma-4-E4B-it-Q4_K_M.gguf \
  --revision 653803f092503c04a65164346f3208a36e707693 \
  --local-dir models_base
sha256sum models_base/gemma-4-E4B-it-Q4_K_M.gguf
```

For another arm, use its repository ID, revision from the source link, exact
filename, and parent directory from the table. Provider LFS SHA-256 values
verified on 2026-09-14 are:

| Arm | Expected GGUF SHA-256 |
|---|---|
| `e2b_base_q4` | `9378bc471710229ef165709b62e34bfb62231420ddaf6d729e727305b5b8672d` |
| `e4b_base_q4` | `519b9793ed6ce0ff530f1b7c96e848e08e49e7af4d57bb97f76215963a54146d` |
| `gemma4_31b_q4` | `9fdf3dc8b0384830b4402d151388c140bd8eb2abf8d60588d8224231198254a1` |
| `qwen36_27b_q4` | `5ed60d0af4650a854b1755bd392f9aef4872643dc25a254bc68043fa638392a0` |
| `nemotron30b_a3b_q4` | `0e7f6e51fdd9039928749d07eed9e846dbfd97681646544c5406bcdd788e5940` |

These provider identities match local cache metadata; the reference-model files
were not all rehashed during this documentation update. Filenames or quantizer
labels alone are not sufficient to identify a benchmark artifact.

## HF checkpoint for training

Training, distillation token budgeting, and merging require the HF student
checkpoint and tokenizer, not the quantized GGUF. The retained checkpoint cache
points to [unsloth/gemma-4-E2B-it at revision 4abfca14e6c6bfb5888b80288185b1243fb8d539](https://huggingface.co/unsloth/gemma-4-E2B-it/tree/4abfca14e6c6bfb5888b80288185b1243fb8d539),
the mirror of [Google's Gemma 4 E2B instruction model](https://huggingface.co/google/gemma-4-E2B-it).
The pinned provider API confirms that revision and its full-weight file.
Acquire the complete snapshot so configuration and tokenizer files stay aligned:

```sh
.venv/bin/hf download unsloth/gemma-4-E2B-it \
  --revision 4abfca14e6c6bfb5888b80288185b1243fb8d539 \
  --local-dir IoT-NTA-Edge/base/gemma-4-E2B-it
sha256sum IoT-NTA-Edge/base/gemma-4-E2B-it/model.safetensors
```

Expected provider SHA-256 for `model.safetensors`:
`2db5482b20d746879bb3ef79b5203e9075a2e2b98f54ec7c2f281c1477ddc550`
(10,246,621,918 bytes). `NTA_BASE_MODEL` overrides this local checkpoint directory.
Use a separate CUDA training environment as documented in the runbook; the
download environment is not the training dependency snapshot.

## Runtime and reproducibility limits

Python's `NTA_GGUF_DIR`, `NTA_BASE_MODELS_DIR`, and `NTA_EXTRA_MODELS_DIR`
relocate the registry roots. They do not rewrite Compose bind mounts.
The Python evaluator defaults to container `nta-eval`, host port `8082`, four
parallel requests, and a 32,768-token context. Nemotron uses a two-slot,
16,384-token override. It replaces its named evaluation container when switching
arms; use `NTA_LLAMA_CONTAINER` and `NTA_LLAMA_PORT` to avoid another experiment.
The dedicated efficiency tool and live Compose stack have different settings;
see [offline inference and efficiency](../IoT-NTA-Edge/PIPELINE.md#offline-inference-and-efficiency).

The default CUDA server image tag floats. Record the resolved container digest,
llama.cpp conversion commit, GPU/driver, context/concurrency, file checksums,
and input-snapshot identity with each new measurement. A known model hash alone
does not recover missing datasets, ordered capture windows, or a historical
runtime. See [dataset boundaries](DATASETS.md) and the
[published results provenance](results/README.md) before claiming reproduction.
