# Data sources and input contracts

The repository includes traffic generators, window formatters, training and
evaluation code, classical model bundles, and selected aggregate results.
Training snapshots, third-party packet archives, and historical capture/replay
rows are external inputs. The dataset-snapshot publication planned as commit 8
remains deferred pending provenance and redistribution review; the compact
[results package](results/README.md) does not supply those inputs.

## Attribution

| Source | Relationship to this implementation |
|---|---|
| Belarbi et al., *Gotham Dataset 2025: A Reproducible Large-Scale IoT Network Dataset for Intrusion Detection and Security Research* (2025), [arXiv:2502.03134](https://arxiv.org/abs/2502.03134) | Dataset lineage for packet fields and attack patterns, including CoAP amplification, network scanning, and Telnet brute force. The simulator generates new traffic/envelopes; it does not replay the dataset's raw packets. |
| Aqachtoul et al., *MQTTEEB-D: A Real-World IoT Cybersecurity Dataset for AI-Powered Threat Detection in MQTT Networks*, *Data in Brief* 62, 111897 (2025), [DOI:10.1016/j.dib.2025.111897](https://www.sciencedirect.com/science/article/pii/S2352340925006213) | Lineage for the legacy MQTT window inputs and the MQTT rate/payload signatures used by the simulator and formatter. The implemented class subset is described below. |
| Almeghlef et al., *Machine Learning-Based DoS Amplification Attack Detection against Constrained Application Protocol*, *Applied Sciences* 13(13), 7391 (2023), [DOI:10.3390/app13137391](https://www.mdpi.com/2076-3417/13/13/7391) | Methodological reference for the classical comparison, including feature selection and classifier families. This repository evaluates rendered two-second windows and its own protocol label spaces; it does not reproduce that paper's original dataset or numerical results. |

Follow the source publications to their dataset releases and record the exact
release, files, and checksums used in a new experiment. These citations describe
provenance and methodological influences; they do not establish redistribution
permission for a derived snapshot. The local source READMEs do not provide a
complete redistribution record. The separately maintained Gotham packet
labeller's software license is not a substitute for the dataset's terms.

## Preparing protocol windows

[`prepare_data.py`](../IoT-NTA-Edge/src/prepare_data.py) consumes already rendered
JSONL windows, not arbitrary raw PCAP or CSV files downloaded from a dataset
provider. A complete run requires the following inputs:

| Input location | Required files and fields |
|---|---|
| `--trainer-data` or `NTA_TRAINER_DATA` | `coap_binary_train.jsonl`, `coap_binary_test.jsonl`, `mqtt_multiclass_train.jsonl`, and `mqtt_multiclass_test.jsonl`. Each row has `messages[0].content`; CoAP uses `meta.subtype`, while MQTT uses `meta.label`. Only the selected protocols' files are required. |
| `--capture-dir` or `NTA_CAPTURE_DIR` | Fresh CoAP JSONL with bare formatted flow text in `messages[0].content` and packet-class counts in `meta.label_counts`. All `*.jsonl` files whose names do not start with `tcp_` are treated as CoAP inputs, so keep unrelated JSONL outside this directory. |
| The same capture directory, when TCP is selected | `tcp_scan.jsonl` and `tcp_telnet.jsonl`, with bare formatted text and `meta.label`. |

The legacy input-directory default is a compatibility setting. Supplying
`--trainer-data` or `NTA_TRAINER_DATA` avoids relying on a sibling training
repository. Example from the repository root, after replacing the external
input paths:

```sh
python3 IoT-NTA-Edge/src/prepare_data.py \
  --trainer-data /path/to/legacy-window-inputs \
  --capture-dir /path/to/formatted-training-captures \
  --output-dir IoT-NTA-Edge/data/rebuilt \
  --protocols coap,mqtt,tcp
```

This writes new unversioned `<protocol>_{train,val,test}.jsonl` files in the
chosen output directory. Keep that directory separate from frozen experiment
inputs: rebuilding splits is a new preparation run, not a recovery of an absent
historical snapshot. For TCP-only preparation, `--protocols tcp` requires only
the two TCP files. See the [pipeline guide](../IoT-NTA-Edge/PIPELINE.md) for
subsequent distillation, versioned training, and evaluation commands, and
[model acquisition](MODELS.md) for external language-model files.

## Labels, splitting, and interpretation

Legacy CoAP subtypes map `Benign-CoAP` to `Benign` and retain
`CoAP Amplification`. The hard-negative subtypes `Mirai UDP Flooding`,
`Mirai TCP Flooding`, `TCP Scan`, and `Telnet Brute Force` map to CoAP `Other`.
Legacy MQTT retains only `Benign`, `MQTT DoS`, and `MQTT Malformed Data`;
brute force, publish flooding, and SlowITe are not target classes in this path.
Fresh TCP preparation retains only `TCP Scan` and `Telnet Brute Force`, without
benign TCP training examples.

Fresh CoAP **training preparation** assigns amplification when
`meta.label_counts["CoAP Amplification"] >= 3`, and otherwise assigns benign.
This threshold is distinct from the current live-capture attack-presence rule,
which retains even a one-attack-packet boundary window as amplification. Keep
the labeling rule attached to each corpus rather than silently relabeling
historical observations to merge experiments.

Preparation pools the legacy train and test files with the selected fresh
inputs, strips the legacy prompt wrapper, removes duplicate flow text, drops
text with conflicting labels, and creates new per-class splits with seed 42
(nominally 65% train, 15% validation, 20% test). CoAP amplification is duplicated
in training only. The output attaches the protocol prompt and generated
explanation targets. The check establishes exact rendered-text separation;
it does not establish separation of adjacent windows or underlying campaigns.

The historical classical train/validation rows lack immutable campaign IDs.
Their explicit content-hash grouping fallback therefore remains
`development_only: true` and `headline_eligible: false`. The
[robust-v2 record](../IoT-NTA-Edge/GB_ROBUST_V2.md) describes the separate
campaign-identified audit and promotion requirements. The published aligned
classical cohort contains no benign MQTT or TCP windows, so its corresponding
recalls measure attack-subtype discrimination, not benign-versus-attack
detection.

## Anonymization and provenance boundary

The [Go formatter](../iot-dashboard/internal/classify/formatter.go) replaces
IPv4 strings in rendered flow text with `HOST_A`, `HOST_B`, and subsequent
labels in order of appearance. Ports, relative timing, lengths, flags, and
summary features remain visible. This transformation is limited to the rendered
text: it does not audit raw packet archives, DHCP metadata, arbitrary JSON
metadata, or source-path identifiers for disclosure. Legacy window preparation
does not perform a new general anonymization pass.

A publishable snapshot still needs a reviewed source lineage, identifier
handling, split/campaign audit, and immutable file identities. Anonymized
rendering alone does not establish either campaign independence or dataset
redistribution permission. Until that review is complete, use the public code
with separately obtained inputs and keep the distinction between a new run and
the historical records explicit.
