# Compact paper results

This package publishes 26 source JSON records, generated CSV/TeX tables, and a
SHA-256 manifest. It preserves the available evidence for the classical
comparison and model/system efficiency. It does not supply a complete
reproduction of the paper's original LLM live-accuracy series.

## Published source records

All source records below are under [`IoT-NTA-Edge/results`](../../IoT-NTA-Edge/results/).
The five GB aggregates retain persisted Go-path predictions. The ten RF and
GaussianNB aggregates are artifact replays on the same ordered GB windows.

```text
aggregate_coap_chaos_gb_robust_v2_dev_inloop.json
aggregate_mqtt_dos_gb_robust_v2_dev_inloop.json
aggregate_mqtt_malformed_gb_robust_v2_dev_inloop.json
aggregate_tcp_scan_gb_robust_v2_dev_inloop.json
aggregate_telnet_bf_gb_robust_v2_dev_inloop.json
aggregate_coap_chaos_rf_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_mqtt_dos_rf_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_mqtt_malformed_rf_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_tcp_scan_rf_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_telnet_bf_rf_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_coap_chaos_nb_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_mqtt_dos_nb_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_mqtt_malformed_nb_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_tcp_scan_nb_robust_v2_dev_on_gb_robust_v2_live.json
aggregate_telnet_bf_nb_robust_v2_dev_on_gb_robust_v2_live.json
metrics_gb_robust_v2_dev.json
perf_rf_robust_v2_dev.json
perf_nb_robust_v2_dev.json
perf_base.json
perf_v4.json
perf_v5.json
perf_e4b.json
perf_gemma4_31b.json
perf_qwen36_27b.json
perf_nemotron30b.json
system_resources.json
```

## Classical comparison and denominators

The shared cohort contains 1,348 two-second windows: 328 CoAP benign, 420 CoAP
amplification, 225 MQTT DoS, 225 MQTT malformed, 75 TCP scan, and 75 Telnet brute
force. Each of the five scenarios has five repetitions. The RF/NB results are
retrospective controls aligned to the GB captures; they are not additional
independent Go deployments. All three arms retain `robust_v2_dev` identities,
`development_only: true`, and `headline_eligible: false` wherever those fields
occur in the source records. These restrictions also apply to the aggregate
records, whose original schema does not contain those flag fields.

The four named CoAP intensities contain 419 attack windows: 97 flood, 108 mid,
105 low, and 109 stealth. A retained 420th attack window has `benign` intensity
metadata and is excluded only from the named-intensity table. GB and RF score
419/419 across those four intensities but 419/420 across all amplification
windows. GaussianNB scores 325/419 and 326/420 respectively. Every arm has zero
false positives among the 328 CoAP-benign windows. MQTT/TCP contain no benign
windows in this cohort, so their recall measures attack-subtype discrimination.

The [per-class report](../../IoT-NTA-Edge/CLASSICAL_ROBUST_V2_PER_CLASS_METRICS.md)
provides the detailed aligned results. The
[Go-results report](../../IoT-NTA-Edge/CLASSICAL_ROBUST_V2_GO_RESULTS.md) also
retains historical observations from independent RF/NB deployments, clearly
labelled as a different cohort with local-only supporting records. These
independent results are not inputs to the generated public comparison tables.

## Efficiency scopes and units

RF and GaussianNB CPU performance records use 100 held-out CoAP/MQTT windows in
fresh workers. Latency includes feature extraction and prediction and excludes
one-time bundle loading. They report milliseconds, artifact KiB, and peak worker
RSS MiB.

GB has no separately persisted robust-v2 performance record. Its published
frozen-test metrics supply latency over 503 windows and 180,941 artifact bytes
(176.70 KiB). Rounded p50/p95/p99 are 0.4/0.5/0.6 ms. Its worker RSS was not
recorded. This different workload is labelled separately in the CPU export;
missing RSS stays missing. The GB file's offline classification metrics are
preserved for provenance but are not used as live accuracy. CPU timings do not
measure the end-to-end Go/HTTP/database path, and classical inference has no
token-throughput or VRAM metric.

The seven LLM performance records each cover 100 windows and retain their arm,
context, parallelism, token-throughput, latency, memory, and GGUF-size fields.
Nemotron uses parallelism 2; the other records use 4. Source `_gb` memory fields
retain their original names, while `gguf_gib` explicitly denotes GiB; exports
must not silently relabel these units or combine total GPU use with model-only
GPU use. These performance records do not establish LLM live attack recall.

`system_resources.json` is a separate v5 stack measurement, not a per-model
classical CPU benchmark. It records 39 samples, idle/load phase statistics,
component CPU and RAM, and GPU baseline/load values. Its historical dashboard
label describes a five-second classifier loop; the classified traffic window
width remains two seconds. Component CPU percentages use 100% for one fully
used core; core equivalents, MiB, and GiB are kept distinct. The simulator is a
workload generator outside the core stack and has no recorded idle statistics.

## Excluded and deferred evidence

The current 35 LLM scenario aggregates contain two-run frozen replays, and the
original live source records were not recovered. For example, the current v5
CoAP replay reports 97.1% recall, 10.87% FAR, and 60% stealth recall, whereas
paper Table 5 reports 94.5%, 0.7%, and 27.3%. Those replay aggregates are excluded
from this package rather than substituted for the paper's live series.

The existing significance output compares v8 and older classical controls; it
does not establish v4/v5 or robust-v2 significance. Existing exported tables mix
historical live, offline, and replacement-replay cohorts and are not reused.
Cached offline outputs with 383, 424, or 503 rows are separate evaluations;
apart from the explicitly scoped GB timing source above, they are not included.

Raw predictions, captures, server logs, replay directories, pilots, incomplete
runs, training snapshots, model weights, and `FineTuning_RLVF` are outside this
publication. Dataset redistribution and model acquisition belong to the
separately deferred reproducibility work.

## Paper-reported classical values

`paper_table5_nb.json`, `paper_table5_rf.json`, and `paper_table5_gb.json` under
`IoT-NTA-Edge/results` transcribe the GaussianNB, RF, and GB columns of paper
Table 5 (recall and CoAP benign FAR, in percent). They come from an older run
whose captures, predictions, and window counts were not recovered, so they carry
no denominators, intervals, or hashes. They are not among the 26 source records
above, are not exporter inputs, and are not hashed in the manifest.

## Paths, provenance, and verification

Absolute workstation prefixes in the selected records are normalized to paths
relative to the repository root. Existing relative paths retain their original
context (for example, an artifact filename may be relative to its bundle).
References to excluded captures, replays, and model files are provenance
identifiers, not promises that those files exist in the public checkout or
download links. Capture/model SHA-256 values, counts, numeric measurements, arm
identities, and evaluation scopes are preserved. Sanitizing a JSON path changes
that JSON file's own digest; the publication manifest hashes the distributed
bytes, while embedded hashes continue to identify the original evidence.

The standard-library exporter uses an explicit source list and emits
`classical_recall`, `coap_intensity`, `cpu_efficiency`, `llm_efficiency`, and
`system_resources` as both CSV and TeX under [`tables/`](tables/). Each export
retains its source and measurement context. [`manifest.json`](manifest.json)
records SHA-256 digests and byte sizes for the 26 sources, ten tables, this
index, and the two classical reports; it does not hash itself.

From the repository root, regenerate the tables and manifest with:

```sh
python3 scripts/export_paper_results.py
```

Verify source invariants, paths, generated tables, and the manifest without
changing files:

```sh
python3 scripts/export_paper_results.py --check
```

These checks reproduce the published summaries from the included records.
They cannot rerun inference or independently reconstruct raw-capture audit
claims without the excluded models and inputs.
