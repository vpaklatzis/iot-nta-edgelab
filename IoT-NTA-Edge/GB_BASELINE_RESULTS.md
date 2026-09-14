# Gradient Boosting baseline: final evidence record

## Historical record and public checkout

This document preserves the parity-v1 experiments and their original numerical
results. Its uses of "headline" and "paper-facing" describe that experiment's
baseline policy, not the later aligned robust-v2 comparison. The
[published results index](../docs/results/README.md) identifies the available
aggregate sources and the cohorts they support; the canonical replay, raw
predictions, and most `results/gb_*` records named below are historical external
evidence, not files included in the public checkout.

The parity-v1 classical bundles and manifests are included under
[`artifacts/gb/parity_v1`](artifacts/gb/parity_v1/). For current setup and model
availability, use [model acquisition](../docs/MODELS.md) and the
[pipeline guide](PIPELINE.md). Dataset lineage and the limits of the historical
split audit are documented in [data sources](../docs/DATASETS.md).

This record reports the parity-safe Gradient Boosting (GB) arm added for the classical-ML
comparison. Its headline input is the same rendered two-second window text supplied to an LLM:
the concrete flow summary and flow block only. It does not read database-only columns, raw IP
identities, CoAP URI paths, TTLs, or labels embedded outside that representation.

The headline arm is one closed-set classifier per routed protocol. CoAP retains the existing
Other label; no Simple/Observe/Multicast labels from the reference paper are invented.

## Training and leakage controls

- Frozen splits only: CoAP 731/110/146, MQTT 772/179/237, TCP 390/90/120
  train/validation/test windows.
- The stored split audit passes with zero exact full-window train/test overlap.
- Model selection uses train+validation only. It performs five-fold grouped CV with train-fold-only
  Pearson one-vs-rest screening at absolute correlation at least 0.30, iterative VIF pruning to at
  most 5, median imputation, min--max scaling, and inverse-frequency sample weights.
- Selected headline GB features:

  - CoAP: has_coap_marker, visible_duration_s, resp_from_5683_n,
    resp_from_5683_share, request_client_n, visible_src_host_n,
    visible_src_port_n, len_min, len_max.
  - MQTT: duration_s, rate_pps, tcp_len_min, tcp_len_max, tiny_pct,
    rate_ELEVATED, tiny_HIGH, msg_CONNECT_HEAVY, keepalive_present.
  - TCP: duration_s, rate_pps, targeted_port_n, top_port, ports_FEW,
    top_port_is_2323.

The full Pearson/VIF trace is in **results/gb_feature_selection.json**; model bundles and their
manifest are in **artifacts/gb/parity_v1**.

The selected deterministic GB settings are CoAP: 100 estimators, learning rate 0.05, depth 2,
leaf size 1; MQTT: 200, 0.10, 2, 1; TCP: 100, 0.10, 2, 1. Every fit uses seed 42.

## Offline frozen-test results

Per-protocol metrics are the headline. The 503-row combined value is shown only as an aligned
diagnostic because protocols have different class sets and supports.

| Protocol | Class | Precision | Recall | F1 | Support |
|---|---:|---:|---:|---:|---:|
| CoAP | Benign | 1.000 | 1.000 | 1.000 | 45 |
| CoAP | CoAP Amplification | 1.000 | 1.000 | 1.000 | 80 |
| CoAP | Other | 1.000 | 1.000 | 1.000 | 21 |
| MQTT | Benign | 0.790 | 0.800 | 0.795 | 80 |
| MQTT | MQTT DoS | 0.872 | 0.962 | 0.915 | 78 |
| MQTT | MQTT Malformed Data | 0.871 | 0.772 | 0.819 | 79 |
| TCP | TCP Scan | 1.000 | 1.000 | 1.000 | 60 |
| TCP | Telnet Brute Force | 1.000 | 1.000 | 1.000 | 60 |

- CoAP: macro-F1/weighted-F1/MCC = 1.000/1.000/1.000; strict CoAP-benign FAR = 0/45,
  with Wilson/rule-of-three 95% CI [0, 0.0667].
- MQTT: macro-F1 = 0.8430, MCC = 0.7674. The known token-consistent subset has DoS recall
  0.9787 and Malformed recall 0.7966; the representation-conflicted windows are retained rather
  than discarded from the raw headline.
- TCP: macro-F1/MCC = 1.000/1.000.
- Aligned 503-row diagnostic: accuracy 0.9264, macro-F1 0.9433, balanced accuracy 0.9437,
  MCC 0.9121.

The MQTT confusion counts are: Benign -> 64 Benign, 9 DoS, 7 Malformed; DoS -> 1 Benign,
75 DoS, 2 Malformed; Malformed -> 16 Benign, 2 DoS, 61 Malformed. CoAP and TCP are diagonal
on this frozen test. The complete shared-label confusion is in **results/metrics_gb.json** and the
human-readable output is **results/report_gb.md**.

Five-fold train+validation CV macro-F1 is 1.0000 +/- 0.0000 (CoAP), 0.7865 +/- 0.0162
(MQTT), and 1.0000 +/- 0.0000 (TCP).

One-vs-rest held-out ROC/AUC is 1.000 for every CoAP and TCP class; MQTT AUC is 0.9055
(Benign), 0.9699 (DoS), and 0.9442 (Malformed). Curves and thresholds are stored in
**results/gb_roc.json**.

## Classical controls and paired LLM comparison

The paper-inspired controls share frozen windows, preprocessing, selection, and inverse-frequency
weights:

| Algorithm | Aligned macro-F1 | MCC |
|---|---:|---:|
| Gradient Boosting | 0.9433 | 0.9121 |
| Random Forest | 0.9260 | 0.8858 |
| Gaussian Naive Bayes | 0.8513 | 0.7916 |

On the same ordered 503-window snapshot, freshly replayed LLM predictions allow valid McNemar
pairing. GB versus E2B base has b/c = 177/23, continuity-corrected chi-square McNemar
p = 2.81e-27, and paired accuracy difference
of +0.3062 [0.2584, 0.3559]. GB versus E4B has b/c = 105/23, continuity-corrected chi-square
McNemar p = 8.10e-13, and difference
of +0.1630 [0.1213, 0.2068]. These statistics are not used to conceal protocol differences; the
per-protocol table above remains the main result.

## Canonical raw-capture replay

Every arm receives the same immutable canonical corpus
**data/live_captures/2026-07-10-canonical-gb01**: two runs per scenario, with source hashes carried
into every keyed aggregate and strict alignment enforced before paper export.

| Scenario / class | GB recall | Count | CI / note |
|---|---:|---:|---|
| CoAP Amplification | 1.000 | 69/69 | run bootstrap [1.000, 1.000] |
| CoAP flood / mid / low / stealth | 1.000 | 19/19, 23/23, 22/22, 5/5 | Wilson; stealth is low-N |
| Strict CoAP-benign FAR | 0.413 | 19/46 | Wilson [0.2829, 0.5566] |
| MQTT DoS | 0.000 | 0/47 | Wilson [0, 0.0756] |
| MQTT Malformed Data | 0.978 | 45/46 | run bootstrap [0.9565, 1.000] |
| TCP Scan | 1.000 | 32/32 | run bootstrap [1.000, 1.000] |
| Telnet Brute Force | 1.000 | 31/31 | run bootstrap [1.000, 1.000] |

The strict FAR is intentionally not softened: all 19 GB alerts occur in majority-Benign windows
that contain amplification packets. The separate composition diagnostic is pure benign 0/27 alerts
and mixed-with-amplification 19/19 alerts. The headline remains 19/46 because that is the predeclared
window-label denominator.

The MQTT DoS failure is a real distribution-shift result. Frozen MQTT-DoS windows range from 2 to
195 pkt/s; canonical DoS windows range from 125 to 2006 pkt/s. The selected rate_ELEVATED token is
off above its training threshold, and GB routes the unseen high-rate region to Benign. The model was
not retrained on the capture corpus. LLM arms classify all 47 of these same rendered DoS windows.

## Cost and scope

- Fresh CPU worker, persisted bundle already loaded: p50/p95 = 0.4378/0.6462 ms per window,
  including extraction plus prediction.
- Model-bundle artifact = 186.8 KiB; worker peak RSS = 188.4 MiB.
- GB has no meaningful VRAM, generated-token throughput, zero-shot, or natural-language-explanation
  field; the paper renders those as unavailable, not zero.
- GB-rich is explicitly unavailable, not silently replaced: no immutable raw packet archive has a
  verified mapping to every frozen window. The **results/gb_rich_status.json** artifact records this.

## Optional Go in-loop deployment

Phase 4 was subsequently approved and implemented without changing the paper-facing canonical replay
comparison. Docker Compose now provides a profile-gated `gb-classifier` CPU sidecar. The Go dashboard
still owns the two-second windowing, `MQTT > TCP > CoAP` routing, byte-identical prompt construction,
database persistence, and high-water mark; only inference is delegated to the
sidecar's strict `POST /predict` contract. The sidecar loads the same immutable
`artifacts/gb/parity_v1` sklearn bundles and exact `gb_features.py` parser used offline. It fails
closed on invalid protocol labels, probabilities, schema versions, malformed windows, and model
integrity failures.

The current public dashboard exposes monitoring and classification, without an
operator mitigation API or an automatic classifier-to-gateway enforcement hook.
Gateway control is a separate MQTT interface; see the
[gateway guide](../coap-mqtt-gateway/README.md).

`run_gb_live_suite.sh` deploys the core services plus the `gb` profile without llama.cpp, stops and
recreates the dashboard around every acknowledged table reset, runs any subset of all five traffic
scenarios, rejects mixed/non-GB database rows, captures the deployed predictions, and writes a
separate `gb_inloop` aggregate so it cannot overwrite canonical replay results.

An end-to-end TCP-scan smoke run on 2026-07-10 produced 15/15 correct windows (recall 1.000; one-run
Wilson 95% CI [0.7961, 1.000]), zero ground-truth/heuristic disagreements, and only
`model_name=gb-parity-v1` rows. After disabling Nagle delay on the sidecar connection, measured
latency over those 15 live windows was 1.0 ms Go-to-sidecar p50 and 1.6 ms p95; sklearn
extraction-plus-inference was 0.816/1.361 ms p50/p95. Mean selected-class confidence was 0.9991.

The same deployed path was then exercised once on every configured scenario:

| Scenario / class | Correct | Recall | Wrong-label destination |
|---|---:|---:|---|
| CoAP Benign | 66/66 | 1.000 | -- |
| CoAP Amplification | 84/84 | 1.000 | -- |
| MQTT DoS | 0/45 | 0.000 | 45 Benign |
| MQTT Malformed Data | 45/45 | 1.000 | -- |
| TCP Scan | 15/15 | 1.000 | -- |
| Telnet Brute Force | 0/15 | 0.000 | 15 TCP Scan |

Strict CoAP-benign FAR was 0/66 (one-run Wilson/rule-of-three upper bound 0.0455), and every one of
the 270 captured windows agreed with the live attack-presence heuristic label. The CoAP FAR cannot be
naively equated with the canonical replay's majority-label FAR: the current capture tool correctly
keeps mixed benign-decoy/amplification windows in the attack class, while the immutable canonical
corpus preserves its older labels for cross-arm alignment. The MQTT-DoS and Telnet failures are real
live-distribution weaknesses and reproduce the intended representation/transfer stress rather than
being hidden.

The auditable all-scenario artifacts are in
`results/live_gb_inloop/one-run-all-20260710-v2/` and the five
`results/aggregate_<scenario>_gb_inloop.json` files. These are one-run deployment validation results;
their Wilson intervals are not a replacement for the multi-run, capture-aligned paper comparison.

The correct conclusion is conditional. GB is the preferred cheap closed-set detector for the exposed
CoAP signature and performs perfectly on the frozen TCP classes. The LLM still supplies explanations,
some zero-shot class behavior, and better observed robustness to the high-rate MQTT transfer case. GB
now also has a validated optional Go in-loop deployment path, while the LLM remains the default Compose
backend and the paper-facing GB numbers remain explicitly identified as frozen-window replay.

Post-baseline robustness work is tracked separately in **GB_ROBUST_V2.md**. That development-only
arm fixes the already-observed MQTT-DoS and Telnet live failures by protecting prompt-semantic features
and regularizing the trees, but it is explicitly post-hoc, has a measurable MQTT-benign trade-off, and
is not eligible to replace the parity-v1 headline until fresh campaign-grouped confirmation succeeds.
