# RF, GaussianNB, and Gradient Boosting robust-v2-dev: Go-path results

## Status

This document consolidates the five-run live results for the three classical-ML
`robust_v2_dev` bundles:

- `gb_robust_v2_dev` (`GradientBoostingClassifier`)
- `rf_robust_v2_dev` (`RandomForestClassifier`)
- `nb_robust_v2_dev` (`GaussianNB`)

The measurements were produced on 2026-07-10/11 through Docker Compose, the
classical-model sidecar, and the real Go dashboard classification path. They are
deployment-development evidence, not paper-headline confirmation results. Every
bundle manifest sets `development_only: true` and `headline_eligible: false`.
The models were designed after earlier live failures had been inspected, and the
legacy training rows do not have immutable campaign IDs. The current artifacts
must therefore remain labelled `robust_v2_dev`.

The public results package publishes GB's five-run aggregates and RF/GaussianNB
replays on those same 1,348 GB windows. Its primary comparison is the
[exact-window control](#exact-window-cross-model-control), also reported in the
[per-class report](CLASSICAL_ROBUST_V2_PER_CLASS_METRICS.md). The independent
RF/NB deployments, training-domain investigations, and raw capture audits below
are historical observations whose detailed records remain local; their
aggregates and raw inputs are not included in this publication. The
[results index](../docs/results/README.md) lists the complete published file set
and its verification command.

## Experimental path and scope

For each algorithm, the suite ran five repetitions of each approved live
scenario:

1. CoAP chaos: benign traffic plus amplification at flood, mid, low, and stealth
   intensities.
2. MQTT DoS.
3. MQTT Malformed Data.
4. TCP Scan.
5. Telnet Brute Force.

Before every scenario run, the suite reset benchmark state and recreated the
dashboard. The public runner resets `coap_packets` and `llm_classifications`.
The Go service generated the deployed two-second-window representation, routed
the protocol, invoked the selected classical bundle through the sidecar, and
persisted the prediction. Thus these are not offline test-file predictions.

There were 25 runs per algorithm and 75 runs overall. The three independent
deployments produced 4,046 classified windows:

| Arm | CoAP | MQTT | TCP | Total |
|---|---:|---:|---:|---:|
| Gradient Boosting | 748 | 450 | 150 | 1,348 |
| Random Forest | 749 | 450 | 150 | 1,349 |
| GaussianNB | 749 | 450 | 150 | 1,349 |
| **Total** | **2,246** | **1,350** | **450** | **4,046** |

Ground truth agreed with the live audit heuristic for every window. Local
artifact replay reproduced every prediction persisted by the Go/sidecar path:
0/1,348 GB mismatches, 0/1,349 RF mismatches, and 0/1,349 NB mismatches.

The arms were run independently, so their CoAP denominators differ by one or two
timing-boundary windows. The historical table compares per-scenario recall, not
a pooled cross-arm accuracy. The public comparison uses the exact-window replay
control reported below.

## Training comparability

All three arms use the same frozen per-protocol train and validation partitions
and only features parsed from the deployed rendered window representation. No
frozen-test row or live-capture row was used for fitting, feature selection, or
hyperparameter selection. The robust-v2 policies use inverse-frequency sample
weights, protected prompt-visible semantic features, and the paper-style
Pearson/VIF selection process.

This is an algorithm-matched comparison, but it is not three estimators fitted
to one undifferentiated matrix: each protocol has its own model, and selection
and hyperparameters are recorded per arm. The CoAP GB, RF, and NB artifacts are
their respective parity-v1 CoAP models inherited byte-for-byte; robust-v2 did
not retrain or robustify them. The robust-v2 changes apply to the MQTT and TCP
policies.

## Historical independent five-run deployed results

Each cell reports correct/ground-truth windows, recall, and the 95% Wilson
interval. For CoAP benign traffic, the value is false positives/benign windows,
the strict CoAP-only false-alarm rate, and its upper 95% bound. Only the GB
aggregates in this independent-deployment table are included in the public
package. The RF/NB values here use their own separately generated windows, not
the aligned cohort used by the public exports.

| Scenario / class | Gradient Boosting robust-v2-dev | Random Forest robust-v2-dev | GaussianNB robust-v2-dev |
|---|---:|---:|---:|
| CoAP Amplification, all GT attack windows | [419/420 = 0.9976](results/aggregate_coap_chaos_gb_robust_v2_dev_inloop.json), CI [0.9866, 0.9996] | 420/420 = 1.0000, CI [0.9909, 1.0000] | 326/419 = 0.7780, CI [0.7358, 0.8152] |
| Strict CoAP-benign FAR | 0/328 = 0, upper 0.0091 | 0/329 = 0, upper 0.0091 | 0/330 = 0, upper 0.0091 |
| MQTT DoS | [225/225 = 1.0000](results/aggregate_mqtt_dos_gb_robust_v2_dev_inloop.json), CI [0.9832, 1.0000] | 0/225 = 0, CI [0, 0.0168] | 225/225 = 1.0000, CI [0.9832, 1.0000] |
| MQTT Malformed Data | [225/225 = 1.0000](results/aggregate_mqtt_malformed_gb_robust_v2_dev_inloop.json), CI [0.9832, 1.0000] | 225/225 = 1.0000, CI [0.9832, 1.0000] | 225/225 = 1.0000, CI [0.9832, 1.0000] |
| TCP Scan | [75/75 = 1.0000](results/aggregate_tcp_scan_gb_robust_v2_dev_inloop.json), CI [0.9513, 1.0000] | 75/75 = 1.0000, CI [0.9513, 1.0000] | 75/75 = 1.0000, CI [0.9513, 1.0000] |
| Telnet Brute Force | [75/75 = 1.0000](results/aggregate_telnet_bf_gb_robust_v2_dev_inloop.json), CI [0.9513, 1.0000] | 75/75 = 1.0000, CI [0.9513, 1.0000] | 75/75 = 1.0000, CI [0.9513, 1.0000] |

The run-clustered bootstrap interval was [1.0000, 1.0000] for every perfect
attack-class result. For GB's all-window CoAP recall it was [0.9929, 1.0000].
For NB's CoAP recall it was [0.7632, 0.7947]. With only five repetitions, the
Wilson intervals remain useful for showing finite-window uncertainty even when
between-run variance is zero. They treat windows as independent and can be
optimistic when adjacent two-second windows are correlated. Conversely, the
run-clustered bootstrap has only five clusters and collapses to a point for
perfect or uniformly zero results. Both intervals are descriptive rather than
evidence of broad campaign-level generalization.

## Historical independent CoAP amplification by evaluated intensity

These intensity counts belong to the independent deployments. For the published
aligned counts, including GaussianNB's 6/97 flood recall, use the
[per-class report](CLASSICAL_ROBUST_V2_PER_CLASS_METRICS.md#coap-amplification-by-intensity).

| Intensity | Gradient Boosting | Random Forest | GaussianNB |
|---|---:|---:|---:|
| Flood | 97/97 = 1.0000 | 97/97 = 1.0000 | 10/96 = 0.1042 |
| Mid | 108/108 = 1.0000 | 108/108 = 1.0000 | 103/109 = 0.9450 |
| Low | 105/105 = 1.0000 | 105/105 = 1.0000 | 104/105 = 0.9905 |
| Stealth | 109/109 = 1.0000 | 110/110 = 1.0000 | 109/109 = 1.0000 |
| **Evaluated-intensity subtotal** | **419/419 = 1.0000** | **420/420 = 1.0000** | **326/419 = 0.7780** |

The 95% Wilson intervals for GB's flood, mid, low, and stealth rows are
[0.9619, 1.0000], [0.9657, 1.0000], [0.9647, 1.0000], and
[0.9660, 1.0000]. RF has the same first three bounds and [0.9663, 1.0000]
for its 110-window stealth row. NB's corresponding intervals are
[0.0576, 0.1812], [0.8851, 0.9745], [0.9480, 0.9983], and
[0.9660, 1.0000].

The GB subtotal is 419/419 even though its broader CoAP attack recall is
419/420. The extra window is a retained boundary case containing 10 benign
packets and one amplification packet. Attack-presence ground truth labels it
`CoAP Amplification`, but its intensity bucket is `benign`; GB predicted
`Other`. It is therefore part of the all-GT denominator but not flood, mid, low,
or stealth. The 100% result for all four evaluated intensity categories and the
99.76% all-window attack recall are both correct.

## Exact-window cross-model control

Because the three live suites were generated independently, the table above is
not an observation-by-observation paired comparison. As a control, RF and NB
were also replayed retrospectively on the exact 1,348 immutable windows captured
during the GB suite. Alignment checks verified the same ordered capture SHA-256
sequence for all inputs.

This is the public comparison: 328 CoAP-benign windows, 420 CoAP-amplification
windows, 225 MQTT-DoS windows, 225 MQTT-malformed windows, 75 TCP-scan windows,
and 75 Telnet-brute-force windows. Published source filenames are listed in the
[results index](../docs/results/README.md#published-source-records).

| Scenario / class on GB's captured windows | GB deployed Go prediction | RF artifact replay | NB artifact replay |
|---|---:|---:|---:|
| All GT CoAP Amplification | 419/420 | 419/420 | 326/420 |
| Evaluated CoAP intensities | 419/419 | 419/419 | 325/419 |
| Strict CoAP-benign FAR | 0/328 | 0/328 | 0/328 |
| MQTT DoS | 225/225 | 0/225 | 225/225 |
| MQTT Malformed Data | 225/225 | 225/225 | 225/225 |
| TCP Scan | 75/75 | 75/75 | 75/75 |
| Telnet Brute Force | 75/75 | 75/75 | 75/75 |

The RF and NB columns in this control are artifact replays, not RF/NB Go-path
predictions. They isolate the algorithm effect from the small differences in
independently generated live windows. Their conclusions match the separately
deployed Go runs: RF fails MQTT DoS, while NB fails predominantly on CoAP flood.

## Historical independent-deployment failure analysis

### Random Forest: MQTT DoS

RF classified all 225 MQTT-DoS windows as `MQTT Malformed Data`, typically with
approximately P(Malformed)=0.470 versus P(DoS)=0.420. This is a training-domain
and feature-policy failure, not a Go routing, parser, label-map, or sidecar bug:

- The served vector was parsed correctly as `rate_HIGH=1`, `rate_ELEVATED=0`,
  `payload_SMALL=1`, `tiny_HIGH=0`, and `msg_CONNECT_HEAVY=1`.
- Live DoS traffic was approximately 2,001--2,004 packets/s. Train+validation
  DoS reached only 195 packets/s, and all training traffic reached only 246.
- Pearson/VIF selection removed raw `rate_pps` at VIF 10.62.
- The remaining independent `HIGH` and `ELEVATED` indicators do not encode that
  HIGH is the more severe member of the same attack-rate concept.
- The train+validation `HIGH+SMALL` region was sparse and contradictory: one DoS
  row versus 13 benign rows.

The forest therefore followed a poorly supported training interaction under a
large rate-domain shift. Re-running the same artifact cannot repair this result;
the correction requires prospectively designed campaign data and a locked rate
representation.

### GaussianNB: CoAP flood

NB missed 93/419 CoAP attack windows: 86 flood, six mid, and one low; all 93
were predicted as `Other`. Its
robust-v2 bundle inherited the parity-v1 CoAP NB model byte-for-byte. The failure
is again feature-selection/domain shift rather than missing Go-path information:

- Live flood source-port diversity was 38--46, outside the training
  amplification range of 1--19 and within the training `Other` range of 1--60.
- The model therefore treated a source-port proxy as strong `Other` evidence.
- The failed windows still contained the correct rendered semantics: median
  `resp_n=60`, `resp_minus_req=60`, `resp_to_req=61`, and
  `one_sided_resp=1`.
- Pearson/VIF selection removed those response-asymmetry features;
  `one_sided_resp` was removed just above the VIF limit at 5.079.
- GaussianNB's independence assumption amplified the remaining correlated proxy
  evidence and produced overconfident errors.

### Gradient Boosting

GB had no evaluated-intensity, MQTT, or TCP errors. Its only error was the mixed
CoAP boundary window described above. The result supports GB as the strongest of
these three development arms on the approved attack scenarios. It does not by
itself establish generalization to new mechanisms or legitimate near-boundary
traffic.

The GaussianNB counts in this section describe its independent 1,349-window
deployment. On the public aligned 1,348-window cohort it instead misses 94/420
CoAP attack windows: 91 flood, two mid, and one stealth. The aligned and
independent observations must not be pooled or substituted for one another.

## What these runs do and do not establish

The runs establish that:

- all three reviewed bundles can be selected and served through the real Docker,
  sidecar, and Go classification path;
- persisted live predictions are byte-for-byte reproducible by local artifact
  replay;
- GB is near-perfect on the approved attack scenarios and has zero observed
  strict CoAP-benign false alarms;
- RF's MQTT-DoS failure and NB's CoAP-flood failure are model/data failures, not
  serving-path failures;
- all three models classified every observed TCP Scan and Telnet Brute Force
  window correctly.

They do not establish full three-class MQTT performance. MQTT Benign/Mixed was
not an approved live scenario. On the frozen offline test, MQTT-benign recall was
0.7125 for GB, 0.7250 for RF, and 0 for NB. Attack-only live success must not be
used to hide this limitation. The live captures also informed development, and
the training rows used a legacy content-hash grouping fallback instead of true
campaign-grouped validation. These are the reasons the arms remain development
only and cannot be promoted from this evidence.

The perfect Telnet results also should not be presented as a zero-shot result.
All three classical arms were trained on TCP classes. In addition, the aligned
parity-v1 replay was already 75/75 on these newer Telnet captures, so this
five-run corpus does not demonstrate a new robust-v2 Telnet advantage even
though robust-v2 fixed an earlier 0/15 capture retrospectively.

## CPU efficiency records

Dedicated robust-v2-dev measurements exist for RF and NB. They use the same 100
held-out CoAP/MQTT windows in fresh local workers; latency includes feature
extraction and prediction but excludes one-time bundle loading.

| Arm | CPU p50 / p95 | Artifact size | Peak worker RSS |
|---|---:|---:|---:|
| [RF robust-v2-dev](results/perf_rf_robust_v2_dev.json) | 5.7865 / 7.2732 ms | 2,891.2 KiB | 202.7 MiB |
| [GaussianNB robust-v2-dev](results/perf_nb_robust_v2_dev.json) | 0.2227 / 0.4781 ms | 10.6 KiB | 184.0 MiB |

There is no separately persisted `perf_gb_robust_v2_dev.json`; the parity-v1 GB
performance record must not be silently relabelled as a robust-v2 measurement.
The robust-v2 frozen-test evaluator does record GB feature-extraction-plus-model
latency over 503 windows in
[`metrics_gb_robust_v2_dev.json`](results/metrics_gb_robust_v2_dev.json): rounded
p50/p95/p99 are 0.4/0.5/0.6 ms, and the three joblibs total 176.70 KiB. This is a
different workload from the dedicated RF/NB benchmark and is therefore kept
separate rather than presented as a direct efficiency ranking. None of these
figures is end-to-end Go/HTTP/database latency. All three classical arms use CPU
inference and have no VRAM or token-throughput semantics. No robust-v2 GB peak
worker RSS measurement was found; the published tables leave that value missing.

## Evidence and artifact identities

Capture directory names below are historical provenance identifiers. These raw
directories are not distributed with the compact results. The reviewed classical
bundles are already tracked under `artifacts/`; their hashes below identify the
models used for the measurements.

| Arm | Local-only live capture identifier | Manifest SHA-256 | Deployed bundle SHA-256 |
|---|---|---|---|
| GB | `results/live_gb_inloop/robust-v2-dev-5run` | `7fd0bdaa7c337e746dee90964a5e5606899dcfb1f3c16aec490a267b4ad9aa0b` | `0bb7af8328013e995340dba5e9d39e823225a0576377320adf4eac0ccfe83b68` |
| RF | `results/live_gb_inloop/rf-robust-v2-dev-5run` | `c3b5dfb4a2d034c976c50af00dca21d6c27a38dd887122a9e7325469bd5ffd64` | `91f88c36125b2878816a24baf829f097d33bee4085e69ca01a759f8432d36709` |
| NB | `results/live_gb_inloop/nb-robust-v2-dev-5run` | `6e325b17427b2b738ce81824f994ddd8b8a724878127759373cba8878ef31195` | `9a1996227e3887874f8baff1c77388239984532a405b3452fed5de5db30b3681` |

The model files used by these manifests have these SHA-256 values:

| Arm / protocol | SHA-256 |
|---|---|
| GB CoAP | `8bb9a1eabdc93e08ebd3afa6848f7c5c4afd19e4ca6123b0286a0dbb2124ac55` |
| GB MQTT | `43c161b6d18ba013215887545a810f1a9b1ec91c75d89ae285918fc68407d94f` |
| GB TCP | `a26b6e1a732912dfd395821ddfb87516c8148ad79ebea0be1670fd721884ede9` |
| RF CoAP | `7b0d4b604372f3a7f50406653c7d567cc2a52d7cb67bb60063865379795c13a2` |
| RF MQTT | `bc271907433902c0e0dc9f6858ac8a080390eb951a581178c3ecc7811ab2ce5b` |
| RF TCP | `8e9418c412f54e2bcfae0e90d49f56dc45701fcc65640f84857d5da1acab5755` |
| NB CoAP | `e9f646c72150ded38bee03875697a79a2bdf6527e44220dd6c086d6171d1a24d` |
| NB MQTT | `d01d08c0c19a27557b1fb8105b3f381841e3fa0f88112af2a57374288754a672` |
| NB TCP | `329b9e3c1e42d96f00d8f362a15a9afefc1898dc6694f526acd8f02512ff0ea3` |

Every run manifest used one consistent arm/model/algorithm identity, and every
recorded capture hash was reverified. Detailed design and training records are
in [`GB_ROBUST_V2.md`](GB_ROBUST_V2.md) and
[`RF_NB_ROBUST_V2.md`](RF_NB_ROBUST_V2.md). Frozen-test outputs are
`results/{gb,rf,nb}_robust_v2_dev__test.jsonl`, with corresponding
`results/metrics_{gb,rf,nb}_robust_v2_dev.json` files. The prediction JSONL files
and RF/NB frozen-test metrics remain local. Only the GB frozen-test metrics are
published, to retain the source of its separately scoped CPU timing and artifact
size; their offline classification scores are not the aligned live results.

## Bottom line

On these five-run Go-path development captures, Gradient Boosting is the only
arm that combines near-perfect recall across every approved attack scenario with
zero observed strict CoAP-benign false alarms. Random Forest matches GB on CoAP,
MQTT Malformed, and both TCP scenarios but completely misses MQTT DoS.
GaussianNB matches GB on both MQTT attacks and both TCP scenarios and has zero
observed CoAP-benign false alarms, but its CoAP-flood recall collapses. These are
useful engineering and failure-analysis results; the `robust_v2_dev` label and
prospective-confirmation requirement must remain attached to them.
