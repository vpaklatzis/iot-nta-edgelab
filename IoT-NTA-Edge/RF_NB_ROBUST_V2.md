# Random Forest and GaussianNB robust-v2 development record

This is a historical development report. Its frozen-test, aligned replay, and
independent Go deployments are distinct experiments; their numerical tables
remain unchanged. The public checkout includes the RF/NB bundles and their
replays on the GB capture cohort, plus the dedicated CPU performance records.
The independent RF/NB capture sets and frozen-test prediction files referenced
below remain external historical evidence. The
[results index](../docs/results/README.md) specifies the published source set;
[model acquisition](../docs/MODELS.md), [data sources](../docs/DATASETS.md), and
the [pipeline guide](PIPELINE.md) describe current reproduction requirements.

## Status and scientific scope

`rf_robust_v2_dev` and `nb_robust_v2_dev` are algorithm-matched development
ablations of `gb_robust_v2_dev`. They are not replacements for the paper-facing
`gb` / `gb-parity-v1` baseline. Both manifests deliberately set:

- `development_only: true`
- `headline_eligible: false`
- feature schema `parity_v1`

The models use only signals rendered in the deployed two-second-window
representation. They receive no raw IPs, TTLs, URI paths, database-only fields,
capture labels, or generator parameters. Training used only the frozen train and
validation partitions. Frozen test rows and all live captures were excluded from
fitting, feature selection, and hyperparameter selection.

The legacy train/validation rows do not contain immutable campaign IDs. The
explicit `--allow-legacy-groups` fallback therefore groups by content SHA-256;
the manifests correctly mark this as non-publishable and development-only.

## Training policy

Both arms reuse robust-v2's fold-local preprocessing, inverse-frequency sample
weights, protected semantic features, and Pearson `|r| >= 0.30` plus VIF selection.
The retained MQTT vector is:

`duration_s`, `tcp_len_min`, `tcp_len_max`, `tiny_pct`, `rate_ELEVATED`,
`rate_HIGH`, `payload_SMALL`, `payload_LARGE`, `tiny_HIGH`,
`msg_CONNECT_HEAVY`, and `keepalive_present`.

The retained TCP vector is:

`duration_s`, `rate_pps`, `top_port`, `fanout_HIGH`, `probe_HIGH`, `data_HIGH`,
`ports_FEW`, `ports_MANY`, `top_port_is_23`, and `top_port_is_2323`.

CoAP is an algorithm-matched control inherited byte-for-byte from parity-v1:
Random Forest inherits `coap_rf.joblib`, and GaussianNB inherits
`coap_nb.joblib`. Robust-v2 did not retrain or robustify either CoAP model.

The predeclared Random Forest grid contained 36 configurations: 300/600 trees,
depth 6/12/unbounded, minimum leaf 5/10/20, and `max_features` sqrt/0.5. It used
seed 42, `n_jobs=1`, bootstrap sampling, and no `class_weight` because sample
weights were already supplied. Five-fold development CV selected:

- MQTT: 600 trees, unbounded depth, minimum leaf 5, `max_features=0.5`.
- TCP: 300 trees, depth 6, minimum leaf 20, `max_features=0.5`.

The predeclared GaussianNB grid evaluated `var_smoothing` from `1e-12` through
`1e-3`. It selected `1e-6` for MQTT and `1e-3` for TCP. Its probabilities must be
treated as uncalibrated: the protected indicators are correlated, contrary to
GaussianNB's conditional-independence assumption.

## Frozen-test results after model lock

Per-protocol metrics are the meaningful comparison. Combined accuracy is shown
only as a diagnostic because protocol snapshots can differ across arms.

| Metric | RF parity-v1 | RF robust-v2-dev | NB parity-v1 | NB robust-v2-dev |
|---|---:|---:|---:|---:|
| CoAP macro-F1 / MCC | 1.000 / 1.000 | 1.000 / 1.000 | 1.000 / 1.000 | 1.000 / 1.000 |
| Strict CoAP-benign FAR | 0/45 | 0/45 | 0/45 | 0/45 |
| MQTT macro-F1 / MCC | 0.8000 / 0.7033 | 0.7890 / 0.6934 | 0.4973 / 0.4734 | 0.5200 / 0.5439 |
| MQTT Benign P/R/F1 | .750/.713/.731 | .716/.725/.720 | 0/0/0 | 0/0/0 |
| MQTT DoS P/R/F1 | .871/.949/.908 | .846/.987/.911 | .748/.987/.851 | .813/.949/.876 |
| MQTT Malformed P/R/F1 | .776/.747/.761 | .815/.671/.736 | .515/.848/.641 | .527/.975/.684 |
| TCP macro-F1 / MCC | .9920 / .9835 | 1.000 / 1.000 | .9750 / .9512 | 1.000 / 1.000 |
| Diagnostic combined accuracy | .9046 | .9026 | .8091 | .8290 |

MQTT Benign is not part of the approved live scenario set, but its frozen-test
failure for GaussianNB is disclosed rather than hidden. It is also why neither
development arm is suitable for promotion based only on attack-only live runs.

## Exact-window retrospective comparison

Before new traffic was generated, robust and parity RF/NB were replayed over the
same 25 immutable captures used by the five-run GB robust-v2 experiment: 1,348
windows in total. Strict alignment validation passed for GB robust, GB parity,
RF robust, RF parity, NB robust, and NB parity in every scenario; all six inputs
have the same ordered raw-capture SHA-256 sequence.

| Scenario / class | RF parity-v1 | RF robust-v2-dev | NB parity-v1 | NB robust-v2-dev |
|---|---:|---:|---:|---:|
| All GT CoAP Amplification | 419/420 | 419/420 | 326/420 | 326/420 |
| Evaluated CoAP intensity subtotal | 419/419 | 419/419 | 325/419 | 325/419 |
| Strict CoAP-benign FAR | 0/328 | 0/328 | 0/328 | 0/328 |
| MQTT DoS | 225/225 | **0/225** | 225/225 | 225/225 |
| MQTT Malformed Data | 225/225 | 225/225 | 225/225 | 225/225 |
| TCP Scan | 75/75 | 75/75 | 75/75 | 75/75 |
| Telnet Brute Force | 75/75 | 75/75 | 75/75 | 75/75 |

The extra CoAP ground-truth row outside the evaluated intensity subtotal is the
same mixed boundary window documented in `GB_ROBUST_V2.md`; it is not a flood,
mid, low, or stealth failure.

## Five-run Go in-loop validation

On 2026-07-10/11, each versioned bundle was independently deployed through
Docker Compose, the Python classical sidecar, and the actual Go dashboard
classification path. Before each of 25 runs per algorithm, the historical suite
reset its benchmark tables and recreated the dashboard. The current public
runner resets only `coap_packets` and `llm_classifications`; no operator
mitigation table is required. Each arm captured 1,349 classified windows. Ground truth agreed
with the audit heuristic in all 1,349 windows for each arm.

| Scenario / class | RF robust-v2-dev | GaussianNB robust-v2-dev |
|---|---:|---:|
| CoAP Amplification overall | 420/420 (1.000) | 326/419 (0.7780) |
| CoAP flood | 97/97 (1.000) | 10/96 (0.1042) |
| CoAP mid | 108/108 (1.000) | 103/109 (0.9450) |
| CoAP low | 105/105 (1.000) | 104/105 (0.9905) |
| CoAP stealth | 110/110 (1.000) | 109/109 (1.000) |
| Strict CoAP-benign FAR | 0/329, CI [0,.0091] | 0/330, CI [0,.0091] |
| MQTT DoS | **0/225 (0.000)** | 225/225 (1.000) |
| MQTT Malformed Data | 225/225 (1.000) | 225/225 (1.000) |
| TCP Scan | 75/75 (1.000) | 75/75 (1.000) |
| Telnet Brute Force | 75/75 (1.000) | 75/75 (1.000) |

The RF CoAP 95% Wilson interval is [0.9909, 1.000]. GaussianNB's CoAP interval is
[0.7358, 0.8152], with run-clustered bootstrap [0.7632, 0.7947]. Perfect 225/225
MQTT recalls have Wilson [0.9832, 1.000], and perfect 75/75 TCP recalls have
[0.9513, 1.000]. RF's 0/225 MQTT-DoS interval is [0, 0.0168].

Local artifact replay matched every persisted Go prediction: 0/1,349 mismatches
for RF and 0/1,349 for GaussianNB. Every one of the 50 run manifests has a
reverified capture hash and one consistent deployment identity.

## Why the failures occur

### Random Forest: MQTT DoS

This is a training-domain/design failure, not an extractor, label-map, Docker, or
Go-serving bug. The live vector is parsed correctly as `rate_HIGH=1`,
`rate_ELEVATED=0`, `payload_SMALL=1`, `tiny_HIGH=0`, and
`msg_CONNECT_HEAVY=1`. All 225 windows are narrowly classified as Malformed:
approximately P(Malformed)=0.470 versus P(DoS)=0.420.

Live MQTT DoS is 2,001--2,004 pps over approximately two seconds, while
train+validation DoS reaches only 195 pps and all training reaches only 246 pps.
The selected robust vector dropped raw `rate_pps` at VIF 10.62. Its independent
one-hot HIGH/ELEVATED flags do not express that HIGH subsumes the better-supported
ELEVATED attack regime. In train+validation, HIGH+SMALL contains one DoS but 13
Benign rows; the one matching HIGH+SMALL+CONNECT DoS is only 0.25 seconds long.
The forest is therefore following sparse and contradictory training interactions,
not failing to receive the live representation.

### GaussianNB: CoAP flood

Robust-v2 inherited the parity CoAP NB artifact byte-for-byte, so robust and
parity failures are identical. Live flood source-port diversity is 38--46,
outside training amplification's 1--19 range and inside the training `Other`
range of 1--60. The selected model therefore treats a source-port proxy as strong
`Other` evidence and becomes overconfident under its independence assumption.

The same failed windows contain the correct prompt-visible semantic evidence:
median `resp_n=60`, `resp_minus_req=60`, `resp_to_req=61`, and
`one_sided_resp=1`. Pearson/VIF removed all of those features; notably,
`one_sided_resp` was removed just above the VIF threshold at 5.079. This is a
feature-selection/domain-shift failure, not missing information in the deployed
representation.

## CPU efficiency

Measurements use the same 100 held-out CoAP/MQTT windows in fresh local worker
processes. Latency covers feature extraction plus prediction and excludes
one-time bundle loading.

| Arm | CPU p50 / p95 | Artifact size | Peak worker RSS | VRAM / tok-s |
|---|---:|---:|---:|---:|
| RF robust-v2-dev | 5.7865 / 7.2732 ms | 2,891.2 KiB | 202.7 MiB | N/A |
| GaussianNB robust-v2-dev | 0.2227 / 0.4781 ms | 10.6 KiB | 184.0 MiB | N/A |

## Artifact and deployment identity

| Artifact / deployed bundle | SHA-256 |
|---|---|
| RF manifest | `c3b5dfb4a2d034c976c50af00dca21d6c27a38dd887122a9e7325469bd5ffd64` |
| RF `coap_rf.joblib` | `7b0d4b604372f3a7f50406653c7d567cc2a52d7cb67bb60063865379795c13a2` |
| RF `mqtt_rf.joblib` | `bc271907433902c0e0dc9f6858ac8a080390eb951a581178c3ecc7811ab2ce5b` |
| RF `tcp_rf.joblib` | `8e9418c412f54e2bcfae0e90d49f56dc45701fcc65640f84857d5da1acab5755` |
| RF deployed bundle | `91f88c36125b2878816a24baf829f097d33bee4085e69ca01a759f8432d36709` |
| NB manifest | `6e325b17427b2b738ce81824f994ddd8b8a724878127759373cba8878ef31195` |
| NB `coap_nb.joblib` | `e9f646c72150ded38bee03875697a79a2bdf6527e44220dd6c086d6171d1a24d` |
| NB `mqtt_nb.joblib` | `d01d08c0c19a27557b1fb8105b3f381841e3fa0f88112af2a57374288754a672` |
| NB `tcp_nb.joblib` | `329b9e3c1e42d96f00d8f362a15a9afefc1898dc6694f526acd8f02512ff0ea3` |
| NB deployed bundle | `9a1996227e3887874f8baff1c77388239984532a405b3452fed5de5db30b3681` |

Docker keeps GB parity-v1 as the default classical bundle; the dashboard's
default backend is the LLM. RF/NB require an exact reviewed bundle/algorithm
pair; cross-pairing fails closed. Example RF dry run from the repository root,
using a new aggregate key:

```bash
cd IoT-NTA-Edge
CLASSICAL_ALGORITHM=rf \
GB_BUNDLE_DIR=artifacts/rf/robust_v2_dev \
GB_LIVE_MODEL_KEY=rf_robust_v2_dev_local \
GB_LIVE_EXPECTED_ALGORITHM=rf \
GB_LIVE_EXPECTED_ARM=rf_robust_v2_dev \
GB_LIVE_EXPECTED_MODEL_NAME=rf-robust-v2-dev \
./run_gb_live_suite.sh --dry-run
```

Use `nb`, `artifacts/nb/robust_v2_dev`, `nb_robust_v2_dev_local`,
`nb_robust_v2_dev`, and `gaussian-nb-robust-v2-dev` for GaussianNB. Actual runs
still require `--yes-reset`, which clears the configured benchmark database's
packet and classification tables. Use a fresh model key for each new series
and keep published evidence unchanged. Gateway MQTT control is separate from
the current dashboard's monitoring interface.

## Next version and promotion gate

These live captures are now frozen evidence and must not be used to tune the
current artifacts. A scientifically valid next version should:

1. Generate campaign-identified train/validation data crossing rate severity,
   payload, message mix, duration, and legitimate high-rate traffic.
2. Predeclare an ordinal MQTT semantic feature such as
   `rate_attack = rate_ELEVATED OR rate_HIGH`, retaining `rate_HIGH` separately;
   evaluate raw `rate_pps` only as an explicit ablation.
3. For NB CoAP, protect a minimal decorrelated response-asymmetry vector such as
   `resp_minus_req` or `resp_to_req`, `one_sided_resp`, and the CoAP marker, while
   varying reflector/source-port diversity independently of class.
4. Use campaign-grouped CV with worst-regime recall, lock the full policy before
   revealing confirmation labels, and evaluate on fresh untouched campaigns.
5. Keep any rule-plus-ML hybrid as a separately declared arm rather than hiding
   signature logic inside RF/NB.

Primary artifacts are under `artifacts/{rf,nb}/robust_v2_dev`. Frozen-test
outputs are `results/{rf,nb}_robust_v2_dev__test.jsonl` with matching metrics.
Aligned retrospective controls use keys ending in
`_on_gb_robust_v2_live`. Five-run captures and manifests are under
`results/live_gb_inloop/{rf,nb}-robust-v2-dev-5run`; aggregates use
`{rf,nb}_robust_v2_dev_inloop`.
