# GB robust-v2 development record

This is a historical development report. Numerical tables and artifact hashes
retain their original experiment scope. The public checkout includes the
classical bundles, the five GB deployed aggregates, and the aligned RF/NB
control aggregates listed in the [results index](../docs/results/README.md).
Canonical replays, one-run diagnostic captures, parity-v1 replay controls, and
raw run records referenced here are external historical evidence. Their paths
are provenance identifiers rather than available reproduction inputs.

Use [model acquisition](../docs/MODELS.md) for the current included bundles and
external language models, [data sources](../docs/DATASETS.md) for corpus
boundaries, and the [pipeline guide](PIPELINE.md) for current commands.

## Status and scientific scope

`gb_robust_v2_dev` is a deployment-robustness ablation, not a replacement for the
reference-paper baseline `gb` / `gb-parity-v1`. It was designed after observing the
MQTT-DoS and Telnet-Brute-Force live failures, so all results on those already-seen
captures are retrospective diagnostics. The persisted manifest therefore sets:

- `development_only: true`
- `headline_eligible: false`
- `model_name: gb-robust-v2-dev`

The paper-facing parity-v1 artifacts were not overwritten. Their SHA-256 values remain:

| Artifact | SHA-256 |
|---|---|
| `manifest.json` | `63b260e5c54a7b3c5188def097add5d075fbba2a54631a1e11173884bb54c071` |
| `coap_gb.joblib` | `8bb9a1eabdc93e08ebd3afa6848f7c5c4afd19e4ca6123b0286a0dbb2124ac55` |
| `mqtt_gb.joblib` | `fe30086884f4a95a37e6b8284f404dfb510322101f9927aefb0c822bf1213585` |
| `tcp_gb.joblib` | `ff5b76d7d7fc90a962fbbc3024e64689a04baeacce910bc7344b00c251f7edb0` |

## What changed

The model still uses only the deployed, rendered two-second-window representation.
It receives no raw IPs, TTLs, URI paths, database-only fields, capture labels, or
traffic-generator parameters.

The paper-style Pearson `|r| >= 0.30` and VIF selection remains in place for optional
features. The following prompt-visible semantic features are mandatory and exempt from
Pearson/VIF pruning because they define the relevant traffic domains:

- MQTT: `rate_ELEVATED`, `rate_HIGH`, `payload_SMALL`, `payload_LARGE`,
  `tiny_HIGH`, `msg_CONNECT_HEAVY`.
- TCP: `fanout_HIGH`, `probe_HIGH`, `data_HIGH`, `ports_FEW`, `ports_MANY`,
  `top_port_is_23`, `top_port_is_2323`.

The predeclared GB grid is deliberately regularized: 100/200 estimators, learning rate
0.05/0.10, depth 1/2, and minimum leaf size 5/10/20, with seed 42 and inverse-frequency
sample weights. The locked development candidate selected:

- MQTT: 200 estimators, learning rate 0.10, depth 2, leaf size 10.
- TCP: 100 estimators, learning rate 0.05, depth 1, leaf size 20.
- CoAP: inherited byte-for-byte from parity-v1; its artifact SHA-256 is unchanged.

The candidate was fit only on the existing frozen train+validation rows (MQTT 772+179,
TCP 390+90). Those legacy rows have no immutable campaign IDs, so training required the
explicit `--allow-legacy-groups` development fallback. No frozen-test label, live capture,
or confirmation row was used for fitting, feature selection, or hyperparameter selection.

For a future promotion-eligible model, `gb_v2_corpus.py` defines and audits campaign-identified
`train`/`val`/`confirm` JSONL. It rejects campaign, exact-content, bare-flow, raw-source,
window-ID, configuration-policy, hash, protocol-label-space, and deployed-threshold
violations. It deliberately accepts hard negatives and representation-confounded attacks:
campaign provenance supplies ground truth, while an audit-only profile discloses the rendered
signature tokens without relabelling. Promotion-eligible training fails closed unless real
campaign IDs support grouped CV.

## Frozen-test result after model lock

The evaluator wrote distinct `gb_robust_v2_dev` outputs and did not overwrite `gb`.
Per-protocol values are the meaningful comparison:

| Metric | parity-v1 | robust-v2-dev |
|---|---:|---:|
| CoAP macro-F1 / MCC | 1.000 / 1.000 | 1.000 / 1.000 |
| Strict CoAP-benign FAR | 0/45 | 0/45 |
| MQTT macro-F1 / MCC | 0.8430 / 0.7674 | 0.8163 / 0.7292 |
| MQTT Benign recall | 0.8000 | 0.7125 |
| MQTT DoS recall | 0.9615 | 0.9615 |
| MQTT Malformed recall | 0.7722 | 0.7848 |
| TCP macro-F1 / MCC | 1.000 / 1.000 | 1.000 / 1.000 |

The robust candidate does **not** dominate parity-v1 offline: it trades additional MQTT
benign false positives for live-domain coverage. This cost is reported rather than hidden.
The aligned combined accuracy changes from 0.9264 to 0.9145, but combined metrics remain
diagnostic rather than headline values.

## Retrospective transfer diagnostics

These captures motivated or preceded the robustness work and are not independent
confirmation evidence. Strict aggregate alignment checks pass between parity-v1 and
robust-v2-dev for every scenario, proving that each comparison below uses the same ordered
raw-capture SHA-256 sequence.

On the two-run canonical corpus `2026-07-10-canonical-gb01`:

| Scenario / class | parity-v1 | robust-v2-dev |
|---|---:|---:|
| CoAP Amplification | 69/69 | 69/69 |
| Strict CoAP-benign FAR | 19/46 | 19/46 |
| MQTT DoS | 0/47 | 46/47 |
| MQTT Malformed Data | 45/46 | 46/46 |
| TCP Scan | 32/32 | 32/32 |
| Telnet Brute Force | 31/31 | 31/31 |

On the newer one-run all-scenario in-loop captures, robust-v2-dev replays MQTT DoS at
45/45 instead of 0/45 and Telnet Brute Force at 15/15 instead of 0/15. CoAP Benign,
CoAP Amplification, MQTT Malformed, and TCP Scan remain 66/66, 84/84, 45/45, and
15/15 respectively. One-run intervals describe sample uncertainty only; they provide no
between-run estimate.

The correct interpretation is that protecting semantic prompt tokens and using larger
leaves removes the two observed generator-rate shortcuts. It is not yet evidence that the
same policy generalizes to unseen campaigns.

## Five-run Go in-loop validation

On 2026-07-10, the versioned `gb_robust_v2_dev` bundle was deployed through the actual Go
classification path for five independent repetitions of all approved scenarios. The suite
reset the benchmark tables and recreated the dashboard before each of 25 scenario runs. It
captured 1,348 classified windows in total: 748 CoAP, 450 MQTT, and 150 TCP.

| Scenario / class | robust-v2-dev | Aligned parity-v1 replay | Robust 95% interval |
|---|---:|---:|---|
| CoAP evaluated-intensity subtotal | 419/419 (1.000) | 419/419 (1.000) | Wilson [0.9909, 1.000] |
| CoAP flood | 97/97 (1.000) | 97/97 (1.000) | Wilson [0.9619, 1.000] |
| CoAP mid | 108/108 (1.000) | 108/108 (1.000) | Wilson [0.9657, 1.000] |
| CoAP low | 105/105 (1.000) | 105/105 (1.000) | Wilson [0.9647, 1.000] |
| CoAP stealth | 109/109 (1.000) | 109/109 (1.000) | Wilson [0.9660, 1.000] |
| All GT CoAP-Amplification windows, including non-evaluated boundary | 419/420 (0.9976) | 419/420 (0.9976) | Wilson [0.9866, 0.9996] |
| Strict CoAP-benign FAR | 0/328 (0.000) | 0/328 (0.000) | Wilson/rule-of-three [0, 0.0091] |
| MQTT DoS | 225/225 (1.000) | 0/225 (0.000) | Wilson [0.9832, 1.000] |
| MQTT Malformed Data | 225/225 (1.000) | 225/225 (1.000) | Wilson [0.9832, 1.000] |
| TCP Scan | 75/75 (1.000) | 75/75 (1.000) | Wilson [0.9513, 1.000] |
| Telnet Brute Force | 75/75 (1.000) | 75/75 (1.000) | Wilson [0.9513, 1.000] |

The four evaluated CoAP intensity categories contain 419 windows in total, and all 419 are
correct. The aggregate's broader class-recall denominator contains one additional boundary
window, which explains 420 rather than 419. That window has 10 Benign packets and one
Amplification packet; the capture's attack-presence ground truth and heuristic are both
`CoAP Amplification`, while its intensity bucket is `benign`. The inherited CoAP model
predicted `Other`. It is retained in the all-window audit metric, but it is not a flood,
mid, low, or stealth failure. Between-run recall variance is zero for every MQTT/TCP class
and 0.0053 SD for the all-window CoAP-Amplification audit. All 1,348 windows have matching
ground-truth and heuristic labels.

The comparison is strictly aligned: every robust aggregate and parity-v1 replay has the
same ordered raw-capture SHA-256 sequence. Local robust replay also agrees with all 1,348
predictions persisted by the Go/sidecar path, establishing train/replay/serve parity.
All 25 run manifests identify `gb_robust_v2_dev` / `gb-robust-v2-dev`, manifest SHA-256
`7fd0bdaa7c337e746dee90964a5e5606899dcfb1f3c16aec490a267b4ad9aa0b`, and deployed
bundle SHA-256 `0bb7af8328013e995340dba5e9d39e823225a0576377320adf4eac0ccfe83b68`;
every recorded capture hash was reverified successfully.

This run demonstrates a clear aligned improvement for MQTT DoS. It does not demonstrate a
new aligned Telnet advantage: parity-v1 also classified all 75 Telnet windows in this new
capture set, although robust-v2-dev fixed the earlier 0/15 Telnet capture retrospectively.
The development/post-hoc status and fresh-campaign promotion gate therefore remain in force.

## Versioned serving and deployment

The public bundles and benchmark runner support these exact manifest identities:

- `gb` / `gb-parity-v1`
- `gb_robust_v2_dev` / `gb-robust-v2-dev`
- `rf_robust_v2_dev` / `rf-robust-v2-dev` with algorithm `rf`
- `nb_robust_v2_dev` / `gaussian-nb-robust-v2-dev` with algorithm `nb`

The sidecar also recognizes the reserved promoted identity `gb_robust_v2` /
`gb-robust-v2`, but no such bundle is published or accepted by the current live
runner. This development bundle must not be renamed to claim promotion.

Robust identities may not omit or alias `model_name`. Docker Compose keeps parity-v1 as
the default classical bundle (the default dashboard backend is the LLM), while
`GB_BUNDLE_DIR` and `CLASSICAL_ALGORITHM` select a reviewed exact
bundle/algorithm pair that is copied into a stable container path. The live suite validates
the source path, algorithm, manifest identity and schema, required artifacts, source
manifest digest, and the identity actually loaded by the running sidecar before any
database reset or traffic starts. RF/NB training and live results are documented separately
in `RF_NB_ROBUST_V2.md`.

Development dry-run from the repository root, using a new aggregate key:

```bash
cd IoT-NTA-Edge
GB_BUNDLE_DIR=artifacts/gb/robust_v2_dev \
GB_LIVE_MODEL_KEY=gb_robust_v2_dev_local \
GB_LIVE_EXPECTED_ARM=gb_robust_v2_dev \
GB_LIVE_EXPECTED_MODEL_NAME=gb-robust-v2-dev \
./run_gb_live_suite.sh --dry-run
```

An actual live run still requires `--yes-reset`; it must use a distinct model key so it
does not overwrite the published or historical aggregates. The reset clears
`coap_packets` and `llm_classifications` in the configured benchmark database;
it does not require an operator-mitigation table. The current dashboard provides
monitoring without a classifier-triggered mitigation hook.

## Promotion gate

Do not rename this bundle to `gb_robust_v2` or use it as a paper headline until all of the
following are complete:

1. Generate independent MQTT/TCP campaigns that span rates, payload regimes, clients,
   ports, fanout, probe/data mixtures, seeds, and benign near-boundaries.
2. Assign immutable campaign IDs before window splitting; reserve `confirm` campaigns
   before any fitting or tuning.
3. Pass `gb_v2_corpus.py` with zero campaign/raw-source/window/content leakage.
4. Train with campaign-grouped CV without `--allow-legacy-groups`.
5. Lock the feature policy and hyperparameters before revealing confirmation labels.
6. Run multiple fresh in-loop confirmation campaigns and report both recall and false
   positives, including MQTT-benign behavior and strict CoAP-only FAR.

Primary artifacts are under `artifacts/gb/robust_v2_dev`; frozen-test outputs use
`results/*gb_robust_v2_dev*`; retrospective aggregates use model keys beginning with
`gb_robust_v2_dev_retro_`. The five-run Go captures and manifests are under
`results/live_gb_inloop/robust-v2-dev-5run`; deployed aggregates use
`gb_robust_v2_dev_inloop`, and their exact-window parity-v1 controls use
`gb_parity_v1_on_robust_v2_live`.
