# Classical robust-v2-dev per-class and CoAP-intensity metrics

## Status and evaluation scope

This report combines the per-class classification results and the CoAP
amplification intensity results for the three classical-ML `robust_v2_dev`
bundles:

- `gb_robust_v2_dev` (`GradientBoostingClassifier`)
- `rf_robust_v2_dev` (`RandomForestClassifier`)
- `nb_robust_v2_dev` (`GaussianNB`)

The comparison uses one exactly aligned snapshot of 1,348 two-second windows:

| Protocol / class | Windows |
|---|---:|
| CoAP Benign | 328 |
| CoAP Amplification | 420 |
| MQTT DoS | 225 |
| MQTT Malformed Data | 225 |
| TCP Scan | 75 |
| Telnet Brute Force | 75 |
| **Total** | **1,348** |

The Gradient Boosting predictions are those persisted by the live Go
classification path. RF and GaussianNB were replayed on the exact same ordered
GB capture windows so that all three models have identical inputs and ground
truth. Alignment was verified using the capture SHA-256, source index, source
line, protocol, label, order, and row count. RF and NB had previously reproduced
their own independently deployed Go-path predictions with zero replay
mismatches.

These are development results. Every robust-v2 bundle is marked
`development_only: true` and `headline_eligible: false`; the numbers must not be
described as prospectively confirmed performance.

## Metric interpretation

Each class is evaluated one-versus-rest:

- precision = TP / (TP + FP)
- recall = TP / (TP + FN)
- F1 = 2 * precision * recall / (precision + recall)

The table uses the six classes present in the ground truth. The output-only
`Other` label has zero ground-truth support and is not treated as a seventh
target class; predictions of `Other` still count as false negatives for the
corresponding ground-truth class. Undefined precision is rendered as zero using
the project's `zero_division=0` convention.

## Per-class results

| Model | Class | Precision | Recall | F1 | Support |
|---|---|---:|---:|---:|---:|
| Gradient Boosting | CoAP Benign | 1.0000 | 1.0000 | 1.0000 | 328 |
| Gradient Boosting | CoAP Amplification | 1.0000 | 0.9976 | 0.9988 | 420 |
| Gradient Boosting | MQTT DoS | 1.0000 | 1.0000 | 1.0000 | 225 |
| Gradient Boosting | MQTT Malformed Data | 1.0000 | 1.0000 | 1.0000 | 225 |
| Gradient Boosting | TCP Scan | 1.0000 | 1.0000 | 1.0000 | 75 |
| Gradient Boosting | Telnet Brute Force | 1.0000 | 1.0000 | 1.0000 | 75 |
| Random Forest | CoAP Benign | 0.9970 | 1.0000 | 0.9985 | 328 |
| Random Forest | CoAP Amplification | 1.0000 | 0.9976 | 0.9988 | 420 |
| Random Forest | MQTT DoS | 0.0000[^rf-dos] | 0.0000 | 0.0000 | 225 |
| Random Forest | MQTT Malformed Data | 0.5000 | 1.0000 | 0.6667 | 225 |
| Random Forest | TCP Scan | 1.0000 | 1.0000 | 1.0000 | 75 |
| Random Forest | Telnet Brute Force | 1.0000 | 1.0000 | 1.0000 | 75 |
| GaussianNB | CoAP Benign | 1.0000 | 1.0000 | 1.0000 | 328 |
| GaussianNB | CoAP Amplification | 1.0000 | 0.7762 | 0.8740 | 420 |
| GaussianNB | MQTT DoS | 1.0000 | 1.0000 | 1.0000 | 225 |
| GaussianNB | MQTT Malformed Data | 1.0000 | 1.0000 | 1.0000 | 225 |
| GaussianNB | TCP Scan | 1.0000 | 1.0000 | 1.0000 | 75 |
| GaussianNB | Telnet Brute Force | 1.0000 | 1.0000 | 1.0000 | 75 |

[^rf-dos]: RF never predicted `MQTT DoS`, so TP + FP = 0 and its DoS
    precision is mathematically undefined. The displayed value follows the
    project's `zero_division=0` convention. All 225 DoS windows were predicted
    as `MQTT Malformed Data`, which also explains the latter class's precision
    of 0.5000.

MQTT and TCP contain no benign live windows in this snapshot. Their values
therefore measure attack-subtype discrimination (`DoS` versus `Malformed`, and
`Scan` versus `Telnet`) rather than attack-versus-benign detection.

## CoAP amplification by intensity

### Primary intensity result: recall

An individual intensity stratum contains amplification positives but no benign
negatives. Recall is consequently the primary identifiable metric for each
intensity.

| Model | Flood | Mid | Low | Stealth | Named-intensity subtotal | All GT amplification |
|---|---:|---:|---:|---:|---:|---:|
| Gradient Boosting | 97/97 = 1.0000 | 108/108 = 1.0000 | 105/105 = 1.0000 | 109/109 = 1.0000 | 419/419 = 1.0000 | 419/420 = 0.9976 |
| Random Forest | 97/97 = 1.0000 | 108/108 = 1.0000 | 105/105 = 1.0000 | 109/109 = 1.0000 | 419/419 = 1.0000 | 419/420 = 0.9976 |
| GaussianNB | 6/97 = 0.0619 | 106/108 = 0.9815 | 105/105 = 1.0000 | 108/109 = 0.9908 | 325/419 = 0.7757 | 326/420 = 0.7762 |

The 420th ground-truth amplification window is a retained timing-boundary case
whose intensity metadata is `benign`. It is not part of flood, mid, low, or
stealth. GB predicted it as `Other`, RF predicted it as `Benign`, and GaussianNB
predicted it as `CoAP Amplification`. This is why GB and RF have 100% recall in
all four named categories but 419/420 overall amplification recall, while NB's
named-intensity subtotal is 325/419 but its all-amplification result is 326/420.

### Derived binary metrics with a common benign reference

If accuracy, precision, recall, and F1 are required for every intensity, the
defensible construction is to pair each intensity's positive windows with the
same 328 CoAP-benign windows. This makes amplification the positive class and
treats any non-amplification prediction as negative.

| Model | Intensity | TP | FP | FN | TN | Accuracy | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Gradient Boosting | Flood | 97 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Gradient Boosting | Mid | 108 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Gradient Boosting | Low | 105 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Gradient Boosting | Stealth | 109 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Random Forest | Flood | 97 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Random Forest | Mid | 108 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Random Forest | Low | 105 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Random Forest | Stealth | 109 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| GaussianNB | Flood | 6 | 0 | 91 | 328 | 0.7859 | 1.0000 | 0.0619 | 0.1165 |
| GaussianNB | Mid | 106 | 0 | 2 | 328 | 0.9954 | 1.0000 | 0.9815 | 0.9907 |
| GaussianNB | Low | 105 | 0 | 0 | 328 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| GaussianNB | Stealth | 108 | 0 | 1 | 328 | 0.9977 | 1.0000 | 0.9908 | 0.9954 |

These four derived slices reuse the same 328 benign windows and are therefore
not independent experiments. Their accuracy is also influenced strongly by the
large number of benign true negatives. The intensity recall table should remain
the primary presentation.

## Error summary

- Gradient Boosting made one error: the CoAP timing-boundary amplification
  window was predicted as `Other`.
- Random Forest missed the same CoAP boundary window and classified all 225
  MQTT DoS windows as `MQTT Malformed Data`.
- GaussianNB classified 94/420 CoAP amplification windows as `Other`, including
  91/97 aligned flood windows. Its other MQTT, TCP, and CoAP-benign predictions
  were correct.
