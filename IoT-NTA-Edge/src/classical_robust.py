"""Development-only robust Random Forest and Gaussian Naive Bayes arms.

This module applies the *same* robust-v2 representation/training policy as
``gb_robust`` to two reference-paper controls, while keeping every artifact and
result isolated from both ``GB-parity-v1`` and ``GB-robust-v2-dev``.

The two supported arms are deliberately development-only:

* ``rf_robust_v2_dev`` / ``rf-robust-v2-dev``;
* ``nb_robust_v2_dev`` / ``gaussian-nb-robust-v2-dev``.

Only MQTT/TCP train+val rows are fitted. Campaign IDs are required by default,
with the explicitly non-publishable ``--allow-legacy-groups`` fallback retained
for the frozen legacy corpus. CoAP is copied byte-for-byte from the matching
algorithm in the approved parity-v1 bundle. Frozen test and live captures are
evaluation inputs only and never participate in fitting, feature selection, or
hyperparameter selection.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import platform
import shutil
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (balanced_accuracy_score, f1_score, matthews_corrcoef,
                             precision_recall_fscore_support)
from sklearn.naive_bayes import GaussianNB
from sklearn.preprocessing import MinMaxScaler

sys.path.insert(0, str(Path(__file__).parent))
import gb_baseline as BASE  # noqa: E402
import gb_robust as ROBUST  # noqa: E402
from gb_features import FEATURE_SCHEMA_VERSION, candidate_feature_names  # noqa: E402


ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
PARITY_V1_MODEL_DIR = ROOT / "artifacts" / "gb" / "parity_v1"
RF_DEFAULT_MODEL_DIR = ROOT / "artifacts" / "rf" / "robust_v2_dev"
NB_DEFAULT_MODEL_DIR = ROOT / "artifacts" / "nb" / "robust_v2_dev"

RF_ARM = "rf_robust_v2_dev"
RF_MODEL_NAME = "rf-robust-v2-dev"
NB_ARM = "nb_robust_v2_dev"
NB_MODEL_NAME = "gaussian-nb-robust-v2-dev"
MODEL_VERSION = "robust_v2_dev"
SUPPORTED_ALGORITHMS = ("rf", "nb")
ROBUST_PROTOS = ROBUST.ROBUST_PROTOS
TRAINING_PARTITIONS = ROBUST.TRAINING_PARTITIONS
WITHHELD_PARTITIONS = ROBUST.WITHHELD_PARTITIONS
MANDATORY_FEATURES = ROBUST.MANDATORY_FEATURES
SEED = ROBUST.SEED
CV_FOLDS = ROBUST.CV_FOLDS
PEARSON_THRESHOLD = ROBUST.PEARSON_THRESHOLD
VIF_THRESHOLD = ROBUST.VIF_THRESHOLD

IDENTITIES: dict[str, dict[str, Any]] = {
    "rf": {
        "arm": RF_ARM,
        "model_name": RF_MODEL_NAME,
        "model_dir": RF_DEFAULT_MODEL_DIR,
        "display_name": "RandomForestClassifier",
    },
    "nb": {
        "arm": NB_ARM,
        "model_name": NB_MODEL_NAME,
        "model_dir": NB_DEFAULT_MODEL_DIR,
        "display_name": "GaussianNB",
    },
}


class RobustClassicalError(ROBUST.RobustGBError):
    """Fail-closed RF/NB robust-arm contract violation."""


def _identity(algorithm: str) -> dict[str, Any]:
    try:
        return IDENTITIES[algorithm]
    except KeyError as exc:
        raise RobustClassicalError(
            f"unsupported robust classical algorithm {algorithm!r}; expected one of {SUPPORTED_ALGORITHMS}"
        ) from exc


def robust_grid(algorithm: str) -> list[dict[str, Any]]:
    """Return the bounded, predeclared algorithm-specific development grid.

    RF never combines ``class_weight`` with inverse-frequency sample weights;
    the sole balancing mechanism is the latter. Every RF fit is deterministic
    and single-threaded. The NB grid changes only its numerical variance floor.
    """

    _identity(algorithm)
    if algorithm == "rf":
        return [
            {
                "n_estimators": trees,
                "max_depth": depth,
                "min_samples_leaf": leaf,
                "max_features": max_features,
                "bootstrap": True,
                "class_weight": None,
                "n_jobs": 1,
                "random_state": SEED,
            }
            for trees, depth, leaf, max_features in itertools.product(
                (300, 600), (6, 12, None), (5, 10, 20), ("sqrt", 0.5)
            )
        ]
    return [
        {"var_smoothing": smoothing}
        for smoothing in (
            1e-12,
            1e-11,
            1e-10,
            1e-9,
            1e-8,
            1e-7,
            1e-6,
            1e-5,
            1e-4,
            1e-3,
        )
    ]


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _sha256_parts(parts: Sequence[str]) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part.encode("utf-8"))
        digest.update(b"\0")
    return digest.hexdigest()


def _json_safe(value: Any) -> Any:
    if isinstance(value, np.generic):
        value = value.item()
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def _relative_or_absolute(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT.resolve()))
    except ValueError:
        return str(path.resolve())


def _make_estimator(algorithm: str, params: Mapping[str, Any]) -> Any:
    _identity(algorithm)
    if algorithm == "rf":
        if params.get("class_weight") is not None:
            raise RobustClassicalError(
                "RF class_weight must remain None because inverse-frequency sample_weight is already used"
            )
        if params.get("n_jobs") != 1 or params.get("random_state") != SEED:
            raise RobustClassicalError("RF must be deterministic and single-threaded")
        return RandomForestClassifier(**dict(params))
    return GaussianNB(**dict(params))


def fit_protocol(
    rows: Sequence[Mapping[str, Any]],
    proto: str,
    algorithm: str,
    params: Mapping[str, Any],
) -> BASE.FittedProtocolModel:
    """Fit one MQTT/TCP model using robust-v2 fold-local preprocessing."""

    _identity(algorithm)
    safe_rows = ROBUST.assert_training_rows(rows, proto)
    X_raw, raw_names = BASE._as_matrix(safe_rows, proto)
    X_work, working_names = BASE._augment_missing(X_raw, raw_names)
    imputer = SimpleImputer(strategy="median", keep_empty_features=True)
    X_imputed = imputer.fit_transform(X_work)
    y = np.asarray([row["gt"] for row in safe_rows], dtype=object)
    X_selected, retained_names, selection = ROBUST._select_features(
        X_imputed, y, working_names, proto
    )
    retained_indices = [working_names.index(name) for name in retained_names]
    scaler = MinMaxScaler()
    X_scaled = scaler.fit_transform(X_selected)
    estimator = _make_estimator(algorithm, params)
    # Both estimators support sample_weight. Do not also set RF class_weight.
    estimator.fit(X_scaled, y, sample_weight=BASE._sample_weights(y))
    return BASE.FittedProtocolModel(
        proto=proto,
        algorithm=algorithm,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        raw_candidate_names=raw_names,
        working_feature_names=working_names,
        retained_names=retained_names,
        retained_indices=retained_indices,
        imputer=imputer,
        scaler=scaler,
        estimator=estimator,
        selection=selection,
        params=dict(params),
    )


def _fold_score(
    model: BASE.FittedProtocolModel, rows: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    y_true = [str(row["gt"]) for row in rows]
    y_pred = [
        str(value)
        for value in model.predict_contents([str(row["content"]) for row in rows])
    ]
    labels = sorted(set(y_true))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    return {
        "macro_f1": float(
            f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)
        ),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "mcc": float(matthews_corrcoef(y_true, y_pred)),
        "per_class": {
            label: {"p": float(p), "r": float(r), "f1": float(f), "n": int(n)}
            for label, p, r, f, n in zip(labels, precision, recall, f1, support)
        },
    }


def _tie_key(algorithm: str, entry: Mapping[str, Any]) -> tuple[Any, ...]:
    params = entry["params"]
    common: tuple[Any, ...] = (
        -float(entry["mean_macro_f1"]),
        -float(entry["worst_mean_class_recall"]),
    )
    if algorithm == "rf":
        depth = params["max_depth"]
        max_features = params["max_features"]
        return common + (
            float(depth) if depth is not None else float("inf"),
            -float(params["min_samples_leaf"]),
            float(params["n_estimators"]),
            str(max_features),
        )
    return common + (-float(params["var_smoothing"]),)


def cross_validate(
    rows: Sequence[Mapping[str, Any]],
    proto: str,
    algorithm: str,
    *,
    allow_legacy_groups: bool = False,
    n_splits: int = CV_FOLDS,
) -> dict[str, Any]:
    """Tune RF/NB with campaign-isolated CV and fold-local feature selection."""

    _identity(algorithm)
    safe_rows = ROBUST.assert_training_rows(rows, proto, require_all_partitions=True)
    unique_rows, deduplication = ROBUST._deduplicate_exact(safe_rows)
    folds, grouping = ROBUST.build_group_folds(
        unique_rows,
        n_splits=n_splits,
        allow_legacy_groups=allow_legacy_groups,
    )
    candidates: list[dict[str, Any]] = []
    for params in robust_grid(algorithm):
        fold_scores: list[dict[str, Any]] = []
        for fold_number, (train_index, val_index) in enumerate(folds, 1):
            fit_rows = [unique_rows[index] for index in train_index]
            held_out = [unique_rows[index] for index in val_index]
            model = fit_protocol(fit_rows, proto, algorithm, params)
            score = _fold_score(model, held_out)
            score.update(
                {
                    "fold": fold_number,
                    "n_train": len(fit_rows),
                    "n_val": len(held_out),
                    "retained_features": model.retained_names,
                }
            )
            fold_scores.append(score)
        class_recalls: dict[str, list[float]] = defaultdict(list)
        for score in fold_scores:
            for label, per_class in score["per_class"].items():
                class_recalls[label].append(float(per_class["r"]))
        mean_per_class_recall = {
            label: float(np.mean(values)) for label, values in class_recalls.items()
        }
        candidates.append(
            {
                "params": dict(params),
                "folds": fold_scores,
                "mean_macro_f1": float(
                    np.mean([score["macro_f1"] for score in fold_scores])
                ),
                "sd_macro_f1": float(
                    np.std([score["macro_f1"] for score in fold_scores], ddof=1)
                ),
                "mean_balanced_accuracy": float(
                    np.mean([score["balanced_accuracy"] for score in fold_scores])
                ),
                "mean_mcc": float(np.mean([score["mcc"] for score in fold_scores])),
                "mean_per_class_recall": mean_per_class_recall,
                "worst_mean_class_recall": min(mean_per_class_recall.values()),
            }
        )
    candidates.sort(key=lambda entry: _tie_key(algorithm, entry))
    return {
        "proto": proto,
        "algorithm": algorithm,
        "seed": SEED,
        "folds": n_splits,
        "deduplication": deduplication,
        "grouping": grouping,
        "class_counts": dict(Counter(row["gt"] for row in unique_rows)),
        "selection_rule": (
            "highest mean macro-F1, then highest worst mean per-class recall, then a "
            "deterministic regularisation-first algorithm-specific tie break"
        ),
        "chosen": candidates[0],
        "candidates": candidates,
    }


def _inherit_coap(
    target_dir: Path,
    algorithm: str,
    parity_dir: Path = PARITY_V1_MODEL_DIR,
) -> dict[str, Any]:
    """Copy the matching approved parity-v1 CoAP model byte-for-byte."""

    identity = _identity(algorithm)
    manifest_path = parity_dir / "manifest.json"
    source_path = parity_dir / f"coap_{algorithm}.joblib"
    if not manifest_path.exists() or not source_path.exists():
        raise RobustClassicalError(
            f"approved parity-v1 CoAP {algorithm} artifact is missing under {parity_dir}"
        )
    manifest = json.loads(manifest_path.read_text())
    if (
        manifest.get("arm") != "gb"
        or algorithm not in manifest.get("algorithms", [])
        or manifest.get("feature_schema_version") != FEATURE_SCHEMA_VERSION
    ):
        raise RobustClassicalError(
            f"parity-v1 CoAP manifest does not approve the {algorithm} schema/artifact"
        )
    target_path = target_dir / f"coap_{algorithm}.joblib"
    shutil.copy2(source_path, target_path)
    source_hash = _file_sha256(source_path)
    if _file_sha256(target_path) != source_hash:
        raise RobustClassicalError("inherited CoAP artifact failed byte-identity check")
    return {
        "mode": "inherited_byte_for_byte",
        "algorithm": algorithm,
        "source_arm": "gb",
        "source_model_dir": _relative_or_absolute(parity_dir),
        "source_artifact": _relative_or_absolute(source_path),
        "sha256": source_hash,
        "selection_policy": "unchanged parity_v1 Pearson+VIF",
        "trained_by_robust_v2": False,
        "target_arm": identity["arm"],
    }


def _training_fingerprint(rows: Sequence[Mapping[str, Any]]) -> str:
    return _sha256_parts(
        sorted(
            f"{row['partition']}\x1f{row.get('campaign_id') or ''}\x1f{row['gt']}\x1f{row['content']}"
            for row in rows
        )
    )


def _validate_output_dir(model_dir: Path, algorithm: str) -> None:
    resolved = model_dir.resolve()
    protected_dirs = [
        PARITY_V1_MODEL_DIR.resolve(),
        ROBUST.DEFAULT_MODEL_DIR.resolve(),
    ]
    # An explicit --model-dir must not let one robust algorithm replace the
    # other algorithm's versioned bundle, even when --overwrite is supplied.
    protected_dirs.extend(
        Path(identity["model_dir"]).resolve()
        for other_algorithm, identity in IDENTITIES.items()
        if other_algorithm != algorithm
    )
    for protected in protected_dirs:
        if resolved == protected or resolved.is_relative_to(protected):
            raise RobustClassicalError(
                f"{algorithm} robust training may not write into protected artifact directory {protected}"
            )


def train_all(
    algorithm: str,
    model_dir: Path | None = None,
    *,
    rows_by_proto: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    corpus_paths: Sequence[Path] | None = None,
    allow_legacy_groups: bool = False,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Train one isolated development arm from MQTT/TCP train+val only."""

    identity = _identity(algorithm)
    model_dir = Path(model_dir or identity["model_dir"])
    _validate_output_dir(model_dir, algorithm)
    if (model_dir / "manifest.json").exists() and not overwrite:
        raise RobustClassicalError(
            f"artifact already exists; pass overwrite=True to replace {model_dir}"
        )
    if rows_by_proto is not None and corpus_paths:
        raise RobustClassicalError("supply either rows_by_proto or corpus_paths, not both")
    if rows_by_proto is None and not corpus_paths and not allow_legacy_groups:
        raise ROBUST.RobustGBError(
            "the legacy frozen corpus has no campaign IDs; pass --allow-legacy-groups "
            "to acknowledge development-only content-hash grouping"
        )

    if rows_by_proto is None:
        loaded_rows, corpus_provenance = ROBUST.load_training_inputs(corpus_paths)
    else:
        loaded_rows = {
            proto: ROBUST.assert_training_rows(
                rows_by_proto.get(proto, []), proto, require_all_partitions=True
            )
            for proto in ROBUST_PROTOS
        }
        corpus_provenance = {"source_kind": "caller_supplied_validated_rows"}
    leakage = ROBUST.assert_no_frozen_test_overlap(loaded_rows)

    # Fail before creating output files when campaign metadata is absent.
    for proto in ROBUST_PROTOS:
        unique, _ = ROBUST._deduplicate_exact(loaded_rows[proto])
        ROBUST.resolve_groups(unique, allow_legacy_groups=allow_legacy_groups)

    model_dir.mkdir(parents=True, exist_ok=True)
    coap_policy = _inherit_coap(model_dir, algorithm)
    cv_reports: dict[str, Any] = {}
    selection_reports: dict[str, Any] = {}
    artifacts: dict[str, str] = {
        f"coap_{algorithm}": _relative_or_absolute(
            model_dir / f"coap_{algorithm}.joblib"
        )
    }
    artifact_hashes: dict[str, str] = {
        f"coap_{algorithm}": coap_policy["sha256"]
    }
    grouping_fallback_used = False

    for proto in ROBUST_PROTOS:
        rows = loaded_rows[proto]
        cv = cross_validate(
            rows,
            proto,
            algorithm,
            allow_legacy_groups=allow_legacy_groups,
        )
        final_rows, final_deduplication = ROBUST._deduplicate_exact(rows)
        model = fit_protocol(final_rows, proto, algorithm, cv["chosen"]["params"])
        model_path = model_dir / f"{proto}_{algorithm}.joblib"
        joblib.dump(BASE._model_payload(model), model_path, compress=3)
        cv["final_deduplication"] = final_deduplication
        cv_reports[proto] = cv
        selection_reports[proto] = model.selection
        artifacts[f"{proto}_{algorithm}"] = _relative_or_absolute(model_path)
        artifact_hashes[f"{proto}_{algorithm}"] = _file_sha256(model_path)
        grouping_fallback_used = grouping_fallback_used or bool(
            cv["grouping"]["development_only"]
        )

    development_reasons = ["arm/model version is explicitly robust_v2_dev"]
    if grouping_fallback_used:
        development_reasons.append(
            "content-hash grouping fallback used because campaign IDs were unavailable"
        )
    manifest = {
        "schema_version": "iot-nta-edge.classical-robust-manifest/v1",
        "kind": "classical_tabular",
        "arm": identity["arm"],
        "model_name": identity["model_name"],
        "model_version": MODEL_VERSION,
        "lifecycle": "development_only",
        "development_only": True,
        "headline_eligible": False,
        "development_reasons": development_reasons,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_hash": _sha256_parts(
            [FEATURE_SCHEMA_VERSION]
            + [
                name
                for proto in BASE.PROTOS
                for name in candidate_feature_names(proto)
            ]
        ),
        "algorithm": algorithm,
        "algorithms": [algorithm],
        "estimator": identity["display_name"],
        "seed": SEED,
        "pearson_threshold": PEARSON_THRESHOLD,
        "vif_threshold": VIF_THRESHOLD,
        "mandatory_features": MANDATORY_FEATURES,
        "hyperparameter_grid": robust_grid(algorithm),
        f"{algorithm}_grid": robust_grid(algorithm),
        "training_partitions": sorted(TRAINING_PARTITIONS),
        "forbidden_fit_partitions": sorted(WITHHELD_PARTITIONS),
        "test_labels_used_for_fit_or_selection": False,
        "test_content_used_only_for_leakage_audit": True,
        "live_windows_used_for_fit_or_selection": False,
        "frozen_test_content_overlap": leakage,
        "sample_weight_policy": (
            "inverse class frequency inside every fitting fold/final fit"
        ),
        "class_weight_policy": (
            "None; not combined with inverse-frequency sample_weight"
            if algorithm == "rf"
            else "not applicable to GaussianNB"
        ),
        "algorithm_limitations": (
            "Random Forest probabilities are descriptive and are not calibrated by this arm."
            if algorithm == "rf"
            else (
                "GaussianNB assumes conditionally independent Gaussian features; protected "
                "correlated/constant prompt indicators are intentionally retained for policy "
                "parity, so confidence may be overconfident and is not treated as calibrated."
            )
        ),
        "corpus": corpus_provenance,
        "training": {
            proto: {
                "n": len(loaded_rows[proto]),
                "fingerprint": _training_fingerprint(loaded_rows[proto]),
                "partitions": dict(
                    Counter(row["partition"] for row in loaded_rows[proto])
                ),
                "grouping": cv_reports[proto]["grouping"],
            }
            for proto in ROBUST_PROTOS
        },
        "coap": coap_policy,
        "artifacts": artifacts,
        "artifact_sha256": artifact_hashes,
        "python": sys.version,
        "platform": platform.platform(),
        "numpy": np.__version__,
        "sklearn": __import__("sklearn").__version__,
        "joblib": joblib.__version__,
        "created_unix": time.time(),
    }
    (model_dir / "cv.json").write_text(
        json.dumps(_json_safe(cv_reports), indent=2) + "\n"
    )
    (model_dir / "feature_selection.json").write_text(
        json.dumps(_json_safe(selection_reports), indent=2) + "\n"
    )
    # Written last: a manifest denotes a complete, loadable three-protocol arm.
    (model_dir / "manifest.json").write_text(
        json.dumps(_json_safe(manifest), indent=2) + "\n"
    )
    return manifest


def load_predictor(model_dir: Path | str) -> BASE.GBPredictor:
    """Load a robust RF/NB bundle, inferring and validating its algorithm."""

    model_dir = Path(model_dir)
    manifest_path = model_dir / "manifest.json"
    if not manifest_path.exists():
        raise RobustClassicalError(f"robust artifact is not trained: {manifest_path}")
    manifest = json.loads(manifest_path.read_text())
    algorithm = manifest.get("algorithm")
    identity = _identity(str(algorithm))
    if (
        manifest.get("arm") != identity["arm"]
        or manifest.get("model_name") != identity["model_name"]
        or manifest.get("algorithms") != [algorithm]
    ):
        raise RobustClassicalError("robust manifest arm/model/algorithm identity mismatch")
    return BASE.load_predictor(model_dir, algorithm=algorithm)


def load_rf_predictor(
    model_dir: Path | str = RF_DEFAULT_MODEL_DIR,
) -> BASE.GBPredictor:
    predictor = load_predictor(model_dir)
    if predictor.algorithm != "rf":
        raise RobustClassicalError("requested RF predictor from a non-RF robust bundle")
    return predictor


def load_nb_predictor(
    model_dir: Path | str = NB_DEFAULT_MODEL_DIR,
) -> BASE.GBPredictor:
    predictor = load_predictor(model_dir)
    if predictor.algorithm != "nb":
        raise RobustClassicalError("requested NB predictor from a non-NB robust bundle")
    return predictor


def load_parity_rf_predictor(
    model_dir: Path | str | None = None,
) -> BASE.GBPredictor:
    """Explicit parity control; prevents BASE's implicit GB default."""

    return BASE.load_predictor(model_dir or PARITY_V1_MODEL_DIR, algorithm="rf")


def load_parity_nb_predictor(
    model_dir: Path | str | None = None,
) -> BASE.GBPredictor:
    """Explicit parity control; prevents BASE's implicit GB default."""

    return BASE.load_predictor(model_dir or PARITY_V1_MODEL_DIR, algorithm="nb")


def evaluation_paths(algorithm: str, output_dir: Path = RESULTS) -> dict[str, Path]:
    """Return arm-specific paths that cannot overwrite GB/RF/NB parity outputs."""

    arm = _identity(algorithm)["arm"]
    output_dir = Path(output_dir)
    return {
        "rows": output_dir / f"{arm}__test.jsonl",
        "metrics": output_dir / f"metrics_{arm}.json",
        "report": output_dir / f"report_{arm}.md",
        "roc": output_dir / f"{arm}_roc.json",
    }


def evaluate_frozen(
    algorithm: str,
    model_dir: Path | None = None,
    output_dir: Path = RESULTS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate a locked robust RF/NB artifact on the ordered frozen snapshot."""

    identity = _identity(algorithm)
    model_dir = Path(model_dir or identity["model_dir"])
    manifest = json.loads((model_dir / "manifest.json").read_text())
    predictor = load_predictor(model_dir)
    if predictor.algorithm != algorithm:
        raise RobustClassicalError("requested evaluation algorithm does not match bundle")
    test_rows = BASE.current_test_rows()
    rows: list[dict[str, Any]] = []
    for row in test_rows:
        prediction, elapsed_ms = predictor.predict_window(row["content"], row["proto"])
        rows.append(
            {
                "proto": row["proto"],
                "content": row["content"],
                "gt": row["gt"],
                "pred": prediction,
                "ms": elapsed_ms,
            }
        )
    fingerprint = BASE.test_snapshot_fingerprint(test_rows)
    if BASE.test_snapshot_fingerprint(rows) != fingerprint:
        raise RobustClassicalError(
            "robust output failed ordered frozen-test fingerprint assertion"
        )

    classification = BASE.M.classification_metrics(rows)
    clean = BASE.M.clean_subset_metrics(rows)
    latency = BASE.M.latency_stats(rows)
    gates = BASE.M.check_gates(classification, clean)
    markdown, payload = BASE.M.render_report(
        identity["arm"], classification, clean, latency, gates=gates
    )
    payload.update(
        {
            "arm": identity["arm"],
            "model_name": identity["model_name"],
            "model_version": MODEL_VERSION,
            "algorithm": algorithm,
            "development_only": True,
            "headline_eligible": False,
            "evaluation_scope": (
                "ordered frozen test snapshot; post-lock evaluation only"
            ),
            "serving": {
                "kind": "classical_tabular",
                "feature_schema": FEATURE_SCHEMA_VERSION,
                "model_dir": _relative_or_absolute(model_dir),
                "test_snapshot_fingerprint": fingerprint,
                "manifest_created_unix": manifest.get("created_unix"),
            },
            "footprint": {
                "kind": "classical_tabular",
                "artifact_bytes": sum(
                    (model_dir / f"{proto}_{algorithm}.joblib").stat().st_size
                    for proto in BASE.PROTOS
                ),
                "vram": None,
                "tokens_per_second": None,
            },
        }
    )
    # This must use the inferred RF/NB predictor, never BASE's implicit GB arm.
    payload["roc"] = BASE._roc_for_rows(predictor, rows)
    paths = evaluation_paths(algorithm, output_dir)
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    paths["rows"].write_text("".join(json.dumps(row) + "\n" for row in rows))
    paths["metrics"].write_text(json.dumps(_json_safe(payload), indent=2) + "\n")
    paths["report"].write_text(markdown + "\n")
    paths["roc"].write_text(json.dumps(_json_safe(payload["roc"]), indent=2) + "\n")
    return rows, payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=("train", "evaluate", "all"), nargs="?", default="train"
    )
    parser.add_argument("--algorithm", choices=SUPPORTED_ALGORITHMS, required=True)
    parser.add_argument("--model-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, default=RESULTS)
    parser.add_argument("--corpus", type=Path, nargs="+", help="validated campaign JSONL path(s)")
    parser.add_argument(
        "--allow-legacy-groups",
        "--development-only-content-hash-groups",
        dest="allow_legacy_groups",
        action="store_true",
        help="explicit non-publishable fallback for legacy train+val rows without campaign IDs",
    )
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    identity = _identity(args.algorithm)
    model_dir = args.model_dir or identity["model_dir"]

    if args.command in ("train", "all"):
        manifest = train_all(
            args.algorithm,
            model_dir,
            corpus_paths=args.corpus,
            allow_legacy_groups=args.allow_legacy_groups,
            overwrite=args.overwrite,
        )
        print(f"trained {manifest['arm']} -> {model_dir}")
        print(
            f"development_only={manifest['development_only']}; "
            f"headline_eligible={manifest['headline_eligible']}"
        )
    elif args.corpus:
        parser.error("--corpus applies only to train/all")

    if args.command in ("evaluate", "all"):
        rows, payload = evaluate_frozen(args.algorithm, model_dir, args.output_dir)
        headline = payload["classification"]["headline"]
        print(
            f"evaluated {identity['arm']}: n={len(rows)} "
            f"mqtt_dos={headline['mqtt_dos_recall']} "
            f"-> {evaluation_paths(args.algorithm, args.output_dir)['metrics']}"
        )


if __name__ == "__main__":
    main()
