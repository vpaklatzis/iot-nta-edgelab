"""Parity-safe classical Gradient-Boosting baseline for IoT-NTA-Edge.

This module deliberately consumes only frozen prompt+window records and the shared
``gb_features`` parser.  It owns the train-only selection/CV protocol, serialized
per-protocol estimators, and a lightweight predictor interface used by offline and
live-window replay.  It never rebuilds a split or reads packet/database metadata.

Typical use (from IoT-NTA-Edge):

    venv/bin/python src/gb_baseline.py train
    venv/bin/python src/gb_baseline.py evaluate
    venv/bin/python src/gb_baseline.py all

The artifact directory is versioned so a replay records exactly which representation
and estimators produced each prediction.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import math
import platform
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.inspection import permutation_importance
from sklearn.metrics import (balanced_accuracy_score, f1_score, matthews_corrcoef,
                             precision_recall_fscore_support, roc_auc_score, roc_curve)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.naive_bayes import GaussianNB
from sklearn.preprocessing import MinMaxScaler, label_binarize

# When invoked as ``python src/gb_baseline.py``, pickle must still record the
# stable importable module name rather than ``__main__``. Replay/performance run
# in fresh processes and load these bundles via ``import gb_baseline``.
if __name__ == "__main__":
    sys.modules.setdefault("gb_baseline", sys.modules[__name__])

sys.path.insert(0, str(Path(__file__).parent))
import metrics as M  # noqa: E402
from gb_features import (FEATURE_SCHEMA_VERSION, FeatureParseError, candidate_feature_names,
                         extract_features)


ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
RESULTS = ROOT / "results"
DEFAULT_MODEL_DIR = ROOT / "artifacts" / "gb" / "parity_v1"
PROTOS = ("coap", "mqtt", "tcp")
ALGORITHMS = ("gb", "nb", "rf")
SEED = 42
VIF_THRESHOLD = 5.0
PEARSON_THRESHOLD = 0.30


class GBBaselineError(RuntimeError):
    """A fail-closed invariant violation in GB data/model handling."""


def _sha256_bytes(parts: Iterable[str]) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(part.encode("utf-8"))
        h.update(b"\0")
    return h.hexdigest()


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _json_safe(value: Any) -> Any:
    """Recursively replace numpy/non-finite values before writing a manifest."""
    if isinstance(value, np.generic):
        value = value.item()
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        raise GBBaselineError(f"missing frozen split: {path}")
    rows = []
    for lineno, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        try:
            content = row["messages"][0]["content"]
            label = row["meta"]["label"]
            proto = row["meta"]["protocol"]
        except (KeyError, IndexError, TypeError) as exc:
            raise GBBaselineError(f"malformed record {path}:{lineno}") from exc
        if not isinstance(content, str) or not isinstance(label, str) or proto not in PROTOS:
            raise GBBaselineError(f"invalid content/label/proto at {path}:{lineno}")
        rows.append({"proto": proto, "content": content, "gt": label, "source": str(path), "line": lineno})
    return rows


def load_frozen(proto: str, split: str) -> list[dict[str, Any]]:
    if proto not in PROTOS:
        raise GBBaselineError(f"unknown protocol {proto!r}")
    rows = _read_jsonl(DATA / f"{proto}_{split}.jsonl")
    if any(r["proto"] != proto for r in rows):
        raise GBBaselineError(f"protocol metadata mismatch in {proto}_{split}.jsonl")
    return rows


def _flow_body(content: str) -> str:
    if "<FLOW_START>" not in content or "<FLOW_END>" not in content:
        return ""
    return content.split("<FLOW_START>", 1)[1].split("<FLOW_END>", 1)[0]


def split_audit() -> dict[str, Any]:
    """Assert no exact full-window leakage and disclose body-only collisions."""
    report: dict[str, Any] = {"protocols": {}, "pass": True}
    for proto in PROTOS:
        by_split = {s: load_frozen(proto, s) for s in ("train", "val", "test")}
        full = {s: {r["content"] for r in rows} for s, rows in by_split.items()}
        overlaps = {
            "train_val": len(full["train"] & full["val"]),
            "train_test": len(full["train"] & full["test"]),
            "val_test": len(full["val"] & full["test"]),
        }
        if any(overlaps.values()):
            raise GBBaselineError(f"exact full-window leakage in {proto}: {overlaps}")

        # A bare-flow collision is recorded rather than treated as a split rewrite: the existing
        # audit deliberately distinguishes summary context from a body-only representation.
        body_labels: dict[str, set[str]] = defaultdict(set)
        for rows in by_split.values():
            for r in rows:
                body = _flow_body(r["content"]).strip()
                if body:
                    body_labels[body].add(r["gt"])
        conflicts = sum(1 for labels in body_labels.values() if len(labels) > 1)
        report["protocols"][proto] = {
            "n": {s: len(rows) for s, rows in by_split.items()},
            "full_overlap": overlaps,
            "bare_body_label_conflicts": conflicts,
        }
    return report


def _deduplicate_exact(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Remove exact duplicate training inputs only; conflicting labels fail closed."""
    by_content: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_content[row["content"]].append(row)
    out, duplicate_copies = [], 0
    for content, group in by_content.items():
        labels = {r["gt"] for r in group}
        if len(labels) != 1:
            raise GBBaselineError(f"conflicting labels for duplicate frozen content ({len(group)} rows)")
        out.append(group[0])
        duplicate_copies += len(group) - 1
    return out, {"input_rows": len(rows), "unique_rows": len(out), "duplicate_copies_removed": duplicate_copies}


def _as_matrix(rows: list[dict[str, Any]], proto: str) -> tuple[np.ndarray, list[str]]:
    names = candidate_feature_names(proto)
    matrix: list[list[float]] = []
    for row in rows:
        try:
            feats = extract_features(row["content"], proto)
        except FeatureParseError as exc:
            where = f"{row.get('source', '?')}:{row.get('line', '?')}"
            raise GBBaselineError(f"feature parser failed at {where}: {exc}") from exc
        if list(feats) != names:
            raise GBBaselineError(
                f"feature schema/order drift for {proto}: expected {len(names)} candidates, got {len(feats)}"
            )
        matrix.append([float(feats[name]) for name in names])
    if not matrix:
        raise GBBaselineError(f"empty {proto} fitting matrix")
    return np.asarray(matrix, dtype=float), names


def _augment_missing(X: np.ndarray, names: list[str]) -> tuple[np.ndarray, list[str]]:
    """Give every input an explicit missingness indicator; constants later disappear."""
    missing = np.isnan(X).astype(float)
    return np.hstack([X, missing]), names + [f"{name}__missing" for name in names]


def _pearson(x: np.ndarray, y: np.ndarray) -> float:
    if len(x) < 2 or np.std(x) <= 1e-12 or np.std(y) <= 1e-12:
        return 0.0
    value = float(np.corrcoef(x, y)[0, 1])
    return value if math.isfinite(value) else 0.0


def _vif_values(X: np.ndarray) -> list[float]:
    """VIF = 1/(1-R²), computed with an intercept and robust to singular designs."""
    n_features = X.shape[1]
    if n_features == 1:
        return [1.0]
    values: list[float] = []
    for idx in range(n_features):
        y = X[:, idx]
        others = np.delete(X, idx, axis=1)
        design = np.column_stack([np.ones(len(y)), others])
        try:
            coef, _, _, _ = np.linalg.lstsq(design, y, rcond=None)
            residual = y - design @ coef
            ss_res = float(residual @ residual)
            centered = y - y.mean()
            ss_tot = float(centered @ centered)
            if ss_tot <= 1e-15:
                values.append(float("inf"))
                continue
            r2 = 1.0 - ss_res / ss_tot
            if r2 >= 1.0 - 1e-12:
                values.append(float("inf"))
            else:
                values.append(max(1.0, 1.0 / max(1e-12, 1.0 - r2)))
        except np.linalg.LinAlgError:
            values.append(float("inf"))
    return values


def _select_features(X: np.ndarray, y: np.ndarray, names: list[str]) -> tuple[np.ndarray, list[str], dict[str, Any]]:
    """Train-only one-vs-rest Pearson screening followed by deterministic VIF elimination."""
    nonconstant = [idx for idx in range(X.shape[1]) if np.std(X[:, idx]) > 1e-12]
    dropped_constant = [names[idx] for idx in range(X.shape[1]) if idx not in nonconstant]
    if not nonconstant:
        raise GBBaselineError("all feature candidates are constant after imputation")
    X_work = X[:, nonconstant]
    work_names = [names[idx] for idx in nonconstant]
    classes = sorted(set(y.tolist()))
    pearson: dict[str, dict[str, float]] = {}
    relevance: dict[str, float] = {}
    retained_idx: list[int] = []
    for idx, name in enumerate(work_names):
        values = {cls: round(_pearson(X_work[:, idx], (y == cls).astype(float)), 8) for cls in classes}
        pearson[name] = values
        relevance[name] = max(abs(v) for v in values.values())
        if relevance[name] >= PEARSON_THRESHOLD:
            retained_idx.append(idx)
    dropped_pearson = [name for idx, name in enumerate(work_names) if idx not in retained_idx]
    if not retained_idx:
        raise GBBaselineError(
            f"no {len(work_names)} nonconstant features met |r| >= {PEARSON_THRESHOLD}; selection is predeclared to stop"
        )

    selected = retained_idx[:]
    vif_removals: list[dict[str, Any]] = []
    while len(selected) > 1:
        vifs = _vif_values(X_work[:, selected])
        peak = max(vifs)
        if peak <= VIF_THRESHOLD:
            break
        candidates = [local for local, value in enumerate(vifs) if abs(value - peak) <= 1e-9 or
                      (math.isinf(value) and math.isinf(peak))]
        # Higher VIF loses; for ties, lower label relevance then lexical name loses.
        local = min(candidates, key=lambda p: (relevance[work_names[selected[p]]], work_names[selected[p]]))
        original = selected.pop(local)
        vif_removals.append({"feature": work_names[original], "vif": peak,
                             "max_abs_pearson": relevance[work_names[original]]})

    final_names = [work_names[idx] for idx in selected]
    selected_work_indices = selected
    selected_original_indices = [nonconstant[idx] for idx in selected_work_indices]
    report = {
        "pearson_threshold": PEARSON_THRESHOLD,
        "vif_threshold": VIF_THRESHOLD,
        "classes": classes,
        "candidate_count": len(names),
        "dropped_constant": dropped_constant,
        "pearson": pearson,
        "relevance_max_abs": relevance,
        "dropped_pearson": dropped_pearson,
        "vif_removals": vif_removals,
        "retained": final_names,
        "retained_work_indices": selected_original_indices,
        "final_vif": {name: value for name, value in zip(final_names, _vif_values(X_work[:, selected]))},
    }
    return X[:, selected_original_indices], final_names, report


def _sample_weights(y: np.ndarray) -> np.ndarray:
    counts = Counter(y.tolist())
    classes = len(counts)
    n = len(y)
    return np.asarray([n / (classes * counts[label]) for label in y], dtype=float)


def algorithm_grid(algorithm: str) -> list[dict[str, Any]]:
    if algorithm == "gb":
        return [
            {"n_estimators": n, "learning_rate": lr, "max_depth": depth, "min_samples_leaf": leaf,
             "subsample": 1.0, "random_state": SEED}
            for n, lr, depth, leaf in itertools.product((100, 200), (0.05, 0.10), (1, 2), (1, 3))
        ]
    if algorithm == "nb":
        return [{"var_smoothing": s} for s in (1e-11, 1e-9, 1e-7)]
    if algorithm == "rf":
        return [
            {"n_estimators": 500, "max_features": "sqrt", "max_depth": depth,
             "min_samples_leaf": leaf, "class_weight": None, "n_jobs": 1, "random_state": SEED}
            for depth, leaf in itertools.product((None, 6), (1, 3))
        ]
    raise GBBaselineError(f"unsupported algorithm {algorithm!r}")


def _make_estimator(algorithm: str, params: dict[str, Any]):
    if algorithm == "gb":
        return GradientBoostingClassifier(loss="log_loss", **params)
    if algorithm == "nb":
        return GaussianNB(**params)
    if algorithm == "rf":
        return RandomForestClassifier(**params)
    raise GBBaselineError(f"unsupported algorithm {algorithm!r}")


@dataclass
class FittedProtocolModel:
    """Serializable parser + preprocessing + estimator bundle for one protocol."""

    proto: str
    algorithm: str
    feature_schema_version: str
    raw_candidate_names: list[str]
    working_feature_names: list[str]
    retained_names: list[str]
    retained_indices: list[int]
    imputer: Any
    scaler: Any
    estimator: Any
    selection: dict[str, Any]
    params: dict[str, Any]

    def _transform(self, contents: list[str]) -> np.ndarray:
        rows = []
        for content in contents:
            feats = extract_features(content, self.proto)
            if list(feats) != self.raw_candidate_names:
                raise GBBaselineError(f"feature schema drift while predicting {self.proto}")
            rows.append([float(feats[name]) for name in self.raw_candidate_names])
        raw = np.asarray(rows, dtype=float)
        work, names = _augment_missing(raw, self.raw_candidate_names)
        if names != self.working_feature_names:
            raise GBBaselineError("missingness feature order drift")
        imputed = self.imputer.transform(work)
        return self.scaler.transform(imputed[:, self.retained_indices])

    def predict_contents(self, contents: list[str]) -> np.ndarray:
        return self.estimator.predict(self._transform(contents))

    def predict_proba_contents(self, contents: list[str]) -> np.ndarray:
        return self.estimator.predict_proba(self._transform(contents))


# Classes defined while this file is executed as a script otherwise pickle as
# ``__main__.FittedProtocolModel``. Force the durable import path used by replay
# workers, and pair it with the sys.modules alias installed near the imports.
FittedProtocolModel.__module__ = "gb_baseline"


def _model_payload(model: FittedProtocolModel) -> dict[str, Any]:
    """Use only built-in containers at the joblib boundary.

    This avoids a fragile pickle dependency on whether this file was launched as a
    script or imported as a module; sklearn components themselves are joblib-safe.
    """
    return {
        "_gb_protocol_model_payload": 1,
        "proto": model.proto,
        "algorithm": model.algorithm,
        "feature_schema_version": model.feature_schema_version,
        "raw_candidate_names": model.raw_candidate_names,
        "working_feature_names": model.working_feature_names,
        "retained_names": model.retained_names,
        "retained_indices": model.retained_indices,
        "imputer": model.imputer,
        "scaler": model.scaler,
        "estimator": model.estimator,
        "selection": model.selection,
        "params": model.params,
    }


def _model_from_payload(payload: Any) -> FittedProtocolModel:
    if not isinstance(payload, dict) or payload.get("_gb_protocol_model_payload") != 1:
        raise GBBaselineError("GB artifact has an unsupported serialization format; retrain it")
    fields = {key: payload[key] for key in (
        "proto", "algorithm", "feature_schema_version", "raw_candidate_names", "working_feature_names",
        "retained_names", "retained_indices", "imputer", "scaler", "estimator", "selection", "params",
    )}
    return FittedProtocolModel(**fields)


def fit_protocol(rows: list[dict[str, Any]], proto: str, algorithm: str,
                 params: dict[str, Any]) -> FittedProtocolModel:
    """Fit one protocol entirely from the supplied training rows."""
    if not rows or any(row["proto"] != proto for row in rows):
        raise GBBaselineError(f"invalid {proto} rows passed to fit_protocol")
    X_raw, raw_names = _as_matrix(rows, proto)
    X_work, working_names = _augment_missing(X_raw, raw_names)
    imputer = SimpleImputer(strategy="median", keep_empty_features=True)
    X_imputed = imputer.fit_transform(X_work)
    y = np.asarray([row["gt"] for row in rows], dtype=object)
    X_selected, retained_names, selection = _select_features(X_imputed, y, working_names)
    retained_indices = [working_names.index(name) for name in retained_names]
    scaler = MinMaxScaler()
    X_scaled = scaler.fit_transform(X_selected)
    estimator = _make_estimator(algorithm, params)
    estimator.fit(X_scaled, y, sample_weight=_sample_weights(y))
    return FittedProtocolModel(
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


def _fold_score(model: FittedProtocolModel, rows: list[dict[str, Any]]) -> dict[str, Any]:
    y_true = [row["gt"] for row in rows]
    y_pred = model.predict_contents([row["content"] for row in rows]).tolist()
    labels = sorted(set(y_true))
    p, r, f1, n = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    return {
        "macro_f1": float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "mcc": float(matthews_corrcoef(y_true, y_pred)),
        "per_class": {label: {"p": float(pp), "r": float(rr), "f1": float(ff), "n": int(nn)}
                      for label, pp, rr, ff, nn in zip(labels, p, r, f1, n)},
    }


def _descriptive_importance(model: FittedProtocolModel) -> dict[str, Any] | None:
    """Model-native importances, explicitly descriptive rather than causal."""
    values = getattr(model.estimator, "feature_importances_", None)
    if values is None:
        return None
    return {name: float(value) for name, value in zip(model.retained_names, values)}


def _permutation_importance_folds(unique_rows: list[dict[str, Any]], index_folds, proto: str,
                                  algorithm: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    """Held-out-CV permutation importances after the final config is chosen.

    They are never used for feature or hyperparameter selection.  Each fold owns its
    selector/preprocessor, so an importance is attached to the features actually
    available in that fold rather than leaking the final fit into validation.
    """
    if algorithm != "gb":
        return []
    out: list[dict[str, Any]] = []
    for fold, (train_idx, val_idx) in enumerate(index_folds, 1):
        train_rows = [unique_rows[i] for i in train_idx]
        val_rows = [unique_rows[i] for i in val_idx]
        model = fit_protocol(train_rows, proto, algorithm, params)
        X_val = model._transform([row["content"] for row in val_rows])
        y_val = np.asarray([row["gt"] for row in val_rows], dtype=object)
        result = permutation_importance(model.estimator, X_val, y_val, scoring="f1_macro",
                                        n_repeats=20, random_state=SEED + fold, n_jobs=1)
        out.append({
            "fold": fold,
            "n_val": len(val_rows),
            "retained_features": model.retained_names,
            "importance_mean": {name: float(value) for name, value in
                                zip(model.retained_names, result.importances_mean)},
            "importance_sd": {name: float(value) for name, value in
                              zip(model.retained_names, result.importances_std)},
        })
    return out


def cross_validate(rows: list[dict[str, Any]], proto: str, algorithm: str) -> dict[str, Any]:
    """Five-fold group CV with all preprocessing/selection refit in every fold."""
    unique_rows, dedup = _deduplicate_exact(rows)
    y = np.asarray([row["gt"] for row in unique_rows], dtype=object)
    groups = np.asarray([_sha256_bytes([row["content"]]) for row in unique_rows], dtype=object)
    class_counts = Counter(y.tolist())
    if min(class_counts.values()) < 5:
        raise GBBaselineError(f"{proto} has insufficient class support for five-fold CV: {dict(class_counts)}")
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    index_folds = list(cv.split(np.zeros(len(unique_rows)), y, groups))
    configs: list[dict[str, Any]] = []
    for params in algorithm_grid(algorithm):
        folds: list[dict[str, Any]] = []
        for fold, (train_idx, val_idx) in enumerate(index_folds, 1):
            train_rows = [unique_rows[i] for i in train_idx]
            val_rows = [unique_rows[i] for i in val_idx]
            model = fit_protocol(train_rows, proto, algorithm, params)
            score = _fold_score(model, val_rows)
            score["fold"] = fold
            score["n_train"] = len(train_rows)
            score["n_val"] = len(val_rows)
            score["retained_features"] = model.retained_names
            folds.append(score)
        macro = [f["macro_f1"] for f in folds]
        configs.append({
            "params": params,
            "folds": folds,
            "mean_macro_f1": float(np.mean(macro)),
            "sd_macro_f1": float(np.std(macro, ddof=1)) if len(macro) > 1 else 0.0,
            "mean_balanced_accuracy": float(np.mean([f["balanced_accuracy"] for f in folds])),
            "mean_mcc": float(np.mean([f["mcc"] for f in folds])),
        })

    def _tie_key(entry: dict[str, Any]) -> tuple[float, float, float, float]:
        p = entry["params"]
        # Higher metric wins; designated deterministic simpler-model tie breaks follow.
        return (-entry["mean_macro_f1"], float(p.get("max_depth") or 0),
                float(p.get("n_estimators") or 0), float(p.get("learning_rate") or p.get("var_smoothing") or 0))

    configs.sort(key=_tie_key)
    chosen = configs[0]
    chosen["permutation_importance_folds"] = _permutation_importance_folds(
        unique_rows, index_folds, proto, algorithm, chosen["params"])
    return {
        "proto": proto,
        "algorithm": algorithm,
        "seed": SEED,
        "folds": 5,
        "deduplication": dedup,
        "class_counts": dict(class_counts),
        "selection_rule": "highest mean macro-F1; deterministic simpler-model tie break",
        "chosen": chosen,
        "candidates": configs,
    }


def _split_hashes() -> dict[str, str]:
    return {f"{proto}_{split}": _file_sha256(DATA / f"{proto}_{split}.jsonl")
            for proto in PROTOS for split in ("train", "val", "test")}


def current_test_rows() -> list[dict[str, Any]]:
    """Use eval's canonical ordered test loader, with a strict, dependency-light fallback."""
    try:
        import eval as E
        rows = E.load_test()
    except Exception:
        rows = []
        for proto in PROTOS:
            rows.extend({k: row[k] for k in ("proto", "content", "gt")} for row in load_frozen(proto, "test"))
    if [row["proto"] for row in rows] != (["coap"] * 146 + ["mqtt"] * 237 + ["tcp"] * 120):
        # Do not hard-code this as a way to build a split; it protects the approved current snapshot.
        raise GBBaselineError(f"unexpected current test ordering/counts: {Counter(r['proto'] for r in rows)}")
    return rows


def test_snapshot_fingerprint(rows: list[dict[str, Any]] | None = None) -> str:
    rows = rows or current_test_rows()
    return _sha256_bytes(f"{r['proto']}\x1f{r['gt']}\x1f{r['content']}" for r in rows)


def _model_path(model_dir: Path, proto: str, algorithm: str) -> Path:
    return model_dir / f"{proto}_{algorithm}.joblib"


def train_all(model_dir: Path = DEFAULT_MODEL_DIR, algorithms: tuple[str, ...] = ALGORITHMS) -> dict[str, Any]:
    """Run CV on frozen train+val, fit final bundles, and save full provenance."""
    model_dir = Path(model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)
    audit = split_audit()
    cv_report: dict[str, Any] = {}
    selection_report: dict[str, Any] = {}
    importance_report: dict[str, Any] = {}
    saved: dict[str, str] = {}
    for proto in PROTOS:
        train_val = load_frozen(proto, "train") + load_frozen(proto, "val")
        final_rows, final_dedup = _deduplicate_exact(train_val)
        for algorithm in algorithms:
            cv = cross_validate(train_val, proto, algorithm)
            params = cv["chosen"]["params"]
            model = fit_protocol(final_rows, proto, algorithm, params)
            path = _model_path(model_dir, proto, algorithm)
            joblib.dump(_model_payload(model), path, compress=3)
            cv_report[f"{proto}_{algorithm}"] = cv
            selection_report[f"{proto}_{algorithm}"] = model.selection
            importance_report[f"{proto}_{algorithm}"] = {
                "model_native": _descriptive_importance(model),
                "held_out_cv_permutation": cv["chosen"].get("permutation_importance_folds", []),
                "note": "descriptive only; never used for feature or hyperparameter selection",
            }
            saved[f"{proto}_{algorithm}"] = str(path.relative_to(ROOT))
            cv_report[f"{proto}_{algorithm}"]["final_deduplication"] = final_dedup

    manifest = {
        "kind": "classical_tabular",
        "arm": "gb",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_hash": _sha256_bytes([FEATURE_SCHEMA_VERSION] +
                                               [n for proto in PROTOS for n in candidate_feature_names(proto)]),
        "seed": SEED,
        "pearson_threshold": PEARSON_THRESHOLD,
        "vif_threshold": VIF_THRESHOLD,
        "sample_weight_policy": "inverse frequency after exact duplicate collapse, calculated per fitting fold",
        "split_hashes": _split_hashes(),
        "split_audit": audit,
        "test_snapshot": {"n": len(current_test_rows()), "fingerprint": test_snapshot_fingerprint()},
        "algorithms": list(algorithms),
        "artifacts": saved,
        "python": sys.version,
        "platform": platform.platform(),
        "numpy": np.__version__,
        "sklearn": __import__("sklearn").__version__,
        "joblib": joblib.__version__,
        "created_unix": time.time(),
        "test_labels_used_for_fit_or_selection": False,
    }
    (model_dir / "cv.json").write_text(json.dumps(_json_safe(cv_report), indent=2))
    (model_dir / "feature_selection.json").write_text(json.dumps(_json_safe(selection_report), indent=2))
    (model_dir / "manifest.json").write_text(json.dumps(_json_safe(manifest), indent=2))
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "gb_cv.json").write_text(json.dumps(_json_safe(cv_report), indent=2))
    (RESULTS / "gb_feature_selection.json").write_text(json.dumps(_json_safe(selection_report), indent=2))
    (RESULTS / "gb_feature_importance.json").write_text(json.dumps(_json_safe(importance_report), indent=2))
    # Rich raw-tabular data is intentionally unavailable until an aligned immutable packet archive is
    # supplied. Persisting the reason prevents a silently substituted, unfair "rich" result.
    (RESULTS / "gb_rich_status.json").write_text(json.dumps({
        "status": "unavailable",
        "scope": "CoAP-only raw-tabular upper bound",
        "reason": "no immutable raw packet archive with verified frozen-window mapping is present",
        "headline_eligible": False,
    }, indent=2))
    return manifest


class GBPredictor:
    """Per-protocol GB bundle with the narrow replay-friendly prediction interface."""

    def __init__(self, models: dict[str, FittedProtocolModel], model_dir: Path, algorithm: str = "gb"):
        self.models = models
        self.model_dir = Path(model_dir)
        self.algorithm = algorithm

    def predict_window(self, content: str, proto: str) -> tuple[str, float]:
        if proto not in self.models:
            raise GBBaselineError(f"no {self.algorithm} model for routed protocol {proto!r}")
        start = time.perf_counter()
        prediction = self.models[proto].predict_contents([content])[0]
        return str(prediction), (time.perf_counter() - start) * 1000.0

    def predict_proba_window(self, content: str, proto: str) -> tuple[np.ndarray, list[str]]:
        model = self.models[proto]
        return model.predict_proba_contents([content])[0], [str(c) for c in model.estimator.classes_]


def load_predictor(model_dir: Path | str | None = None, algorithm: str = "gb") -> GBPredictor:
    """Load the primary replay API expected by score_live/measure_perf."""
    model_dir = Path(model_dir) if model_dir else DEFAULT_MODEL_DIR
    manifest_path = model_dir / "manifest.json"
    if not manifest_path.exists():
        raise GBBaselineError(f"GB artifacts are not trained: {manifest_path}")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
        raise GBBaselineError(
            f"feature schema mismatch: artifact={manifest.get('feature_schema_version')} runtime={FEATURE_SCHEMA_VERSION}"
        )
    models: dict[str, FittedProtocolModel] = {}
    for proto in PROTOS:
        path = _model_path(model_dir, proto, algorithm)
        if not path.exists():
            raise GBBaselineError(f"missing GB artifact: {path}")
        model = _model_from_payload(joblib.load(path))
        if model.proto != proto or model.algorithm != algorithm:
            raise GBBaselineError(f"protocol/algorithm mismatch in {path}")
        models[proto] = model
    return GBPredictor(models, model_dir, algorithm)


def _artifact_footprint(model_dir: Path, algorithm: str) -> dict[str, Any]:
    paths = [_model_path(model_dir, proto, algorithm) for proto in PROTOS]
    byte_count = sum(path.stat().st_size for path in paths if path.exists())
    return {
        "kind": "classical_tabular",
        "feature_schema": FEATURE_SCHEMA_VERSION,
        "artifact_bytes": byte_count,
        "artifact_kib": round(byte_count / 1024.0, 2),
        "gguf_bytes": None,
        "gguf_gib": None,
        "params": "tabular Gradient Boosting" if algorithm == "gb" else f"tabular {algorithm.upper()}",
        "quant": "N/A (CPU sklearn)",
    }


def _roc_for_rows(predictor: GBPredictor, rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for proto in PROTOS:
        sub = [row for row in rows if row["proto"] == proto]
        if not sub:
            continue
        model = predictor.models[proto]
        labels = [str(c) for c in model.estimator.classes_]
        proba = model.predict_proba_contents([row["content"] for row in sub])
        y = [row["gt"] for row in sub]
        y_bin = label_binarize(y, classes=labels)
        if len(labels) == 2:
            y_bin = np.column_stack([1 - y_bin[:, 0], y_bin[:, 0]])
        per_class: dict[str, Any] = {}
        for index, label in enumerate(labels):
            target = y_bin[:, index]
            if len(set(target.tolist())) < 2:
                per_class[label] = {"auc": None, "fpr": [], "tpr": []}
                continue
            fpr, tpr, _ = roc_curve(target, proba[:, index])
            per_class[label] = {"auc": float(roc_auc_score(target, proba[:, index])),
                                "fpr": [float(v) for v in fpr], "tpr": [float(v) for v in tpr]}
        out[proto] = {"classes": labels, "per_class": per_class}
    return out


def evaluate(algorithm: str = "gb", model_dir: Path = DEFAULT_MODEL_DIR,
             output_dir: Path = RESULTS) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Score an already-trained bundle on exactly the current ordered frozen test snapshot."""
    predictor = load_predictor(model_dir, algorithm=algorithm)
    test = current_test_rows()
    rows: list[dict[str, Any]] = []
    for row in test:
        pred, ms = predictor.predict_window(row["content"], row["proto"])
        rows.append({"proto": row["proto"], "content": row["content"], "gt": row["gt"],
                     "pred": pred, "ms": ms})
    if test_snapshot_fingerprint(rows) != test_snapshot_fingerprint(test):
        raise GBBaselineError("GB output failed ordered snapshot fingerprint assertion")

    classification = M.classification_metrics(rows)
    clean = M.clean_subset_metrics(rows)
    latency = M.latency_stats(rows)
    gates = M.check_gates(classification, clean)
    label = "gb" if algorithm == "gb" else f"gb_{algorithm}"
    report_markdown, payload = M.render_report(label, classification, clean, latency, gates=gates)
    payload["footprint"] = _artifact_footprint(Path(model_dir), algorithm)
    payload["serving"] = {
        "kind": "classical_tabular",
        "feature_schema": FEATURE_SCHEMA_VERSION,
        "model_dir": str(Path(model_dir).relative_to(ROOT)) if Path(model_dir).is_relative_to(ROOT) else str(model_dir),
        "test_snapshot_fingerprint": test_snapshot_fingerprint(test),
    }
    payload["roc"] = _roc_for_rows(predictor, rows)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / f"{label}__test.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    (output_dir / f"metrics_{label}.json").write_text(json.dumps(_json_safe(payload), indent=2))
    (output_dir / f"report_{label}.md").write_text(report_markdown + "\n")
    if algorithm == "gb":
        (output_dir / "gb_roc.json").write_text(json.dumps(_json_safe(payload["roc"]), indent=2))
    return rows, payload


def write_control_ranking(payloads: dict[str, dict[str, Any]], model_dir: Path = DEFAULT_MODEL_DIR,
                          output_dir: Path = RESULTS) -> None:
    """Write the transparent NB/RF/GB comparison artifact used by the results narrative."""
    cv_path = Path(model_dir) / "cv.json"
    cv = json.loads(cv_path.read_text()) if cv_path.exists() else {}
    entries = []
    for algorithm, payload in payloads.items():
        classification = payload["classification"]
        protocol_cv = {}
        for proto in PROTOS:
            chosen = (cv.get(f"{proto}_{algorithm}", {}).get("chosen") or {})
            protocol_cv[proto] = {
                "mean_macro_f1": chosen.get("mean_macro_f1"),
                "sd_macro_f1": chosen.get("sd_macro_f1"),
                "params": chosen.get("params"),
            }
        entries.append({
            "algorithm": algorithm,
            "headline": classification["headline"],
            "combined": classification["aggregates"]["combined"],
            "per_protocol": {
                proto: classification["aggregates"].get(proto) for proto in PROTOS
            },
            "cv": protocol_cv,
        })
    output_dir = Path(output_dir)
    (output_dir / "gb_controls.json").write_text(json.dumps(_json_safe({
        "schema_version": "iot-nta-edge.gb-controls/v1",
        "test_snapshot_fingerprint": test_snapshot_fingerprint(),
        "selection": "GB/NB/RF share frozen windows, train-only selection, preprocessing, and inverse-frequency weights",
        "entries": entries,
    }), indent=2))


def write_pairing_status(output_dir: Path = RESULTS) -> None:
    """Make the required fresh base/E4B pairing state explicit rather than silently zipping caches."""
    expected = current_test_rows()
    arms = {
        "e2b_base_q4": ROOT.parent / "models_extra/gemma-4-E2B-it-GGUF/gemma-4-E2B-it-Q4_K_M.gguf",
        "e4b_base_q4": ROOT.parent / "models_base/gemma-4-E4B-it-Q4_K_M.gguf",
    }
    cache = {}
    for arm, model_path in arms.items():
        path = Path(output_dir) / f"{arm}__test.jsonl"
        item = {"cached_path": str(path), "cached_exists": path.exists(),
                "gguf_path": str(model_path), "gguf_exists": model_path.exists()}
        if path.exists():
            try:
                rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
                item["cached_rows"] = len(rows)
                item["aligned_current_snapshot"] = (
                    len(rows) == len(expected) and all(
                        all(row.get(k) == want.get(k) for k in ("proto", "content", "gt"))
                        for row, want in zip(rows, expected)
                    )
                )
            except (OSError, json.JSONDecodeError) as exc:
                item["cache_error"] = str(exc)
        cache[arm] = item
    ready = all(item.get("aligned_current_snapshot") for item in cache.values())
    (Path(output_dir) / "gb_paired_comparison_status.json").write_text(json.dumps({
        "status": "ready" if ready else "pending_fresh_base_e4b_replays",
        "current_snapshot": {"n": len(expected), "fingerprint": test_snapshot_fingerprint(expected)},
        "required": "freshly score e2b_base_q4 and e4b_base_q4 on this exact 503-row ordered snapshot, then run eval.py gb with the aligned caches",
        "arms": cache,
    }, indent=2))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=("audit", "train", "evaluate", "all"), nargs="?", default="all")
    ap.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    ap.add_argument("--output-dir", type=Path, default=RESULTS)
    ap.add_argument("--algorithms", default="gb,nb,rf", help="comma-separated subset of gb,nb,rf")
    args = ap.parse_args()
    algorithms = tuple(a.strip() for a in args.algorithms.split(",") if a.strip())
    if not algorithms or any(a not in ALGORITHMS for a in algorithms):
        ap.error("--algorithms must be a non-empty subset of gb,nb,rf")

    if args.command == "audit":
        print(json.dumps(split_audit(), indent=2))
        print(f"current test fingerprint: {test_snapshot_fingerprint()}")
        return
    if args.command in ("train", "all"):
        manifest = train_all(args.model_dir, algorithms)
        print(f"trained {', '.join(algorithms)} -> {args.model_dir}")
        print(f"test snapshot: {manifest['test_snapshot']['fingerprint']}")
    if args.command in ("evaluate", "all"):
        payloads = {}
        for algorithm in algorithms:
            rows, payload = evaluate(algorithm, args.model_dir, args.output_dir)
            payloads[algorithm] = payload
            h = payload["classification"]["headline"]
            print(f"[{algorithm}] n={len(rows)} amp={h['coap_amp_recall']} "
                  f"FAR={h['benign_fp_rate']} -> {args.output_dir}")
        write_control_ranking(payloads, args.model_dir, args.output_dir)
        write_pairing_status(args.output_dir)


if __name__ == "__main__":
    main()
