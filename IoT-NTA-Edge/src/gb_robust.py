"""Development-only robust Gradient Boosting arm for IoT-NTA-Edge.

``gb_robust_v2_dev`` is a deliberately separate arm from the reference-paper
``parity_v1`` baseline.  It keeps the exact same rendered-window feature schema,
but protects prompt-semantic MQTT/TCP signals from Pearson/VIF pruning and tunes
more strongly regularised Gradient Boosting trees with campaign-grouped CV.

Safety properties:

* the published ``artifacts/gb/parity_v1`` directory is never modified;
* only rows explicitly partitioned ``train`` or ``val`` can reach fitting;
* ``confirm``, frozen ``test``, and deployed/live rows cannot be fit;
* campaign IDs are required unless the caller explicitly opts into the
  non-publishable legacy content-hash fallback;
* CoAP is inherited byte-for-byte from the approved parity-v1 GB artifact;
* frozen-test evaluation is a separate command with arm-specific output names.

The ``_dev`` name is intentional.  Reserve ``gb_robust_v2`` / ``gb-robust-v2``
for a locked artifact trained on independently generated, campaign-identified
coverage after its acceptance gates have been agreed.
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
from typing import Any, Iterable, Mapping, Sequence

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (balanced_accuracy_score, f1_score, matthews_corrcoef,
                             precision_recall_fscore_support)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import MinMaxScaler

sys.path.insert(0, str(Path(__file__).parent))
import gb_baseline as BASE  # noqa: E402
from gb_features import FEATURE_SCHEMA_VERSION, candidate_feature_names  # noqa: E402


ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
PARITY_V1_MODEL_DIR = ROOT / "artifacts" / "gb" / "parity_v1"
DEFAULT_MODEL_DIR = ROOT / "artifacts" / "gb" / "robust_v2_dev"

ARM = "gb_robust_v2_dev"
MODEL_NAME = "gb-robust-v2-dev"
MODEL_VERSION = "robust_v2_dev"
ALGORITHM = "gb"
ROBUST_PROTOS = ("mqtt", "tcp")
TRAINING_PARTITIONS = frozenset({"train", "val"})
WITHHELD_PARTITIONS = frozenset({"confirm", "test", "live"})
SEED = 42
PEARSON_THRESHOLD = 0.30
VIF_THRESHOLD = 5.0
CV_FOLDS = 5

# These values are thresholds/tokens already exposed to every LLM arm in the
# deployed prompt.  They are not additional raw-packet features.  Keeping the
# whole semantic domain is important: rate alone does not distinguish MQTT DoS
# from every payload regime, while the TCP tokens break generator-rate shortcuts.
MANDATORY_FEATURES: dict[str, tuple[str, ...]] = {
    "mqtt": (
        "rate_ELEVATED",
        "rate_HIGH",
        "payload_SMALL",
        "payload_LARGE",
        "tiny_HIGH",
        "msg_CONNECT_HEAVY",
    ),
    "tcp": (
        "fanout_HIGH",
        "probe_HIGH",
        "data_HIGH",
        "ports_FEW",
        "ports_MANY",
        "top_port_is_23",
        "top_port_is_2323",
    ),
}


class RobustGBError(BASE.GBBaselineError):
    """Fail-closed robust-arm contract violation."""


def robust_grid() -> list[dict[str, Any]]:
    """The predeclared regularised GB grid for v2 development.

    Unlike parity-v1, every candidate has a minimum leaf size of at least five;
    this directly tests whether broader leaves remove the observed 99--104 pps
    TCP shortcut without changing the input representation.
    """

    return [
        {
            "n_estimators": n,
            "learning_rate": learning_rate,
            "max_depth": depth,
            "min_samples_leaf": leaf,
            "subsample": 1.0,
            "random_state": SEED,
        }
        for n, learning_rate, depth, leaf in itertools.product(
            (100, 200), (0.05, 0.10), (1, 2), (5, 10, 20)
        )
    ]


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


def _sha256_bytes(parts: Iterable[str]) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part.encode("utf-8"))
        digest.update(b"\0")
    return digest.hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _relative_or_absolute(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT.resolve()))
    except ValueError:
        return str(path.resolve())


def _normalise_training_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """Copy one corpus/legacy row into the strict trainer contract."""

    normalised = dict(row)
    proto = normalised.get("proto")
    content = normalised.get("content")
    label = normalised.get("gt")
    partition = normalised.get("partition")
    if proto not in ROBUST_PROTOS:
        raise RobustGBError(f"robust fitting accepts only MQTT/TCP rows, got proto={proto!r}")
    if not isinstance(content, str) or not content:
        raise RobustGBError("training row has empty/non-string content")
    if not isinstance(label, str) or not label:
        raise RobustGBError("training row has empty/non-string gt")
    if partition not in TRAINING_PARTITIONS:
        raise RobustGBError(
            f"partition {partition!r} is forbidden for fitting; only sorted(train,val) are accepted"
        )

    source = str(normalised.get("source") or "")
    lowered = source.lower().replace("\\", "/")
    forbidden_source_markers = (
        "/tmp/eval/",
        "/results/live_",
        "_run1.jsonl",
        "_run2.jsonl",
        "_run3.jsonl",
        "_test.jsonl",
    )
    if any(marker in lowered for marker in forbidden_source_markers):
        raise RobustGBError(f"evaluation/live source is forbidden for fitting: {source}")

    campaign_id = normalised.get("campaign_id")
    if campaign_id is not None and (not isinstance(campaign_id, str) or not campaign_id.strip()):
        raise RobustGBError("campaign_id must be a non-empty string when supplied")
    normalised["campaign_id"] = campaign_id.strip() if isinstance(campaign_id, str) else None
    return normalised


def assert_training_rows(
    rows: Sequence[Mapping[str, Any]],
    proto: str,
    *,
    require_all_partitions: bool = False,
) -> list[dict[str, Any]]:
    """Return validated copies; reject every non-train/val row before parsing/fitting.

    Top-level corpus/CV entry points require both development partitions.  Fold-local
    fits deliberately do not: a valid campaign-grouped training fold may happen to
    contain rows from only one of the two source partitions.
    """

    if proto not in ROBUST_PROTOS:
        raise RobustGBError(f"robust fitting is not defined for {proto!r}")
    if not rows:
        raise RobustGBError(f"no {proto} training rows")
    out = [_normalise_training_row(row) for row in rows]
    if any(row["proto"] != proto for row in out):
        raise RobustGBError(f"mixed protocol rows passed to {proto} fitting")
    partitions = {row["partition"] for row in out}
    if require_all_partitions and partitions != TRAINING_PARTITIONS:
        raise RobustGBError(
            f"{proto} robust corpus must contain both train and val partitions; got {sorted(partitions)}"
        )
    return out


def _legacy_frozen_training_rows(proto: str) -> list[dict[str, Any]]:
    """Adapt approved frozen train+val rows without pretending they have campaigns."""

    rows: list[dict[str, Any]] = []
    for partition in ("train", "val"):
        for row in BASE.load_frozen(proto, partition):
            rows.append({
                **row,
                "partition": partition,
                "campaign_id": None,
                "window_id": None,
                "config_hash": None,
            })
    return rows


def load_training_inputs(corpus_paths: Sequence[Path] | None = None) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Load campaign corpus rows, or explicitly identifiable legacy inputs.

    ``confirm`` rows from a campaign corpus are counted and withheld before the
    trainer contract is invoked.  They are never silently re-labelled as val.
    """

    if corpus_paths:
        try:
            from gb_v2_corpus import audit_campaign_corpus, load_campaign_corpus
        except ImportError as exc:  # pragma: no cover - exercised when files land independently
            raise RobustGBError("gb_v2_corpus is required when --corpus is supplied") from exc
        paths = [Path(path) for path in corpus_paths]
        loaded = load_campaign_corpus(paths)
        audit = audit_campaign_corpus(paths)
        withheld = [row for row in loaded if row.get("partition") == "confirm"]
        train_val = [row for row in loaded if row.get("partition") in TRAINING_PARTITIONS]
        unexpected = sorted({str(row.get("partition")) for row in loaded}
                            - TRAINING_PARTITIONS - {"confirm"})
        if unexpected:
            raise RobustGBError(f"campaign corpus has unsupported partitions: {unexpected}")
        by_proto = {
            proto: assert_training_rows(
                [row for row in train_val if row.get("proto") == proto],
                proto,
                require_all_partitions=True,
            )
            for proto in ROBUST_PROTOS
        }
        provenance = {
            "source_kind": "campaign_corpus",
            "paths": [_relative_or_absolute(path) for path in paths],
            "audit": audit,
            "confirm_rows_withheld": len(withheld),
            "confirm_content_fingerprint": _sha256_bytes(
                sorted(str(row.get("content", "")) for row in withheld)
            ) if withheld else None,
        }
        return by_proto, provenance

    by_proto = {
        proto: assert_training_rows(
            _legacy_frozen_training_rows(proto), proto, require_all_partitions=True
        )
        for proto in ROBUST_PROTOS
    }
    return by_proto, {
        "source_kind": "legacy_frozen_train_val",
        "paths": [f"data/{proto}_{{train,val}}.jsonl" for proto in ROBUST_PROTOS],
        "confirm_rows_withheld": 0,
        "warning": "legacy rows have no immutable campaign_id",
    }


def _deduplicate_exact(rows: Sequence[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[row["content"]].append(row)
    unique: list[dict[str, Any]] = []
    cross_campaign_duplicates = 0
    for content, copies in grouped.items():
        labels = {row["gt"] for row in copies}
        if len(labels) != 1:
            raise RobustGBError(f"conflicting labels for duplicate content ({len(copies)} copies)")
        campaigns = {row.get("campaign_id") for row in copies if row.get("campaign_id")}
        if len(campaigns) > 1:
            cross_campaign_duplicates += 1
        unique.append(copies[0])
    return unique, {
        "input_rows": len(rows),
        "unique_rows": len(unique),
        "duplicate_copies_removed": len(rows) - len(unique),
        "contents_repeated_across_campaigns": cross_campaign_duplicates,
    }


def resolve_groups(
    rows: Sequence[Mapping[str, Any]],
    *,
    allow_legacy_groups: bool = False,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Resolve immutable campaign groups or an explicit development-only fallback."""

    missing = [index for index, row in enumerate(rows) if not row.get("campaign_id")]
    if missing and not allow_legacy_groups:
        raise RobustGBError(
            f"{len(missing)}/{len(rows)} rows lack campaign_id; provide campaign metadata or explicitly "
            "enable --allow-legacy-groups"
        )

    if missing:
        groups = np.asarray([f"content:{_sha256_bytes([str(row['content'])])}" for row in rows], dtype=object)
        report = {
            "strategy": "content_sha256",
            "development_only": True,
            "publishable": False,
            "headline_eligible": False,
            "reason": "legacy rows lack immutable campaign IDs; adjacent windows may cross folds",
            "missing_campaign_rows": len(missing),
        }
    else:
        groups = np.asarray([f"campaign:{row['campaign_id']}" for row in rows], dtype=object)
        report = {
            "strategy": "campaign_id",
            "development_only": False,
            "publishable": True,
            "headline_eligible": True,
            "missing_campaign_rows": 0,
        }

    group_partitions: dict[str, set[str]] = defaultdict(set)
    for group, row in zip(groups.tolist(), rows):
        group_partitions[str(group)].add(str(row.get("partition")))
    crossed = {group: sorted(parts) for group, parts in group_partitions.items() if len(parts) > 1}
    if crossed:
        preview = dict(list(crossed.items())[:5])
        raise RobustGBError(f"campaign/group crosses train and val partitions: {preview}")
    report["n_groups"] = len(set(groups.tolist()))
    return groups, report


def build_group_folds(rows: Sequence[Mapping[str, Any]], *, n_splits: int = CV_FOLDS,
                      allow_legacy_groups: bool = False
                      ) -> tuple[list[tuple[np.ndarray, np.ndarray]], dict[str, Any]]:
    """Build deterministic stratified folds and assert group isolation."""

    groups, report = resolve_groups(
        rows, allow_legacy_groups=allow_legacy_groups
    )
    y = np.asarray([row["gt"] for row in rows], dtype=object)
    class_group_counts: dict[str, int] = {}
    for label in sorted(set(y.tolist())):
        class_group_counts[str(label)] = len({str(group) for group, target in zip(groups, y) if target == label})
    too_small = {label: count for label, count in class_group_counts.items() if count < n_splits}
    if too_small:
        raise RobustGBError(
            f"insufficient independent groups for {n_splits}-fold CV by class: {too_small}"
        )

    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=SEED)
    folds = list(splitter.split(np.zeros(len(rows)), y, groups))
    for fold, (train_index, val_index) in enumerate(folds, 1):
        train_groups = set(groups[train_index].tolist())
        val_groups = set(groups[val_index].tolist())
        if train_groups & val_groups:
            raise RobustGBError(f"group leakage in CV fold {fold}")
    report["folds"] = n_splits
    report["class_group_counts"] = class_group_counts
    return folds, report


def _select_features(X: np.ndarray, y: np.ndarray, names: list[str], proto: str
                     ) -> tuple[np.ndarray, list[str], dict[str, Any]]:
    """Pearson+VIF selection with protected prompt-semantic features.

    Protected features remain even when constant in an individual fold.  VIF is
    computed on the full selected design, but only optional features are eligible
    for removal.  This preserves fold-local preprocessing while preventing the
    exact semantic evidence lost by parity-v1's unconditional pruning.
    """

    if proto not in ROBUST_PROTOS:
        raise RobustGBError(f"robust selector is not defined for {proto!r}")
    if X.ndim != 2 or X.shape[1] != len(names) or X.shape[0] != len(y):
        raise RobustGBError("feature matrix/name/label dimensions do not agree")
    protected = list(MANDATORY_FEATURES[proto])
    missing_protected = [name for name in protected if name not in names]
    if missing_protected:
        raise RobustGBError(f"{proto} feature schema lacks mandatory features: {missing_protected}")
    protected_set = set(protected)

    classes = sorted(set(y.tolist()))
    pearson: dict[str, dict[str, float]] = {}
    relevance: dict[str, float] = {}
    optional_pearson_retained: set[int] = set()
    dropped_constant: list[str] = []
    dropped_pearson: list[str] = []
    protected_constant: list[str] = []

    for index, name in enumerate(names):
        is_constant = bool(np.std(X[:, index]) <= 1e-12)
        values = {
            str(label): round(BASE._pearson(X[:, index], (y == label).astype(float)), 8)
            for label in classes
        }
        pearson[name] = values
        relevance[name] = max((abs(value) for value in values.values()), default=0.0)
        if name in protected_set:
            if is_constant:
                protected_constant.append(name)
            continue
        if is_constant:
            dropped_constant.append(name)
        elif relevance[name] >= PEARSON_THRESHOLD:
            optional_pearson_retained.add(index)
        else:
            dropped_pearson.append(name)

    selected = [
        index for index, name in enumerate(names)
        if name in protected_set or index in optional_pearson_retained
    ]
    if not selected:
        raise RobustGBError("robust selection unexpectedly retained no features")

    vif_removals: list[dict[str, Any]] = []
    while len(selected) > 1:
        vifs = BASE._vif_values(X[:, selected])
        removable = [
            local for local, vif in enumerate(vifs)
            if names[selected[local]] not in protected_set and vif > VIF_THRESHOLD
        ]
        if not removable:
            break
        peak = max(vifs[local] for local in removable)
        candidates = [
            local for local in removable
            if (math.isinf(peak) and math.isinf(vifs[local])) or abs(vifs[local] - peak) <= 1e-9
        ]
        local = min(candidates, key=lambda pos: (
            relevance[names[selected[pos]]], names[selected[pos]]
        ))
        removed = selected.pop(local)
        vif_removals.append({
            "feature": names[removed],
            "vif": peak,
            "max_abs_pearson": relevance[names[removed]],
        })

    retained_names = [names[index] for index in selected]
    final_vifs = BASE._vif_values(X[:, selected])
    unresolved_protected = {
        name: vif for name, vif in zip(retained_names, final_vifs)
        if name in protected_set and vif > VIF_THRESHOLD
    }
    report = {
        "policy": "protected semantic domain + optional Pearson/VIF",
        "pearson_threshold": PEARSON_THRESHOLD,
        "vif_threshold": VIF_THRESHOLD,
        "classes": [str(label) for label in classes],
        "candidate_count": len(names),
        "mandatory_features": protected,
        "exempt_from_pearson_vif": protected,
        "protected_constant_in_fit": protected_constant,
        "dropped_constant": dropped_constant,
        "pearson": pearson,
        "relevance_max_abs": relevance,
        "dropped_pearson": dropped_pearson,
        "vif_removals": vif_removals,
        "unresolved_protected_vif": unresolved_protected,
        "retained": retained_names,
        "retained_work_indices": selected,
        "final_vif": dict(zip(retained_names, final_vifs)),
    }
    return X[:, selected], retained_names, report


def fit_protocol(rows: Sequence[Mapping[str, Any]], proto: str,
                 params: Mapping[str, Any]) -> BASE.FittedProtocolModel:
    """Fit MQTT/TCP from validated train/val rows only."""

    safe_rows = assert_training_rows(rows, proto)
    X_raw, raw_names = BASE._as_matrix(safe_rows, proto)
    X_work, working_names = BASE._augment_missing(X_raw, raw_names)
    imputer = SimpleImputer(strategy="median", keep_empty_features=True)
    X_imputed = imputer.fit_transform(X_work)
    y = np.asarray([row["gt"] for row in safe_rows], dtype=object)
    X_selected, retained_names, selection = _select_features(X_imputed, y, working_names, proto)
    retained_indices = [working_names.index(name) for name in retained_names]
    scaler = MinMaxScaler()
    X_scaled = scaler.fit_transform(X_selected)
    estimator = GradientBoostingClassifier(loss="log_loss", **dict(params))
    estimator.fit(X_scaled, y, sample_weight=BASE._sample_weights(y))
    return BASE.FittedProtocolModel(
        proto=proto,
        algorithm=ALGORITHM,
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


def _fold_score(model: BASE.FittedProtocolModel, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    y_true = [str(row["gt"]) for row in rows]
    y_pred = [str(value) for value in model.predict_contents([str(row["content"]) for row in rows])]
    labels = sorted(set(y_true))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    return {
        "macro_f1": float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "mcc": float(matthews_corrcoef(y_true, y_pred)),
        "per_class": {
            label: {"p": float(p), "r": float(r), "f1": float(f), "n": int(n)}
            for label, p, r, f, n in zip(labels, precision, recall, f1, support)
        },
    }


def cross_validate(rows: Sequence[Mapping[str, Any]], proto: str, *,
                   allow_legacy_groups: bool = False,
                   n_splits: int = CV_FOLDS) -> dict[str, Any]:
    """Tune robust GB with group-isolated folds and fold-local feature selection."""

    safe_rows = assert_training_rows(rows, proto, require_all_partitions=True)
    unique_rows, deduplication = _deduplicate_exact(safe_rows)
    folds, grouping = build_group_folds(
        unique_rows,
        n_splits=n_splits,
        allow_legacy_groups=allow_legacy_groups,
    )
    candidates: list[dict[str, Any]] = []
    for params in robust_grid():
        fold_scores: list[dict[str, Any]] = []
        for fold_number, (train_index, val_index) in enumerate(folds, 1):
            fit_rows = [unique_rows[index] for index in train_index]
            held_out = [unique_rows[index] for index in val_index]
            model = fit_protocol(fit_rows, proto, params)
            score = _fold_score(model, held_out)
            score.update({
                "fold": fold_number,
                "n_train": len(fit_rows),
                "n_val": len(held_out),
                "retained_features": model.retained_names,
            })
            fold_scores.append(score)
        class_recalls: dict[str, list[float]] = defaultdict(list)
        for score in fold_scores:
            for label, per_class in score["per_class"].items():
                class_recalls[label].append(float(per_class["r"]))
        mean_per_class_recall = {
            label: float(np.mean(values)) for label, values in class_recalls.items()
        }
        candidates.append({
            "params": dict(params),
            "folds": fold_scores,
            "mean_macro_f1": float(np.mean([score["macro_f1"] for score in fold_scores])),
            "sd_macro_f1": float(np.std([score["macro_f1"] for score in fold_scores], ddof=1)),
            "mean_balanced_accuracy": float(np.mean([
                score["balanced_accuracy"] for score in fold_scores
            ])),
            "mean_mcc": float(np.mean([score["mcc"] for score in fold_scores])),
            "mean_per_class_recall": mean_per_class_recall,
            "worst_mean_class_recall": min(mean_per_class_recall.values()),
        })

    def tie_key(entry: Mapping[str, Any]) -> tuple[float, float, float, float, float, float]:
        params = entry["params"]
        return (
            -float(entry["mean_macro_f1"]),
            -float(entry["worst_mean_class_recall"]),
            float(params["max_depth"]),
            -float(params["min_samples_leaf"]),
            float(params["n_estimators"]),
            float(params["learning_rate"]),
        )

    candidates.sort(key=tie_key)
    return {
        "proto": proto,
        "algorithm": ALGORITHM,
        "seed": SEED,
        "folds": n_splits,
        "deduplication": deduplication,
        "grouping": grouping,
        "class_counts": dict(Counter(row["gt"] for row in unique_rows)),
        "selection_rule": (
            "highest mean macro-F1, then highest worst mean per-class recall, then deterministic "
            "shallower/larger-leaf/smaller-ensemble tie break"
        ),
        "chosen": candidates[0],
        "candidates": candidates,
    }


def _frozen_test_contents(proto: str) -> set[str]:
    """Read only test inputs for leakage auditing; never read test labels."""

    path = ROOT / "data" / f"{proto}_test.jsonl"
    contents: set[str] = set()
    for line_number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            content = json.loads(line)["messages"][0]["content"]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
            raise RobustGBError(f"malformed frozen test input at {path}:{line_number}") from exc
        if not isinstance(content, str):
            raise RobustGBError(f"non-string frozen test input at {path}:{line_number}")
        contents.add(content)
    return contents


def assert_no_frozen_test_overlap(rows_by_proto: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, int]:
    """Fail before CV if a training input duplicates the frozen test snapshot."""

    overlap: dict[str, int] = {}
    for proto in ROBUST_PROTOS:
        training_contents = {str(row["content"]) for row in rows_by_proto[proto]}
        count = len(training_contents & _frozen_test_contents(proto))
        overlap[proto] = count
        if count:
            raise RobustGBError(f"{proto} robust corpus overlaps {count} frozen test inputs")
    return overlap


def _inherit_coap(target_dir: Path, parity_dir: Path = PARITY_V1_MODEL_DIR) -> dict[str, Any]:
    """Copy the approved CoAP GB payload byte-for-byte into the versioned arm."""

    manifest_path = parity_dir / "manifest.json"
    source_path = parity_dir / "coap_gb.joblib"
    if not manifest_path.exists() or not source_path.exists():
        raise RobustGBError(f"approved parity-v1 CoAP artifact is missing under {parity_dir}")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("arm") != "gb" or manifest.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
        raise RobustGBError("parity-v1 CoAP manifest identity/schema mismatch")
    target_path = target_dir / "coap_gb.joblib"
    shutil.copy2(source_path, target_path)
    source_hash = _file_sha256(source_path)
    if _file_sha256(target_path) != source_hash:
        raise RobustGBError("CoAP inherited artifact failed byte-identity check")
    return {
        "mode": "inherited_byte_for_byte",
        "source_arm": "gb",
        "source_model_dir": _relative_or_absolute(parity_dir),
        "source_artifact": _relative_or_absolute(source_path),
        "sha256": source_hash,
        "selection_policy": "unchanged parity_v1 Pearson+VIF",
        "trained_by_robust_v2": False,
    }


def _training_fingerprint(rows: Sequence[Mapping[str, Any]]) -> str:
    return _sha256_bytes(sorted(
        f"{row['partition']}\x1f{row.get('campaign_id') or ''}\x1f{row['gt']}\x1f{row['content']}"
        for row in rows
    ))


def train_all(model_dir: Path = DEFAULT_MODEL_DIR, *,
              rows_by_proto: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
              corpus_paths: Sequence[Path] | None = None,
              allow_legacy_groups: bool = False,
              overwrite: bool = False) -> dict[str, Any]:
    """Train the development arm without touching test labels or live captures."""

    model_dir = Path(model_dir)
    resolved_model_dir = model_dir.resolve()
    resolved_parity_dir = PARITY_V1_MODEL_DIR.resolve()
    if resolved_model_dir == resolved_parity_dir or resolved_model_dir.is_relative_to(resolved_parity_dir):
        raise RobustGBError("robust training may not write into or below the parity_v1 artifact directory")
    if (model_dir / "manifest.json").exists() and not overwrite:
        raise RobustGBError(f"artifact already exists; pass overwrite=True to replace {model_dir}")
    if rows_by_proto is not None and corpus_paths:
        raise RobustGBError("supply either rows_by_proto or corpus_paths, not both")
    if rows_by_proto is None and not corpus_paths and not allow_legacy_groups:
        raise RobustGBError(
            "the legacy frozen corpus has no campaign IDs; pass --allow-legacy-groups "
            "to acknowledge development-only content-hash grouping"
        )

    if rows_by_proto is None:
        loaded_rows, corpus_provenance = load_training_inputs(corpus_paths)
    else:
        loaded_rows = {
            proto: assert_training_rows(
                rows_by_proto.get(proto, []), proto, require_all_partitions=True
            )
            for proto in ROBUST_PROTOS
        }
        corpus_provenance = {"source_kind": "caller_supplied_validated_rows"}
    leakage = assert_no_frozen_test_overlap(loaded_rows)

    # Validate grouping before creating output files, so the default cannot leave
    # a misleading half-trained artifact when legacy rows lack campaigns.
    for proto in ROBUST_PROTOS:
        unique, _ = _deduplicate_exact(loaded_rows[proto])
        resolve_groups(
            unique,
            allow_legacy_groups=allow_legacy_groups,
        )

    model_dir.mkdir(parents=True, exist_ok=True)
    coap_policy = _inherit_coap(model_dir)
    cv_reports: dict[str, Any] = {}
    selection_reports: dict[str, Any] = {}
    artifacts: dict[str, str] = {"coap_gb": _relative_or_absolute(model_dir / "coap_gb.joblib")}
    artifact_hashes: dict[str, str] = {"coap_gb": coap_policy["sha256"]}
    grouping_fallback_used = False

    for proto in ROBUST_PROTOS:
        rows = loaded_rows[proto]
        cv = cross_validate(
            rows,
            proto,
            allow_legacy_groups=allow_legacy_groups,
        )
        final_rows, final_deduplication = _deduplicate_exact(rows)
        model = fit_protocol(final_rows, proto, cv["chosen"]["params"])
        model_path = model_dir / f"{proto}_gb.joblib"
        joblib.dump(BASE._model_payload(model), model_path, compress=3)
        cv["final_deduplication"] = final_deduplication
        cv_reports[proto] = cv
        selection_reports[proto] = model.selection
        artifacts[f"{proto}_gb"] = _relative_or_absolute(model_path)
        artifact_hashes[f"{proto}_gb"] = _file_sha256(model_path)
        grouping_fallback_used = grouping_fallback_used or bool(cv["grouping"]["development_only"])

    development_reasons = ["arm/model version is explicitly robust_v2_dev"]
    if grouping_fallback_used:
        development_reasons.append("content-hash grouping fallback used because campaign IDs were unavailable")
    manifest = {
        "schema_version": "iot-nta-edge.gb-robust-manifest/v1",
        "kind": "classical_tabular",
        "arm": ARM,
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "lifecycle": "development_only",
        "development_only": True,
        "headline_eligible": False,
        "development_reasons": development_reasons,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_hash": _sha256_bytes(
            [FEATURE_SCHEMA_VERSION]
            + [name for proto in BASE.PROTOS for name in candidate_feature_names(proto)]
        ),
        "algorithm": ALGORITHM,
        "algorithms": [ALGORITHM],
        "seed": SEED,
        "pearson_threshold": PEARSON_THRESHOLD,
        "vif_threshold": VIF_THRESHOLD,
        "mandatory_features": MANDATORY_FEATURES,
        "gb_grid": robust_grid(),
        "training_partitions": sorted(TRAINING_PARTITIONS),
        "forbidden_fit_partitions": sorted(WITHHELD_PARTITIONS),
        "test_labels_used_for_fit_or_selection": False,
        "test_content_used_only_for_leakage_audit": True,
        "live_windows_used_for_fit_or_selection": False,
        "frozen_test_content_overlap": leakage,
        "sample_weight_policy": "inverse class frequency inside every fitting fold/final fit",
        "corpus": corpus_provenance,
        "training": {
            proto: {
                "n": len(loaded_rows[proto]),
                "fingerprint": _training_fingerprint(loaded_rows[proto]),
                "partitions": dict(Counter(row["partition"] for row in loaded_rows[proto])),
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
    (model_dir / "cv.json").write_text(json.dumps(_json_safe(cv_reports), indent=2) + "\n")
    (model_dir / "feature_selection.json").write_text(
        json.dumps(_json_safe(selection_reports), indent=2) + "\n"
    )
    # Manifest is written last: its presence denotes a complete three-protocol artifact.
    (model_dir / "manifest.json").write_text(json.dumps(_json_safe(manifest), indent=2) + "\n")
    return manifest


def load_predictor(model_dir: Path | str = DEFAULT_MODEL_DIR) -> BASE.GBPredictor:
    model_dir = Path(model_dir)
    manifest_path = model_dir / "manifest.json"
    if not manifest_path.exists():
        raise RobustGBError(f"robust artifact is not trained: {manifest_path}")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("arm") != ARM or manifest.get("model_name") != MODEL_NAME:
        raise RobustGBError("robust manifest arm/model identity mismatch")
    return BASE.load_predictor(model_dir, algorithm=ALGORITHM)


def evaluation_paths(output_dir: Path = RESULTS) -> dict[str, Path]:
    """Arm-specific paths that cannot overwrite parity-v1 ``gb`` results."""

    output_dir = Path(output_dir)
    return {
        "rows": output_dir / f"{ARM}__test.jsonl",
        "metrics": output_dir / f"metrics_{ARM}.json",
        "report": output_dir / f"report_{ARM}.md",
        "roc": output_dir / f"{ARM}_roc.json",
    }


def evaluate_frozen(model_dir: Path = DEFAULT_MODEL_DIR, output_dir: Path = RESULTS
                    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate a locked artifact once on the ordered frozen test snapshot.

    This function performs no fitting, selection, grouping, or hyperparameter
    decisions.  The resulting files use the full development-arm key.
    """

    model_dir = Path(model_dir)
    manifest = json.loads((model_dir / "manifest.json").read_text())
    predictor = load_predictor(model_dir)
    test_rows = BASE.current_test_rows()
    rows: list[dict[str, Any]] = []
    for row in test_rows:
        prediction, elapsed_ms = predictor.predict_window(row["content"], row["proto"])
        rows.append({
            "proto": row["proto"],
            "content": row["content"],
            "gt": row["gt"],
            "pred": prediction,
            "ms": elapsed_ms,
        })
    fingerprint = BASE.test_snapshot_fingerprint(test_rows)
    if BASE.test_snapshot_fingerprint(rows) != fingerprint:
        raise RobustGBError("robust output failed ordered frozen-test fingerprint assertion")

    classification = BASE.M.classification_metrics(rows)
    clean = BASE.M.clean_subset_metrics(rows)
    latency = BASE.M.latency_stats(rows)
    gates = BASE.M.check_gates(classification, clean)
    markdown, payload = BASE.M.render_report(ARM, classification, clean, latency, gates=gates)
    payload.update({
        "arm": ARM,
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "development_only": True,
        "headline_eligible": False,
        "evaluation_scope": "ordered frozen test snapshot; post-lock evaluation only",
        "serving": {
            "kind": "classical_tabular",
            "feature_schema": FEATURE_SCHEMA_VERSION,
            "model_dir": _relative_or_absolute(model_dir),
            "test_snapshot_fingerprint": fingerprint,
            "manifest_created_unix": manifest.get("created_unix"),
        },
        "footprint": {
            "kind": "classical_tabular",
            "artifact_bytes": sum((model_dir / f"{proto}_gb.joblib").stat().st_size for proto in BASE.PROTOS),
            "vram": None,
            "tokens_per_second": None,
        },
    })
    payload["roc"] = BASE._roc_for_rows(predictor, rows)
    paths = evaluation_paths(output_dir)
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    paths["rows"].write_text("".join(json.dumps(row) + "\n" for row in rows))
    paths["metrics"].write_text(json.dumps(_json_safe(payload), indent=2) + "\n")
    paths["report"].write_text(markdown + "\n")
    paths["roc"].write_text(json.dumps(_json_safe(payload["roc"]), indent=2) + "\n")
    return rows, payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("train", "evaluate", "all"), nargs="?", default="train")
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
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

    if args.command in ("train", "all"):
        manifest = train_all(
            args.model_dir,
            corpus_paths=args.corpus,
            allow_legacy_groups=args.allow_legacy_groups,
            overwrite=args.overwrite,
        )
        print(f"trained {manifest['arm']} -> {args.model_dir}")
        print(f"development_only={manifest['development_only']}; headline_eligible={manifest['headline_eligible']}")
    elif args.corpus:
        parser.error("--corpus applies only to train/all")

    if args.command in ("evaluate", "all"):
        rows, payload = evaluate_frozen(args.model_dir, args.output_dir)
        headline = payload["classification"]["headline"]
        print(
            f"evaluated {ARM}: n={len(rows)} mqtt_dos={headline['mqtt_dos_recall']} "
            f"-> {evaluation_paths(args.output_dir)['metrics']}"
        )


if __name__ == "__main__":
    main()
