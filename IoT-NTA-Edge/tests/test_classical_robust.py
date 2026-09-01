import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.offline


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import classical_robust as C  # noqa: E402


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _row(proto, content, label, partition, campaign_id=None, source="campaign.jsonl"):
    return {
        "proto": proto,
        "content": content,
        "gt": label,
        "partition": partition,
        "campaign_id": campaign_id,
        "source": source,
    }


def test_arm_identities_and_directories_are_isolated():
    assert C.RF_ARM == "rf_robust_v2_dev"
    assert C.RF_MODEL_NAME == "rf-robust-v2-dev"
    assert C.NB_ARM == "nb_robust_v2_dev"
    assert C.NB_MODEL_NAME == "gaussian-nb-robust-v2-dev"
    assert C.RF_DEFAULT_MODEL_DIR == ROOT / "artifacts" / "rf" / "robust_v2_dev"
    assert C.NB_DEFAULT_MODEL_DIR == ROOT / "artifacts" / "nb" / "robust_v2_dev"
    assert C.RF_DEFAULT_MODEL_DIR != C.NB_DEFAULT_MODEL_DIR
    assert C.RF_DEFAULT_MODEL_DIR != C.ROBUST.DEFAULT_MODEL_DIR
    assert C.NB_DEFAULT_MODEL_DIR != C.PARITY_V1_MODEL_DIR


def test_rf_grid_is_bounded_regularised_deterministic_and_not_double_weighted():
    grid = C.robust_grid("rf")
    assert len(grid) == 36
    assert {entry["n_estimators"] for entry in grid} == {300, 600}
    assert {entry["max_depth"] for entry in grid} == {6, 12, None}
    assert {entry["min_samples_leaf"] for entry in grid} == {5, 10, 20}
    assert {entry["max_features"] for entry in grid} == {"sqrt", 0.5}
    assert all(entry["bootstrap"] is True for entry in grid)
    assert all(entry["class_weight"] is None for entry in grid)
    assert all(entry["n_jobs"] == 1 for entry in grid)
    assert all(entry["random_state"] == 42 for entry in grid)


def test_nb_grid_is_bounded_and_predeclared():
    grid = C.robust_grid("nb")
    assert [entry["var_smoothing"] for entry in grid] == [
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
    ]
    assert all(set(entry) == {"var_smoothing"} for entry in grid)


def test_unknown_algorithm_fails_closed():
    with pytest.raises(C.RobustClassicalError, match="unsupported"):
        C.robust_grid("gb")


def test_rf_estimator_rejects_double_weighting_and_nondeterminism():
    params = C.robust_grid("rf")[0]
    with pytest.raises(C.RobustClassicalError, match="class_weight"):
        C._make_estimator("rf", {**params, "class_weight": "balanced"})
    with pytest.raises(C.RobustClassicalError, match="single-threaded"):
        C._make_estimator("rf", {**params, "n_jobs": -1})
    with pytest.raises(C.RobustClassicalError, match="deterministic"):
        C._make_estimator("rf", {**params, "random_state": 7})


def test_algorithm_tie_breaks_are_regularisation_first_after_equal_scores():
    common = {"mean_macro_f1": 0.9, "worst_mean_class_recall": 0.8}
    rf_finite = {
        **common,
        "params": {
            **C.robust_grid("rf")[0],
            "max_depth": 12,
            "min_samples_leaf": 5,
        },
    }
    rf_unbounded = {
        **common,
        "params": {**rf_finite["params"], "max_depth": None},
    }
    assert C._tie_key("rf", rf_finite) < C._tie_key("rf", rf_unbounded)

    nb_small = {**common, "params": {"var_smoothing": 1e-12}}
    nb_large = {**common, "params": {"var_smoothing": 1e-3}}
    assert C._tie_key("nb", nb_large) < C._tie_key("nb", nb_small)


@pytest.mark.parametrize("partition", ["confirm", "test", "live"])
def test_forbidden_partitions_fail_before_fit(partition):
    rows = [_row("mqtt", "unparsed", "MQTT DoS", partition, "campaign-a")]
    with pytest.raises(C.ROBUST.RobustGBError, match="forbidden for fitting"):
        C.fit_protocol(rows, "mqtt", "nb", C.robust_grid("nb")[0])


def test_legacy_training_requires_explicit_nonpublishable_flag(tmp_path):
    destination = tmp_path / "rf"
    with pytest.raises(C.ROBUST.RobustGBError, match="--allow-legacy-groups"):
        C.train_all("rf", destination)
    assert not destination.exists()


@pytest.mark.parametrize("algorithm", ["rf", "nb"])
def test_coap_inheritance_is_algorithm_matching_and_byte_identical(tmp_path, algorithm):
    destination = tmp_path / algorithm
    destination.mkdir()
    policy = C._inherit_coap(destination, algorithm)

    source = C.PARITY_V1_MODEL_DIR / f"coap_{algorithm}.joblib"
    inherited = destination / f"coap_{algorithm}.joblib"
    assert inherited.read_bytes() == source.read_bytes()
    assert policy["algorithm"] == algorithm
    assert policy["sha256"] == _sha256(source)
    assert policy["trained_by_robust_v2"] is False


@pytest.mark.parametrize(
    ("algorithm", "arm", "model_name"),
    [
        ("rf", C.RF_ARM, C.RF_MODEL_NAME),
        ("nb", C.NB_ARM, C.NB_MODEL_NAME),
    ],
)
def test_training_manifests_are_dev_only_isolated_and_preserve_existing_artifacts(
    tmp_path, monkeypatch, algorithm, arm, model_name
):
    protected = [
        C.PARITY_V1_MODEL_DIR / "manifest.json",
        C.PARITY_V1_MODEL_DIR / "coap_gb.joblib",
        C.PARITY_V1_MODEL_DIR / "coap_rf.joblib",
        C.PARITY_V1_MODEL_DIR / "coap_nb.joblib",
    ]
    if C.ROBUST.DEFAULT_MODEL_DIR.exists():
        protected.extend(sorted(C.ROBUST.DEFAULT_MODEL_DIR.glob("*.joblib")))
        protected.append(C.ROBUST.DEFAULT_MODEL_DIR / "manifest.json")
    protected = [path for path in protected if path.exists()]
    before = {path: _sha256(path) for path in protected}
    rows_by_proto = {
        "mqtt": [
            _row("mqtt", "mqtt-train", "Benign", "train", "mqtt-train"),
            _row("mqtt", "mqtt-val", "MQTT DoS", "val", "mqtt-val"),
        ],
        "tcp": [
            _row("tcp", "tcp-train", "TCP Scan", "train", "tcp-train"),
            _row("tcp", "tcp-val", "Telnet Brute Force", "val", "tcp-val"),
        ],
    }
    params = C.robust_grid(algorithm)[0]

    def fake_cv(rows, proto, selected_algorithm, **_kwargs):
        assert selected_algorithm == algorithm
        assert {row["partition"] for row in rows} == {"train", "val"}
        return {
            "chosen": {"params": params},
            "grouping": {"development_only": False, "strategy": "campaign_id"},
        }

    def fake_fit(rows, proto, selected_algorithm, selected_params):
        assert selected_algorithm == algorithm
        assert {row["partition"] for row in rows} == {"train", "val"}
        return SimpleNamespace(
            proto=proto,
            algorithm=algorithm,
            feature_schema_version=C.FEATURE_SCHEMA_VERSION,
            raw_candidate_names=[],
            working_feature_names=[],
            retained_names=[],
            retained_indices=[],
            imputer=None,
            scaler=None,
            estimator=None,
            selection={"retained": list(C.MANDATORY_FEATURES[proto])},
            params=dict(selected_params),
        )

    def fake_dump(payload, path, compress=0):
        Path(path).write_text(
            json.dumps(
                {
                    "proto": payload["proto"],
                    "algorithm": payload["algorithm"],
                    "compress": compress,
                }
            )
        )

    monkeypatch.setattr(
        C.ROBUST,
        "assert_no_frozen_test_overlap",
        lambda _rows: {"mqtt": 0, "tcp": 0},
    )
    monkeypatch.setattr(C, "cross_validate", fake_cv)
    monkeypatch.setattr(C, "fit_protocol", fake_fit)
    monkeypatch.setattr(C.joblib, "dump", fake_dump)

    destination = tmp_path / algorithm / "robust_v2_dev"
    manifest = C.train_all(algorithm, destination, rows_by_proto=rows_by_proto)

    assert manifest["arm"] == arm
    assert manifest["model_name"] == model_name
    assert manifest["algorithm"] == algorithm
    assert manifest["algorithms"] == [algorithm]
    assert manifest["development_only"] is True
    assert manifest["headline_eligible"] is False
    assert manifest["test_labels_used_for_fit_or_selection"] is False
    assert manifest["live_windows_used_for_fit_or_selection"] is False
    assert manifest["algorithm_limitations"]
    if algorithm == "nb":
        assert "conditionally independent" in manifest["algorithm_limitations"]
    assert set(manifest["artifacts"]) == {
        f"coap_{algorithm}",
        f"mqtt_{algorithm}",
        f"tcp_{algorithm}",
    }
    assert (destination / f"coap_{algorithm}.joblib").exists()
    assert (destination / f"mqtt_{algorithm}.joblib").exists()
    assert (destination / f"tcp_{algorithm}.joblib").exists()
    persisted = json.loads((destination / "manifest.json").read_text())
    assert persisted["algorithms"] == [algorithm]
    assert {path: _sha256(path) for path in protected} == before


@pytest.mark.parametrize(
    ("algorithm", "arm"),
    [("rf", C.RF_ARM), ("nb", C.NB_ARM)],
)
def test_evaluation_paths_are_distinct_and_never_use_parity_names(tmp_path, algorithm, arm):
    paths = C.evaluation_paths(algorithm, tmp_path)
    assert paths["rows"].name == f"{arm}__test.jsonl"
    assert paths["metrics"].name == f"metrics_{arm}.json"
    assert all(arm in path.name for path in paths.values())
    assert len(set(paths.values())) == 4


@pytest.mark.parametrize("algorithm", ["rf", "nb"])
def test_load_predictor_infers_algorithm_and_validates_full_identity(tmp_path, monkeypatch, algorithm):
    identity = C.IDENTITIES[algorithm]
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "arm": identity["arm"],
                "model_name": identity["model_name"],
                "algorithm": algorithm,
                "algorithms": [algorithm],
            }
        )
    )
    sentinel = SimpleNamespace(algorithm=algorithm)
    calls = []

    def fake_load(model_dir, algorithm):
        calls.append((Path(model_dir), algorithm))
        return sentinel

    monkeypatch.setattr(C.BASE, "load_predictor", fake_load)
    assert C.load_predictor(tmp_path) is sentinel
    assert calls == [(tmp_path, algorithm)]

    manifest = json.loads((tmp_path / "manifest.json").read_text())
    manifest["arm"] = "gb"
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(C.RobustClassicalError, match="identity mismatch"):
        C.load_predictor(tmp_path)


def test_parity_factories_never_default_to_gradient_boosting(monkeypatch):
    calls = []

    def fake_load(model_dir, algorithm):
        calls.append((Path(model_dir), algorithm))
        return algorithm

    monkeypatch.setattr(C.BASE, "load_predictor", fake_load)
    assert C.load_parity_rf_predictor() == "rf"
    assert C.load_parity_nb_predictor() == "nb"
    assert calls == [
        (C.PARITY_V1_MODEL_DIR, "rf"),
        (C.PARITY_V1_MODEL_DIR, "nb"),
    ]


@pytest.mark.parametrize("protected", [C.PARITY_V1_MODEL_DIR, C.ROBUST.DEFAULT_MODEL_DIR])
def test_training_refuses_protected_gb_directories(protected):
    with pytest.raises(C.RobustClassicalError, match="protected artifact"):
        C.train_all("rf", protected)


@pytest.mark.parametrize(
    ("algorithm", "other_bundle"),
    [("rf", C.NB_DEFAULT_MODEL_DIR), ("nb", C.RF_DEFAULT_MODEL_DIR)],
)
def test_training_cannot_overwrite_the_other_robust_algorithm(algorithm, other_bundle):
    with pytest.raises(C.RobustClassicalError, match="protected artifact"):
        C.train_all(algorithm, other_bundle, overwrite=True)
