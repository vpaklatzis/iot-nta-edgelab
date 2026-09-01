import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

pytestmark = pytest.mark.offline


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import gb_robust as R  # noqa: E402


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


def test_arm_identity_and_regularised_grid_are_separate_from_parity_v1():
    assert R.ARM == "gb_robust_v2_dev"
    assert R.MODEL_NAME == "gb-robust-v2-dev"
    assert R.DEFAULT_MODEL_DIR != R.PARITY_V1_MODEL_DIR

    grid = R.robust_grid()
    assert len(grid) == 24
    assert {entry["max_depth"] for entry in grid} == {1, 2}
    assert {entry["min_samples_leaf"] for entry in grid} == {5, 10, 20}
    assert all(entry["random_state"] == 42 for entry in grid)


def test_mandatory_features_cover_mqtt_and_both_telnet_ports():
    assert set(R.MANDATORY_FEATURES["mqtt"]) == {
        "rate_ELEVATED",
        "rate_HIGH",
        "payload_SMALL",
        "payload_LARGE",
        "tiny_HIGH",
        "msg_CONNECT_HEAVY",
    }
    assert {"top_port_is_23", "top_port_is_2323"} <= set(R.MANDATORY_FEATURES["tcp"])


@pytest.mark.parametrize("proto", R.ROBUST_PROTOS)
def test_selector_never_prunes_mandatory_prompt_semantics(proto):
    mandatory = list(R.MANDATORY_FEATURES[proto])
    names = mandatory + ["optional_constant"]
    X = np.zeros((12, len(names)), dtype=float)
    y = np.asarray(["a"] * 6 + ["b"] * 6, dtype=object)

    _, retained, report = R._select_features(X, y, names, proto)

    assert set(mandatory) <= set(retained)
    assert "optional_constant" not in retained
    assert set(report["exempt_from_pearson_vif"]) == set(mandatory)
    assert set(report["protected_constant_in_fit"]) == set(mandatory)


@pytest.mark.parametrize("partition", ["confirm", "test", "live"])
def test_forbidden_partitions_fail_before_feature_parsing(partition):
    rows = [_row("mqtt", "not even a rendered flow", "MQTT DoS", partition, "campaign-a")]
    with pytest.raises(R.RobustGBError, match="forbidden for fitting"):
        R.assert_training_rows(rows, "mqtt")


def test_complete_corpus_requires_train_and_val_but_fold_fit_does_not():
    train_only = [_row("mqtt", "window-a", "Benign", "train", "campaign-a")]

    with pytest.raises(R.RobustGBError, match="both train and val"):
        R.assert_training_rows(train_only, "mqtt", require_all_partitions=True)
    assert R.assert_training_rows(train_only, "mqtt") == train_only


def test_default_grouping_fails_closed_without_campaign_ids():
    rows = [
        _row("mqtt", "window-a", "Benign", "train"),
        _row("mqtt", "window-b", "MQTT DoS", "val"),
    ]
    with pytest.raises(R.RobustGBError, match="--allow-legacy-groups"):
        R.resolve_groups(rows)

    groups, report = R.resolve_groups(rows, allow_legacy_groups=True)
    assert len(set(groups.tolist())) == 2
    assert report["strategy"] == "content_sha256"
    assert report["development_only"] is True
    assert report["publishable"] is False


def test_campaign_may_not_cross_source_partitions():
    rows = [
        _row("tcp", "window-a", "TCP Scan", "train", "campaign-a"),
        _row("tcp", "window-b", "TCP Scan", "val", "campaign-a"),
    ]
    with pytest.raises(R.RobustGBError, match="crosses train and val"):
        R.resolve_groups(rows)


def test_group_folds_are_campaign_isolated():
    rows = []
    for label_index, label in enumerate(("TCP Scan", "Telnet Brute Force")):
        for campaign_index in range(5):
            rows.append(_row(
                "tcp",
                f"window-{label_index}-{campaign_index}",
                label,
                "train" if campaign_index < 3 else "val",
                f"campaign-{label_index}-{campaign_index}",
            ))

    folds, report = R.build_group_folds(rows)

    assert report["strategy"] == "campaign_id"
    assert report["development_only"] is False
    assert len(folds) == 5
    campaigns = np.asarray([row["campaign_id"] for row in rows])
    for train_index, val_index in folds:
        assert set(campaigns[train_index]).isdisjoint(campaigns[val_index])


def test_frozen_test_overlap_audit_is_fail_closed(monkeypatch):
    rows = {
        "mqtt": [_row("mqtt", "duplicate", "MQTT DoS", "train", "mqtt-a")],
        "tcp": [_row("tcp", "unique", "TCP Scan", "train", "tcp-a")],
    }
    monkeypatch.setattr(
        R,
        "_frozen_test_contents",
        lambda proto: {"duplicate"} if proto == "mqtt" else {"other"},
    )
    with pytest.raises(R.RobustGBError, match="overlaps 1 frozen test inputs"):
        R.assert_no_frozen_test_overlap(rows)


def test_legacy_training_requires_an_explicit_development_flag(tmp_path):
    destination = tmp_path / "robust"
    with pytest.raises(R.RobustGBError, match="--allow-legacy-groups"):
        R.train_all(destination)
    assert not destination.exists()


def test_coap_inheritance_is_byte_identical(tmp_path):
    destination = tmp_path / "bundle"
    destination.mkdir()
    policy = R._inherit_coap(destination)

    source = R.PARITY_V1_MODEL_DIR / "coap_gb.joblib"
    inherited = destination / "coap_gb.joblib"
    assert inherited.read_bytes() == source.read_bytes()
    assert policy["sha256"] == _sha256(source)
    assert policy["trained_by_robust_v2"] is False


def test_training_manifest_is_dev_only_sidecar_compatible_and_preserves_v1(tmp_path, monkeypatch):
    parity_files = [
        R.PARITY_V1_MODEL_DIR / "manifest.json",
        R.PARITY_V1_MODEL_DIR / "coap_gb.joblib",
        R.PARITY_V1_MODEL_DIR / "mqtt_gb.joblib",
        R.PARITY_V1_MODEL_DIR / "tcp_gb.joblib",
    ]
    before = {path: _sha256(path) for path in parity_files}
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

    params = R.robust_grid()[0]

    def fake_cv(rows, proto, **_kwargs):
        return {
            "chosen": {"params": params},
            "grouping": {"development_only": False, "strategy": "campaign_id"},
        }

    def fake_fit(_rows, proto, selected_params):
        return SimpleNamespace(
            proto=proto,
            algorithm="gb",
            feature_schema_version=R.FEATURE_SCHEMA_VERSION,
            raw_candidate_names=[],
            working_feature_names=[],
            retained_names=[],
            retained_indices=[],
            imputer=None,
            scaler=None,
            estimator=None,
            selection={"retained": list(R.MANDATORY_FEATURES[proto])},
            params=dict(selected_params),
        )

    def fake_dump(payload, path, compress=0):
        Path(path).write_text(json.dumps({"proto": payload["proto"], "compress": compress}))

    monkeypatch.setattr(R, "assert_no_frozen_test_overlap", lambda _rows: {"mqtt": 0, "tcp": 0})
    monkeypatch.setattr(R, "cross_validate", fake_cv)
    monkeypatch.setattr(R, "fit_protocol", fake_fit)
    monkeypatch.setattr(R.joblib, "dump", fake_dump)

    destination = tmp_path / "robust"
    manifest = R.train_all(destination, rows_by_proto=rows_by_proto)

    assert manifest["arm"] == "gb_robust_v2_dev"
    assert manifest["model_name"] == "gb-robust-v2-dev"
    assert manifest["algorithms"] == ["gb"]
    assert manifest["development_only"] is True
    assert manifest["headline_eligible"] is False
    assert manifest["test_labels_used_for_fit_or_selection"] is False
    assert manifest["live_windows_used_for_fit_or_selection"] is False
    assert json.loads((destination / "manifest.json").read_text())["algorithms"] == ["gb"]
    assert {path: _sha256(path) for path in parity_files} == before


def test_evaluation_paths_cannot_overwrite_parity_v1_outputs(tmp_path):
    paths = R.evaluation_paths(tmp_path)
    assert paths["rows"].name == "gb_robust_v2_dev__test.jsonl"
    assert paths["metrics"].name == "metrics_gb_robust_v2_dev.json"
    assert all("gb_robust_v2_dev" in path.name for path in paths.values())
