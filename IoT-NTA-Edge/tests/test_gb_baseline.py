"""Offline contract checks for the parity-safe classical baseline."""
import json
from pathlib import Path

import pytest

pytestmark = pytest.mark.offline

pytest.importorskip("sklearn")

import gb_baseline as GB
import eval as E


def _require_frozen_splits():
    paths = [GB.DATA / f"{proto}_{split}.jsonl"
             for proto in GB.PROTOS for split in ("train", "val", "test")]
    if not all(path.is_file() for path in paths):
        pytest.skip("frozen datasets are intentionally not distributed")


def test_frozen_split_audit_and_current_snapshot_contract():
    _require_frozen_splits()
    audit = GB.split_audit()
    assert audit["pass"] is True
    for proto in ("coap", "mqtt", "tcp"):
        assert all(value == 0 for value in audit["protocols"][proto]["full_overlap"].values())

    rows = GB.current_test_rows()
    assert len(rows) == 503
    assert [row["proto"] for row in rows] == ["coap"] * 146 + ["mqtt"] * 237 + ["tcp"] * 120
    assert len(GB.test_snapshot_fingerprint(rows)) == 64


def test_mcnemar_rejects_content_misalignment():
    left = [
        {"proto": "coap", "content": "a", "gt": "Benign", "pred": "Benign"},
        {"proto": "coap", "content": "b", "gt": "CoAP Amplification", "pred": "Benign"},
    ]
    right = [dict(row) for row in left]
    right[1]["pred"] = "CoAP Amplification"
    assert E.mcnemar(left, right)[1] == 1
    right[0]["content"] = "different window"
    with pytest.raises(ValueError, match="identical ordered windows"):
        E.mcnemar(left, right)


def test_artifact_predictor_round_trip_when_trained_bundle_present():
    """Artifacts are optional in a clean checkout, but must load cross-process once produced."""
    _require_frozen_splits()
    manifest = GB.DEFAULT_MODEL_DIR / "manifest.json"
    if not manifest.exists():
        pytest.skip("GB bundle not trained in this checkout")
    predictor = GB.load_predictor()
    row = GB.current_test_rows()[0]
    pred, elapsed_ms = predictor.predict_window(row["content"], row["proto"])
    assert isinstance(pred, str) and pred
    assert elapsed_ms >= 0

    loaded_manifest = json.loads(manifest.read_text())
    assert loaded_manifest["feature_schema_version"] == "parity_v1"
    assert loaded_manifest["test_snapshot"]["fingerprint"] == GB.test_snapshot_fingerprint()


def test_pairing_status_does_not_treat_legacy_rows_as_current(tmp_path):
    # Exercise the status writer with the real snapshot but an intentionally short legacy cache.
    _require_frozen_splits()
    old_results = GB.RESULTS
    try:
        GB.RESULTS = Path(tmp_path)
        for arm in ("e2b_base_q4", "e4b_base_q4"):
            (Path(tmp_path) / f"{arm}__test.jsonl").write_text(
                json.dumps({"proto": "coap", "content": "old", "gt": "Benign", "pred": "Benign"}) + "\n"
            )
        GB.write_pairing_status(tmp_path)
        status = json.loads((Path(tmp_path) / "gb_paired_comparison_status.json").read_text())
        assert status["status"] == "pending_fresh_base_e4b_replays"
        assert all(not arm["aligned_current_snapshot"] for arm in status["arms"].values())
    finally:
        GB.RESULTS = old_results
