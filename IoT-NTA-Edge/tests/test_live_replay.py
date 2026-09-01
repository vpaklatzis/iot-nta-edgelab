"""Offline tests for immutable live-capture replay and keyed aggregation."""
import json
import sys
import types
from pathlib import Path

import pytest

import aggregate_runs as AR
import score_live as SL

pytestmark = pytest.mark.offline


def _bare_coap(tag=""):
    return ("<FLOW_START>\n"
            f"[0.01s] | <UDP:CoAP> | A:12345 -> B:5683 | Len: 20 | <REQ> {tag}\n"
            "<FLOW_END>")


def _capture_row(idx, label, bare, *, intensity=None, live_pred="", heuristic=None,
                 label_counts=None):
    return {
        "idx": idx,
        "messages": [{"role": "user", "content": bare}],
        "meta": {
            "label": label,
            "live_combined8": live_pred,
            "intensity": intensity,
            "n_packets": 1,
            "heuristic": label if heuristic is None else heuristic,
            "label_counts": label_counts,
        },
    }


def _write_capture(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _install_fake_predictor(monkeypatch, module_name="fake_gb_replay"):
    """Install the documented GB factory API without requiring gb_baseline/scikit-learn."""
    module = types.ModuleType(module_name)
    calls = {"loads": [], "windows": []}

    class Predictor:
        def predict_window(self, content, proto):
            # The hook receives only the prompted text + routed protocol, never capture metadata.
            assert proto == "coap"
            assert "You are an IoT network traffic analyst" in content
            calls["windows"].append((content, proto))
            return ("CoAP Amplification" if "AMP" in content else "Benign", 0.25)

        def provenance(self):
            return {"feature_schema": "GB-parity-v1", "fixture": True}

    def load_predictor(model_dir=None):
        calls["loads"].append(str(model_dir))
        return Predictor()

    module.load_predictor = load_predictor
    monkeypatch.setitem(sys.modules, module_name, module)
    return calls


def test_gb_replay_writes_normalized_sidecar_without_mutating_capture(tmp_path, monkeypatch):
    capture = tmp_path / "coap_chaos_run1.jsonl"
    _write_capture(capture, [
        _capture_row(0, "Benign", _bare_coap()),
        _capture_row(1, "CoAP Amplification", _bare_coap("AMP"), intensity="flood"),
    ])
    original = capture.read_bytes()
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "manifest.json").write_text('{"schema":"GB-parity-v1"}', encoding="utf-8")
    calls = _install_fake_predictor(monkeypatch)

    # Import/load occurs only for GB replay and honors the documented load_predictor(model_dir=...) API.
    predictor, provenance = SL.load_gb_predictor("fake_gb_replay:load_predictor", bundle)
    rows = SL.load_capture(capture, require_pred=False)
    SL.replay_gb(rows, predictor)
    artifact = SL.write_replay_artifacts(rows, tmp_path / "gb_replay.jsonl", provenance)

    assert capture.read_bytes() == original
    assert calls["loads"] == [str(bundle)]
    assert len(calls["windows"]) == 2
    replayed = [json.loads(line) for line in (tmp_path / "gb_replay.jsonl").read_text().splitlines()]
    assert [row["pred"] for row in replayed] == ["Benign", "CoAP Amplification"]
    assert all(row["source_capture"] == str(capture.resolve()) for row in replayed)
    assert all(row["ms"] == 0.25 for row in replayed)
    manifest = json.loads((tmp_path / "gb_replay.provenance.json").read_text())
    assert manifest["schema_version"] == SL.REPLAY_ROW_SCHEMA
    assert manifest["normalized_rows"]["sha256"] == artifact["rows_sha256"]
    assert manifest["model_artifact"]["tree_sha256"]

    with pytest.raises(SL.ReplayError, match="refusing to overwrite source capture"):
        SL.write_replay_artifacts(rows, capture, provenance)
    assert capture.read_bytes() == original


def test_gb_aggregate_uses_explicit_key_and_preserves_each_source(tmp_path, monkeypatch):
    first = tmp_path / "coap_chaos_run1.jsonl"
    second = tmp_path / "coap_chaos_run2.jsonl"
    _write_capture(first, [
        _capture_row(0, "Benign", _bare_coap()),
        _capture_row(1, "CoAP Amplification", _bare_coap("AMP"), intensity="low"),
    ])
    _write_capture(second, [
        _capture_row(0, "Benign", _bare_coap()),
        _capture_row(1, "CoAP Amplification", _bare_coap("AMP"), intensity="flood"),
    ])
    source_bytes = {first: first.read_bytes(), second: second.read_bytes()}
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    _install_fake_predictor(monkeypatch)

    aggregate = AR.aggregate_capture_files(
        "coap_chaos", [first, second], model_key="gb", replay_arm="gb",
        gb_factory="fake_gb_replay:load_predictor", gb_model_dir=bundle,
        replay_dir=tmp_path / "replays")

    assert aggregate["model_key"] == "gb"
    assert aggregate["mode"] == "frozen_window_replay"
    assert aggregate["runs"] == 2
    assert aggregate["per_class"]["CoAP Amplification"]["recall"] == 1.0
    assert aggregate["benign_far"] == {"fp_count": 0, "n": 2, "far": 0.0,
                                        "ci95": [0.0, 1.0]}
    binary = aggregate["coap_binary"]
    assert binary["tp"] == 2 and binary["fp"] == 0
    assert binary["tn"] == 2 and binary["fn"] == 0
    assert binary["artifact"]["normalized_replay_artifacts"]
    assert binary["artifact"]["capture_sequence_sha256"] == (
        aggregate["capture_alignment"]["sequence_sha256"])
    assert len(aggregate["replay_artifacts"]) == 2
    for artifact in aggregate["replay_artifacts"]:
        assert Path(artifact["rows_path"]).exists()
        assert Path(artifact["provenance_path"]).exists()
    for source, original in source_bytes.items():
        assert source.read_bytes() == original

    out = tmp_path / "aggregate_coap_chaos_gb.json"
    AR._write_aggregate(out, aggregate)
    written = json.loads(out.read_text())
    assert written["schema_version"] == "iot-nta-edge.live-aggregate/v3"
    assert written["capture_provenance"][0]["sha256"]
    assert AR.aggregate_output_path("coap_chaos", "gb").name == "aggregate_coap_chaos_gb.json"


def test_coap_binary_metrics_are_exact_row_backed_and_exclude_other(tmp_path):
    capture = tmp_path / "coap_chaos_run1.jsonl"
    _write_capture(capture, [
        _capture_row(0, "Benign", _bare_coap(), live_pred="Benign"),       # TN
        _capture_row(1, "Benign", _bare_coap("FP"), live_pred="CoAP Amplification"),  # FP
        _capture_row(2, "CoAP Amplification", _bare_coap("TP"),
                     live_pred="CoAP Amplification"),                       # TP
        _capture_row(3, "CoAP Amplification", _bare_coap("FN"), live_pred="Benign"),  # FN
        _capture_row(4, "Other", _bare_coap("OTHER"), live_pred="Benign"),
    ])

    aggregate = AR.aggregate_capture_files("coap_chaos", [capture])

    binary = aggregate["coap_binary"]
    assert {key: binary[key] for key in ("tp", "fp", "tn", "fn")} == {
        "tp": 1, "fp": 1, "tn": 1, "fn": 1,
    }
    assert binary["n"] == 4
    assert binary["excluded_other_coap_rows"] == 1
    assert binary["recall"] == binary["precision"] == binary["f1"] == 0.5
    assert binary["mcc"] == 0.0
    assert binary["prediction_positive_rule"] == "pred == 'CoAP Amplification'"
    assert binary["artifact"]["prediction_source"] == "immutable_source_capture"
    assert len(binary["artifact"]["row_fingerprint_sha256"]) == 64
    assert binary["artifact"]["capture_sequence_sha256"] == (
        aggregate["capture_alignment"]["sequence_sha256"])


def test_raw_capture_without_heuristic_marks_gt_noise_unavailable_and_audits_mixed_negatives(tmp_path):
    capture = tmp_path / "coap_chaos_run1.jsonl"
    _write_capture(capture, [
        _capture_row(0, "Benign", _bare_coap("PURE"), live_pred="Benign", heuristic="",
                     label_counts={"Benign": 4}),
        _capture_row(1, "Benign", _bare_coap("MIXED"), live_pred="CoAP Amplification", heuristic="",
                     label_counts={"Benign": 3, "CoAP Amplification": 2}),
    ])

    aggregate = AR.aggregate_capture_files("coap_chaos", [capture])

    noise = aggregate["gt_noise_per_run"]
    assert noise == [{"available": False, "mismatch": None, "labeled": 0, "unlabeled_rows": 2}]
    composition = aggregate["coap_benign_composition"]
    assert composition["n"] == 2 and composition["strict_fp_count"] == 1
    assert composition["strict_coap_amp_fp_count"] == 1
    assert composition["pure_benign_n"] == 1 and composition["pure_benign_fp_count"] == 0
    assert composition["pure_benign_coap_amp_fp_count"] == 0
    assert composition["mixed_with_amp_n"] == 1 and composition["mixed_with_amp_fp_count"] == 1
    assert composition["mixed_with_amp_coap_amp_fp_count"] == 1


def test_capture_alignment_requires_identical_ordered_capture_hashes(tmp_path):
    capture = tmp_path / "coap_chaos_run1.jsonl"
    _write_capture(capture, [_capture_row(0, "Benign", _bare_coap(), live_pred="Benign")])
    base = AR.aggregate_capture_files("coap_chaos", [capture], model_key="base")
    gb = AR.aggregate_capture_files("coap_chaos", [capture], model_key="gb")

    aligned = AR.validate_capture_alignment("coap_chaos", {"base": base, "gb": gb})
    assert aligned["runs"] == 1
    assert aligned["ordered_capture_sha256"] == (
        base["capture_alignment"]["ordered_capture_sha256"])

    # A capture may have the same pathname and row count yet still be a different immutable input.
    _write_capture(capture, [_capture_row(0, "Benign", _bare_coap("changed"), live_pred="Benign")])
    altered = AR.aggregate_capture_files("coap_chaos", [capture], model_key="altered")
    with pytest.raises(AR.CaptureAlignmentError, match="cannot mix captures"):
        AR.validate_capture_alignment("coap_chaos", {"base": base, "altered": altered})


def test_legacy_live_aggregate_still_uses_captured_predictions(tmp_path):
    capture = tmp_path / "mqtt_dos_run1.jsonl"
    # The existing non-replay mode must neither import GB nor require a model key.
    _write_capture(capture, [
        _capture_row(0, "Benign", _bare_coap(), live_pred="Benign"),
        _capture_row(1, "CoAP Amplification", _bare_coap("AMP"), intensity="mid",
                     live_pred="CoAP Amplification"),
    ])

    aggregate = AR.aggregate_capture_files("coap_chaos", [capture])

    assert aggregate["model_key"] is None
    assert aggregate["mode"] == "deployed_capture_predictions"
    assert "replay" not in aggregate
    assert AR.aggregate_output_path("coap_chaos").name == "aggregate_coap_chaos.json"
