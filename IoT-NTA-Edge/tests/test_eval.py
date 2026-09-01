"""Artifact-free tests for offline evaluation contracts."""

import json

import pytest

import eval as E


pytestmark = pytest.mark.offline


def _dataset_row(label, content):
    return {"messages": [{"role": "user", "content": content}], "meta": {"label": label}}


def test_load_test_is_portable_and_protocol_order_is_stable(tmp_path):
    fixtures = {
        "coap": _dataset_row("Benign", "coap-window"),
        "mqtt": _dataset_row("MQTT DoS", "mqtt-window"),
        "tcp": _dataset_row("TCP Scan", "tcp-window"),
    }
    for proto in ("tcp", "mqtt", "coap"):
        (tmp_path / f"{proto}_test.jsonl").write_text(
            json.dumps(fixtures[proto]) + "\n", encoding="utf-8")

    rows = E.load_test(tmp_path)

    assert [row["proto"] for row in rows] == ["coap", "mqtt", "tcp"]
    assert [row["content"] for row in rows] == ["coap-window", "mqtt-window", "tcp-window"]


def test_load_test_rejects_invalid_rows(tmp_path):
    (tmp_path / "coap_test.jsonl").write_text('{"messages": []}\n', encoding="utf-8")

    with pytest.raises(E.EvaluationError, match="coap_test.jsonl:1"):
        E.load_test(tmp_path)


def test_empty_snapshot_fails_closed():
    with pytest.raises(E.EvaluationError, match="no test rows"):
        E.require_test_rows([])


def test_v5_protocol_denominator_cannot_be_silently_skipped():
    rows = [
        {"proto": "coap", "content": "coap", "gt": "Benign"},
        {"proto": "mqtt", "content": "mqtt", "gt": "Benign"},
    ]

    with pytest.raises(E.EvaluationError, match="tcp"):
        E.require_protocol_rows(rows, {"coap", "mqtt", "tcp"})


def test_alignment_rejects_reordering_or_content_drift():
    expected = [
        {"proto": "coap", "content": "first", "gt": "Benign"},
        {"proto": "tcp", "content": "second", "gt": "TCP Scan"},
    ]
    observed = [dict(expected[1]), dict(expected[0])]

    with pytest.raises(ValueError, match="misaligned proto at row 0"):
        E._assert_aligned(observed, expected, context="cache")


def test_mcnemar_requires_paired_rows_and_uses_exact_small_sample():
    left = [
        {"proto": "coap", "content": "a", "gt": "Benign", "pred": "Benign"},
        {"proto": "coap", "content": "b", "gt": "Benign", "pred": "Benign"},
    ]
    right = [dict(row, pred="Other") for row in left]

    assert E.mcnemar(left, right) == pytest.approx((2, 0, 0.5))
    with pytest.raises(ValueError, match="identical ordered windows"):
        E.mcnemar(left, [dict(right[0], content="changed"), right[1]])


def test_protocol_summary_includes_tcp_pairing():
    left = [
        {"proto": "tcp", "content": "scan", "gt": "TCP Scan", "pred": "TCP Scan"},
        {"proto": "tcp", "content": "telnet", "gt": "Telnet Brute Force",
         "pred": "Telnet Brute Force"},
    ]
    right = [dict(left[0], pred="Benign"), dict(left[1])]

    summary = E.paired_protocol_summary(left, right)

    assert set(summary) == {"tcp"}
    assert summary["tcp"]["b"] == 1
    assert summary["tcp"]["c"] == 0


def test_inference_transport_errors_are_not_normalized_to_other(monkeypatch):
    def fail(*_args, **_kwargs):
        raise OSError("server unavailable")

    monkeypatch.setattr(E.urllib.request, "urlopen", fail)

    with pytest.raises(E.InferenceError, match="server unavailable"):
        E.infer("window")


def test_commit_five_registry_excludes_later_and_classical_arms():
    assert set(E.ARMS) == {
        "e2b_finetuned", "e2b_distilled_v3", "e2b_distilled_v4", "e2b_distilled_v5",
        "e2b_base_q4", "e4b_base_q4", "gemma4_31b_q4", "qwen36_27b_q4",
        "nemotron30b_a3b_q4",
    }
    assert E.ARM_META["e2b_distilled_v5"]["quant"] == "Q4_K_M"
