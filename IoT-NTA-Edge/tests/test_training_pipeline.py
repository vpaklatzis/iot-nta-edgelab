"""Dependency-free contracts for the v4/v5 preparation and distillation pipeline."""

import json
from collections import Counter

import pytest

import distill_traces as D
import prepare_data as P
import train as T
from pipeline_config import (
    PipelineConfigError,
    path_from_env,
    require_version,
    selected_protocols,
)
from windowing import TRUNCATION_MARKER, fit_window, truncate_window


pytestmark = pytest.mark.offline


def test_version_suffix_is_explicit_and_path_safe(monkeypatch):
    monkeypatch.delenv("NTA_VER", raising=False)
    with pytest.raises(PipelineConfigError, match="set NTA_VER explicitly"):
        require_version()
    assert require_version("_v4") == "_v4"
    assert require_version("_v5") == "_v5"
    for unsafe in ("", "v5", "_v0", "_v5/../../escape", "_v5.jsonl", " _v5"):
        with pytest.raises(PipelineConfigError):
            require_version(unsafe)


def test_protocol_selection_uses_one_canonical_environment_contract(monkeypatch):
    monkeypatch.setenv("NTA_PROTOS", "tcp,coap,tcp")
    assert selected_protocols() == ("coap", "tcp")
    with pytest.raises(PipelineConfigError, match="unknown protocol"):
        selected_protocols("coap,udp")
    with pytest.raises(PipelineConfigError, match="at least one"):
        selected_protocols(", ,")


def test_path_override_is_expanded_and_absolute(tmp_path, monkeypatch):
    target = tmp_path / "external-data"
    monkeypatch.setenv("NTA_TEST_DATA", str(target))
    assert path_from_env("NTA_TEST_DATA", "unused") == target.resolve()


def test_window_truncation_preserves_envelope_head_and_tail():
    lines = ["<FLOW_SUMMARY> signals"] + [f"packet-{index}" for index in range(30)]
    content = "PROMPT\n<FLOW_START>\n" + "\n".join(lines) + "\n<FLOW_END>\nTAIL"
    shortened = truncate_window(content, 6)
    assert shortened.startswith("PROMPT\n<FLOW_START>\n<FLOW_SUMMARY>")
    assert shortened.endswith("<FLOW_END>\nTAIL")
    assert TRUNCATION_MARKER in shortened
    assert "packet-0" in shortened and "packet-29" in shortened


def test_fit_window_reports_unshrinkable_oversize_content():
    fitted = fit_window("x" * 100, len, budget=10)
    assert fitted.content == "x" * 100
    assert fitted.truncated is False
    assert fitted.fits is False


def test_prepare_dedup_drops_conflicting_exact_windows():
    items = [
        {"flow": "same", "cls": "Benign", "proto": "coap", "sub": "a"},
        {"flow": "same", "cls": "CoAP Amplification", "proto": "coap", "sub": "b"},
        {"flow": "unique", "cls": "Benign", "proto": "coap", "sub": "c"},
    ]
    unique, conflicts, duplicates = P.dedup_pool(items)
    assert [item["flow"] for item in unique] == ["unique"]
    assert conflicts == 1
    assert duplicates == 1


def test_prepare_split_and_oversampling_are_repeatable():
    items = [
        {"flow": f"amp-{index}", "cls": "CoAP Amplification"}
        for index in range(20)
    ] + [{"flow": f"ben-{index}", "cls": "Benign"} for index in range(20)]
    first = P.split_3way(items)
    second = P.split_3way(items)
    assert [[row["flow"] for row in split] for split in first] == [
        [row["flow"] for row in split] for split in second
    ]
    balanced = P.balance_coap_train(first[0])
    counts = Counter(row["cls"] for row in balanced)
    original = Counter(row["cls"] for row in first[0])
    assert counts["CoAP Amplification"] == 2 * original["CoAP Amplification"]
    assert counts["Benign"] == original["Benign"]


@pytest.mark.parametrize(
    "raw,gt,proto,counter",
    [
        ("not json", "Benign", "coap", "format_reject"),
        (json.dumps({"Explanation": "ok", "Label": "Benign", "extra": 1}),
         "Benign", "coap", "format_reject"),
        (json.dumps({"Explanation": "   ", "Label": "Benign"}),
         "Benign", "coap", "length_reject"),
        (json.dumps({"Explanation": "rate=HIGH", "Label": "Benign"}),
         "MQTT DoS", "mqtt", "label_mismatch"),
        ("__ERROR__ connection refused", "Benign", "coap", "infer_error"),
    ],
)
def test_distillation_acceptance_rejects_unsafe_targets(raw, gt, proto, counter):
    stats = Counter()
    assert D.accept(raw, gt, proto, stats) is None
    assert stats[counter] == 1


def test_distillation_acceptance_normalizes_exact_target():
    raw = json.dumps({"Explanation": "Unmatched <RESP> packets.",
                      "Label": "CoAP Amplification"})
    stats = Counter()
    accepted = D.accept(raw, "CoAP Amplification", "coap", stats)
    assert json.loads(accepted) == {
        "Explanation": "Unmatched <RESP> packets.",
        "Label": "CoAP Amplification",
    }
    assert not stats


def test_v4_v5_protocol_defaults_and_remainder_steps():
    assert T._default_train_protocols("_v4") == ("coap", "mqtt", "tcp")
    assert T._default_train_protocols("_v5") == ("coap", "mqtt", "tcp")
    assert T.optimizer_step_count(1) == 2
    assert T.optimizer_step_count(16) == 2
    assert T.optimizer_step_count(17) == 4
