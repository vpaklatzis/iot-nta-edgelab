"""Focused contract tests for the parity-safe Gradient Boosting feature parser."""

import json
import math
from pathlib import Path
import textwrap

import pytest

from gb_features import (
    FEATURE_SCHEMA_VERSION,
    FeatureParseError,
    candidate_feature_names,
    extract_features,
)


pytestmark = pytest.mark.offline


def _content(body: str, summary: str | None = None, prompt: str = "Prompt text") -> str:
    prefix = prompt.rstrip() + "\n\n"
    if summary is not None:
        prefix += textwrap.dedent(summary).strip() + "\n"
    return f"{prefix}<FLOW_START>\n{textwrap.dedent(body).strip()}\n<FLOW_END>"


def test_schema_names_are_stable_copies_and_values_are_floats():
    assert FEATURE_SCHEMA_VERSION == "parity_v1"
    names = candidate_feature_names("CoAP")
    assert names[0] == "has_coap_marker"
    assert names[-1] == "len_max"
    names.pop()
    assert candidate_feature_names("coap")[-1] == "len_max"

    features = extract_features(
        _content("[0.00s] | <UDP:CoAP> | HOST_A:1.0 -> HOST_B:5683.0 | Len: 10 | <REQ>"),
        "coap",
    )
    assert list(features) == candidate_feature_names("coap")
    assert all(isinstance(value, float) for value in features.values())


def test_coap_uses_only_body_and_expands_visible_bursts():
    body = """
        [0.00s] | <UDP:CoAP> | HOST_A:1111.0 -> HOST_B:5683.0 | Len: 10 | <REQ> <BURST: 3 pkts>
        [0.20s] | <UDP:CoAP> | HOST_B:5683.0 -> HOST_A:1111.0 | Len: 30 | <RESP> <BURST: 2 pkts>
        ... <TRUNCATED_DUE_TO_SIZE> ...
        [0.30s] | <UDP:CoAP> | HOST_C:56830.0 -> HOST_D:5683.0 | Len: 50 | <RESP>
    """
    # This deliberately looks like a plausible prompt example.  It is not adjacent to the flow,
    # so it must not influence any feature.
    fake_prompt_summary = """
        The prompt says <REQ> <RESP> and rate=HIGH.
        <FLOW_SUMMARY>
        duration=99.00s | packets=999 | rate=999 pkts/s
        <FLOW_SUMMARY_END>
        End of prompt example.
    """
    full = _content(body, prompt=textwrap.dedent(fake_prompt_summary))
    bare = _content(body, prompt="")

    features = extract_features(full, "coap")
    assert features == extract_features(bare, "coap")
    assert features["flow_truncated"] == 1.0
    assert features["has_coap_marker"] == 1.0
    assert features["visible_packet_n"] == 6.0
    assert features["visible_line_n"] == 3.0
    assert features["visible_burst_line_n"] == 2.0
    assert features["visible_duration_s"] == pytest.approx(0.30)
    assert features["visible_rate_pps"] == pytest.approx(20.0)
    assert features["req_n"] == 3.0
    assert features["resp_n"] == 3.0
    assert features["req_into_5683_n"] == 3.0
    assert features["resp_into_5683_n"] == 1.0
    # ``56830.0`` is intentionally not a match for the formatter's exact ``:5683.0`` port.
    assert features["resp_from_5683_n"] == 2.0
    assert features["resp_into_5683_share"] == pytest.approx(1 / 6)
    assert features["resp_from_5683_share"] == pytest.approx(2 / 6)
    assert features["request_client_n"] == 1.0
    assert features["visible_src_host_n"] == 3.0
    assert features["visible_dst_host_n"] == 3.0
    assert features["visible_src_port_n"] == 3.0
    assert features["visible_dst_port_n"] == 2.0
    assert features["burst_max"] == 3.0
    assert features["burst_mean"] == pytest.approx(2.0)
    assert features["burst_packet_share"] == pytest.approx(5 / 6)
    assert features["len_min"] == 10.0
    assert features["len_mean"] == pytest.approx(140 / 6)
    assert features["len_max"] == 50.0


def test_mqtt_reads_only_the_attached_summary_and_keeps_unknown_message_residual():
    summary = """
        <FLOW_SUMMARY>
        duration=1.00s | packets=10 | rate=10 pkts/s
        signals: rate=ELEVATED(10/s) | payload=SMALL(mean 40B) | tiny=HIGH(10%) | msg=CONNECT-HEAVY
        msg_types: CONNECT=6(60%), PUBLISH=2(20%), FUTURE=2(20%)
        tcp_len: min=4 mean=40 max=100 | tiny(<10)=10% large(>500)=20%
        qos: {0:6, 1:2, 2:2} | keepalive=[30, 60] | FIN_rate=10% | dup_rate=0%
        <FLOW_SUMMARY_END>
    """
    body = "[0.00s] | <TCP:MQTT> | CONNECT | Len: 4"
    prompt = "Prompt says rate=HIGH, tiny=LOW, and msg=CONNECT-HEAVY; those words are not data."
    features = extract_features(_content(body, summary=summary, prompt=prompt), "mqtt")

    assert features["mqtt_summary_present"] == 1.0
    assert features["duration_s"] == 1.0
    assert features["packet_n"] == 10.0
    assert features["rate_pps"] == 10.0
    assert features["tcp_len_min"] == 4.0
    assert features["tcp_len_mean"] == 40.0
    assert features["tcp_len_max"] == 100.0
    assert features["tiny_pct"] == 10.0
    assert features["large_pct"] == 20.0
    assert features["fin_pct"] == 10.0
    assert features["dup_pct"] == 0.0
    assert features["rate_ELEVATED"] == 1.0
    assert features["rate_HIGH"] == 0.0
    assert features["payload_SMALL"] == 1.0
    assert features["payload_LARGE"] == 0.0
    assert features["tiny_HIGH"] == 1.0
    assert features["msg_CONNECT_HEAVY"] == 1.0
    assert features["msg_CONNECT_share"] == pytest.approx(0.6)
    assert features["msg_PUBLISH_share"] == pytest.approx(0.2)
    assert features["msg_OTHER_share"] == pytest.approx(0.2)
    assert features["qos0_share"] == pytest.approx(0.6)
    assert features["qos1_share"] == pytest.approx(0.2)
    assert features["keepalive_present"] == 1.0
    assert features["keepalive_distinct_n"] == 2.0
    assert features["keepalive_min"] == 30.0
    assert features["keepalive_max"] == 60.0


def test_tcp_reads_formatter_values_without_rederiving_body_statistics():
    summary = """
        <FLOW_SUMMARY>
        duration=2.00s | packets=800 | rate=401 pkts/s
        signals: fanout=HIGH(203 dst) | probe=HIGH(50% SYN) | data=LOW(0%) | ports=FEW(2)
        flags: SYN=55% SYN-ACK=5% ACK=5% PSH=0% RST=45% FIN=0%
        dst: top_port=2323(27%) distinct_ports=2 distinct_hosts=203 telnet=0%
        <FLOW_SUMMARY_END>
    """
    # A one-line, intentionally contradictory visible body proves the extractor does not recompute
    # TCP summary fields from a truncated representation.
    body = """
        [0.00s] | <TCP> | HOST_A:50000.0 -> HOST_B:23.0 | Len: 54 | <PSH><ACK>
        ... <TRUNCATED_DUE_TO_SIZE> ...
    """
    features = extract_features(_content(body, summary=summary), "tcp")

    assert features["tcp_summary_present"] == 1.0
    assert features["flow_truncated"] == 1.0
    assert features["packet_n"] == 800.0
    assert features["fanout_hosts"] == 203.0
    assert features["probe_pct"] == 50.0
    assert features["data_pct"] == 0.0
    assert features["targeted_port_n"] == 2.0
    assert features["syn_pct"] == 55.0
    assert features["synack_pct"] == 5.0
    assert features["ack_pct"] == 5.0
    assert features["psh_pct"] == 0.0
    assert features["rst_pct"] == 45.0
    assert features["fin_pct"] == 0.0
    assert features["top_port"] == 2323.0
    assert features["top_port_pct"] == 27.0
    assert features["distinct_ports"] == 2.0
    assert features["distinct_hosts"] == 203.0
    assert features["telnet_pct"] == 0.0
    assert features["fanout_HIGH"] == 1.0
    assert features["probe_HIGH"] == 1.0
    assert features["data_HIGH"] == 0.0
    assert features["ports_FEW"] == 1.0
    assert features["ports_MANY"] == 0.0
    assert features["top_port_is_23"] == 0.0
    assert features["top_port_is_2323"] == 1.0


def test_missing_summary_is_explicit_and_malformed_framing_fails_loudly():
    missing = extract_features(
        _content("[0.00s] | <TCP:MQTT> | CONNECT | Len: 4"),
        "mqtt",
    )
    assert missing["mqtt_summary_present"] == 0.0
    assert math.isnan(missing["duration_s"])
    assert math.isnan(missing["rate_ELEVATED"])

    malformed_summary = """
        <FLOW_SUMMARY>
        duration=not-a-number | packets=10 | rate=10 pkts/s
        <FLOW_SUMMARY_END>
    """
    with pytest.raises(FeatureParseError, match="malformed formatter duration"):
        extract_features(
            _content("[0.00s] | <TCP:MQTT> | CONNECT | Len: 4", summary=malformed_summary),
            "mqtt",
        )
    with pytest.raises(FeatureParseError, match="unsupported protocol"):
        extract_features("<FLOW_START>\n<FLOW_END>", "udp")
    with pytest.raises(FeatureParseError, match="exactly one"):
        extract_features("no rendered flow here", "coap")


def test_all_frozen_rows_parse_with_their_fixed_protocol_schema():
    root = Path(__file__).resolve().parents[1]
    rows = 0
    paths = [
        path
        for split in ("train", "val", "test")
        for path in root.glob(f"data/*_{split}.jsonl")
    ]
    if not paths:
        pytest.skip("frozen datasets are intentionally not distributed")
    for path in sorted(paths):
        for line in path.read_text().splitlines():
            if not line:
                continue
            row = json.loads(line)
            proto = row["meta"]["protocol"]
            features = extract_features(row["messages"][0]["content"], proto)
            assert list(features) == candidate_feature_names(proto)
            assert all(isinstance(value, float) for value in features.values())
            rows += 1
    assert rows > 0
