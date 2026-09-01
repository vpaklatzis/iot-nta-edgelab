"""Regression tests for side-effect-free rendered-window parsing."""

import pytest

import traffic_rules as R


pytestmark = pytest.mark.offline


def test_coap_stats_expand_bursts_and_keep_port_matches_exact():
    content = """prompt text
<FLOW_START>
[0.0s] | <UDP:CoAP> | 10.0.0.1:40000.0 -> 10.0.0.2:5683.0 | <REQ> <BURST: 3 pkts>
[0.1s] | <UDP:CoAP> | 10.0.0.2:5683.0 -> 10.0.0.1:40000.0 | <RESP> <BURST: 2 pkts>
[0.2s] | <UDP:CoAP> | 10.0.0.9:56834.0 -> 10.0.0.2:5683.0 | <RESP> <BURST: 5 pkts>
<FLOW_END>"""

    stats = R.coap_stats(content)

    assert stats["req"] == 3
    assert stats["req_into_5683"] == 3
    assert stats["resp"] == 7
    assert stats["resp_from_5683"] == 2
    assert stats["resp_into_5683"] == 5
    assert stats["distinct_clients"] == 1


def test_mqtt_tokens_ignore_the_prompt_rule_examples():
    content = (
        "prompt says rate=NORMAL and tiny=LOW\n"
        "<FLOW_SUMMARY>\n"
        "signals: rate=ELEVATED(400/s) | payload=NORMAL | tiny=HIGH(60%)\n"
        "<FLOW_START>\n<TCP:MQTT>\n<FLOW_END>"
    )

    assert R.mqtt_tokens(content) == ("ELEVATED", "HIGH")


@pytest.mark.parametrize(
    "label,rate,tiny,expected",
    [
        ("Benign", "NORMAL", "LOW", True),
        ("Benign", "HIGH", "LOW", False),
        ("MQTT DoS", "ELEVATED", "LOW", True),
        ("MQTT DoS", "NORMAL", "HIGH", False),
        ("MQTT Malformed Data", "NORMAL", "HIGH", True),
        ("MQTT Malformed Data", "HIGH", "LOW", False),
        ("Other", "HIGH", "HIGH", True),
    ],
)
def test_token_consistency(label, rate, tiny, expected):
    assert R.token_consistent(label, rate, tiny) is expected


def test_malformed_windows_fail_closed():
    with pytest.raises(AssertionError, match="FLOW_START"):
        R.coap_stats("<FLOW_END>")
    with pytest.raises(AssertionError, match="FLOW_SUMMARY"):
        R.mqtt_tokens("rate=HIGH(3/s) tiny=HIGH(50%)")
