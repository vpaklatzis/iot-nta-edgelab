"""Protocol routing and output-parser contracts used by training and evaluation."""

import re
from pathlib import Path

import pytest

import prompts as P


pytestmark = pytest.mark.offline


@pytest.mark.parametrize(
    "window,expected",
    [
        ("<TCP:MQTT> | CONNECT", "mqtt"),
        ("<TCP:Telnet> | <PSH>", "tcp"),
        ("<FLOW_SUMMARY> signals: fanout=HIGH probe=HIGH", "tcp"),
        ("<UDP:CoAP> | <REQ>", "coap"),
    ],
)
def test_protocol_routing(window, expected):
    assert P.route_proto(window) == expected


@pytest.mark.parametrize(
    "protocol,label",
    [
        ("coap", "CoAP Amplification"),
        ("mqtt", "MQTT Malformed Data"),
        ("tcp", "TCP Scan"),
    ],
)
def test_parse_label_prefers_the_json_label(protocol, label):
    raw = '{"Explanation":"mentions Benign as a contrast", "Label":"' + label + '"}'
    assert P.parse_label(raw, protocol) == label


def test_unparseable_output_fails_to_protocol_other():
    assert P.parse_label("unrecognized completion", "coap") == "Other"
    assert P.parse_label("unrecognized completion", "mqtt") == "Other"
    assert P.parse_label("unrecognized completion", "tcp") == "Other"


def test_build_prompt_has_exactly_one_blank_line_boundary():
    window = "<FLOW_START>\nwindow\n<FLOW_END>"
    assert P.build_prompt(window, "tcp") == P.TCP_PROMPT + "\n\n" + window


def test_python_prompts_are_byte_identical_to_deployed_go_prompts():
    go_source = (
        Path(__file__).resolve().parents[2]
        / "iot-dashboard" / "internal" / "classify" / "prompt.go"
    ).read_text(encoding="utf-8")
    for go_name, python_prompt in (
        ("coapPrompt", P.COAP_PROMPT),
        ("mqttPrompt", P.MQTT_PROMPT),
        ("tcpPrompt", P.TCP_PROMPT),
    ):
        match = re.search(rf"const {go_name} = `([\s\S]*?)`", go_source)
        assert match, f"deployed Go prompt {go_name} not found"
        assert match.group(1) == python_prompt
