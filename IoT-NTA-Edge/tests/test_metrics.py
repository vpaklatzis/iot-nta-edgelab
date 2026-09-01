"""Synthetic, artifact-free tests for the shared evaluation metrics."""

import pytest

import metrics as M


pytestmark = pytest.mark.offline


def test_three_protocol_metrics_and_tcp_report_are_complete():
    rows = [
        {"proto": "coap", "gt": "Benign", "pred": "Benign", "ms": 2.0},
        {"proto": "coap", "gt": "CoAP Amplification", "pred": "CoAP Amplification", "ms": 4.0},
        {"proto": "mqtt", "gt": "MQTT DoS", "pred": "Benign", "ms": 6.0},
        {"proto": "tcp", "gt": "TCP Scan", "pred": "TCP Scan", "ms": 8.0},
        {"proto": "tcp", "gt": "Telnet Brute Force", "pred": "Benign", "ms": 10.0},
    ]

    scored = M.classification_metrics(rows)
    latency = M.latency_stats(rows)
    report, structured = M.render_report("synthetic-v5", scored, lat=latency)

    assert scored["headline"]["tcp_scan_recall"] == 1.0
    assert scored["headline"]["telnet_bf_recall"] == 0.0
    assert scored["support"]["tcp_scan"] == scored["support"]["telnet_bf"] == 1
    assert scored["per_class_tcp"]["TCP Scan"]["f1"] == 1.0
    assert "TCP headline: Scan recall=100%" in report
    assert "Telnet-Brute-Force recall=0%" in report
    assert "TCP P/R/F1" in report
    assert structured["latency"]["tcp"]["p50"] == 9.0


def test_clean_mqtt_subset_uses_observed_tokens_not_prompt_examples():
    prompt = "rules: rate=NORMAL|ELEVATED|HIGH and tiny=LOW|HIGH"
    content = (
        prompt + "\n<FLOW_SUMMARY>\n"
        "signals: rate=HIGH(2500/s) | payload=SMALL | tiny=LOW(0%)\n"
        "<FLOW_START>\n<TCP:MQTT>\n<FLOW_END>"
    )
    rows = [{"proto": "mqtt", "gt": "MQTT DoS", "pred": "MQTT DoS", "content": content}]

    clean = M.clean_subset_metrics(rows)

    assert clean["mqtt_clean_n"] == 1
    assert clean["mqtt_conflicts"] == 0
    assert clean["mqtt_dos_recall"] == 1.0


def test_absent_protocol_metrics_are_none_and_gates_are_skipped():
    rows = [{"proto": "coap", "gt": "Benign", "pred": "Benign"}]
    scored = M.classification_metrics(rows)
    gates = M.check_gates(scored)

    assert scored["headline"]["tcp_scan_recall"] is None
    assert all("tcp" not in gate["name"] and "telnet" not in gate["name"] for gate in gates)


def test_confusion_is_square_with_an_unrecognized_prediction():
    matrix = M.confusion([{"gt": "Benign", "pred": "Unexpected"}])

    assert set(matrix) == {"Benign", "Unexpected"}
    assert all(set(row) == set(matrix) for row in matrix.values())
    assert matrix["Benign"]["Unexpected"] == 1
