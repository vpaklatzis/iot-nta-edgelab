"""Source-only deployment-gate tests for the v5 three-protocol contract."""

import pytest

import metrics as M


pytestmark = pytest.mark.offline


def _mqtt_content(rate, tiny):
    return (
        "prompt mentions rate=NORMAL and tiny=LOW\n"
        "<FLOW_SUMMARY>\n"
        f"signals: rate={rate}(100/s) | payload=NORMAL | tiny={tiny}(10%)\n"
        "<FLOW_START>\n<TCP:MQTT>\n<FLOW_END>"
    )


@pytest.fixture()
def v5_rows():
    """A minimal perfect snapshot with every v5 gate denominator represented."""
    return [
        {"proto": "coap", "gt": "Benign", "pred": "Benign", "content": "coap benign"},
        {"proto": "coap", "gt": "CoAP Amplification", "pred": "CoAP Amplification",
         "content": "coap amp"},
        {"proto": "mqtt", "gt": "Benign", "pred": "Benign",
         "content": _mqtt_content("NORMAL", "LOW")},
        {"proto": "mqtt", "gt": "MQTT DoS", "pred": "MQTT DoS",
         "content": _mqtt_content("HIGH", "LOW")},
        {"proto": "mqtt", "gt": "MQTT Malformed Data", "pred": "MQTT Malformed Data",
         "content": _mqtt_content("NORMAL", "HIGH")},
        {"proto": "tcp", "gt": "TCP Scan", "pred": "TCP Scan", "content": "tcp scan"},
        {"proto": "tcp", "gt": "Telnet Brute Force", "pred": "Telnet Brute Force",
         "content": "telnet"},
    ]


def test_v5_snapshot_passes_every_gate(v5_rows):
    metrics = M.classification_metrics(v5_rows)
    clean = M.clean_subset_metrics(v5_rows)
    gates = M.check_gates(metrics, clean)

    assert {gate["name"] for gate in gates} == set(M.GATES)
    assert M.gates_passed(gates) is True


def test_integer_false_alarm_gate_cannot_be_hidden_by_rounding(v5_rows):
    rows = list(v5_rows)
    rows[0] = dict(rows[0], pred="CoAP Amplification")
    metrics = M.classification_metrics(rows)
    gates = M.check_gates(metrics, M.clean_subset_metrics(rows))

    false_alarm = next(gate for gate in gates if gate["name"] == "benign_fp_count")
    assert metrics["headline"]["benign_fp_count"] == 1
    assert false_alarm["pass"] is False


def test_tcp_regression_is_checked_against_v5_baseline(v5_rows):
    baseline = M.classification_metrics(v5_rows)["headline"]
    candidate = list(v5_rows)
    candidate[-1] = dict(candidate[-1], pred="Benign")
    gates = M.check_gates(M.classification_metrics(candidate),
                          M.clean_subset_metrics(candidate), baseline=baseline)

    regressions = {
        gate["name"]: gate for gate in gates if gate["name"].startswith("no_regression:")
    }
    assert regressions["no_regression:telnet_bf_recall"]["pass"] is False
    assert "no_regression:tcp_scan_recall" in regressions
