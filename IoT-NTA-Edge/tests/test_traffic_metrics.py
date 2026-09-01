"""Live protocol/traffic-metric checks against the running stack. Run: `pytest tests/ -m live`.

These need the docker stack up (dashboard on :8085) with traffic flowing (e.g. the always-on benign
simulator, or mid a run_scenario.sh phase). They are skipped automatically when the stack is
unreachable, so a default `pytest` run stays green offline.
"""
import json
import urllib.request

import pytest

pytestmark = pytest.mark.live


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return json.load(r)
    except Exception as e:  # stack not up / no route
        pytest.skip(f"dashboard unreachable ({url}): {e}")


@pytest.fixture(scope="module")
def stats(dashboard_url):
    return _get(f"{dashboard_url}/api/stats")


@pytest.fixture(scope="module")
def cls_stats(dashboard_url):
    return _get(f"{dashboard_url}/api/classifications/stats")


def test_traffic_is_flowing(stats):
    assert stats["packets_per_second"] > 0, "no packets/s — is the simulator running?"
    assert stats["total_packets"] > 0


def test_dropped_count_sane(stats):
    # dropped is a non-negative counter; with no active mitigation it should be ~0 (gateway only
    # drops packets matching an enforced FilterManager rule).
    assert stats["dropped_count"] >= 0


def test_classifier_is_producing_windows(cls_stats):
    assert cls_stats["total_windows"] > 0, "no classified windows — is the classifier loop running?"
    assert cls_stats["avg_latency_ms"] > 0


def test_agreement_rate_reasonable(cls_stats):
    """LLM vs gateway-heuristic agreement over labeled windows. A floor catches a broken model/prompt
    (e.g. the --jinja-missing all-Benign failure) without being so tight it flaps on MQTT noise."""
    if cls_stats["total_windows"] < 10:
        pytest.skip("too few windows to judge agreement")
    assert cls_stats["agreement_rate"] >= 60.0, \
        f"llm/heuristic agreement {cls_stats['agreement_rate']}% is suspiciously low"
