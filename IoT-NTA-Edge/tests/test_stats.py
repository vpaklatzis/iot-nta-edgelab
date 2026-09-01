"""Lock in stats.py correctness. Pure-python invariants always run; scipy/numpy cross-checks run only
where those libs are installed (the project venv), so the default dep-free `pytest -m offline` still
passes. Run the full check with: venv/bin/python -m pytest tests/test_stats.py
"""
import math

import pytest

import stats as S

pytestmark = pytest.mark.offline


# ---------- pure-python invariants (no third-party deps) ----------

@pytest.mark.parametrize("k,n", [(15, 17), (80, 80), (0, 45), (67, 80), (1, 100)])
def test_wilson_bounds_contain_estimate(k, n):
    lo, hi = S.wilson(k, n)
    assert 0.0 <= lo <= k / n <= hi <= 1.0


def test_rule_of_three():
    assert S.rule_of_three(45) == pytest.approx(3 / 45)
    assert S.proportion_ci(0, 45)[1] >= 3 / 45      # zero-event upper bound widened
    assert S.rule_of_three(1) == 1.0                 # a probability bound cannot exceed one


def test_exact_mcnemar_symmetry_and_edges():
    assert S.exact_mcnemar(0, 0) == 1.0
    assert S.exact_mcnemar(2, 4) == S.exact_mcnemar(4, 2)   # symmetric in (b,c)
    assert S.exact_mcnemar(45, 1) < 0.001                   # strongly discordant -> significant
    assert 0.0 <= S.exact_mcnemar(13, 18) <= 1.0


def test_mcc_identity_and_worst():
    ident = {c: {p: (10 if c == p else 0) for p in "abc"} for c in "abc"}
    assert S.mcc(ident) == 1.0
    # total disagreement (2-class, all swapped) -> -1
    swap = {"a": {"a": 0, "b": 10}, "b": {"a": 10, "b": 0}}
    assert S.mcc(swap) == -1.0


def test_macro_weighted_balanced():
    prf = {"A": {"p": 1.0, "r": 0.8, "f1": 0.889, "n": 10},
           "B": {"p": 0.5, "r": 1.0, "f1": 0.667, "n": 2}}
    assert S.macro_avg(prf)["r"] == pytest.approx(0.9)               # (0.8+1.0)/2
    assert S.weighted_avg(prf)["r"] == pytest.approx((0.8 * 10 + 1.0 * 2) / 12, abs=1e-4)
    rows = [{"gt": "A", "pred": "A"}] * 8 + [{"gt": "A", "pred": "B"}] * 2 + [{"gt": "B", "pred": "B"}] * 5
    assert S.balanced_accuracy(rows) == pytest.approx(0.9)           # A=0.8, B=1.0


def test_bootstrap_ci_brackets_point():
    rows = [{"gt": "X", "pred": "X"}] * 70 + [{"gt": "X", "pred": "Y"}] * 30
    fn = lambda rs: sum(r["pred"] == r["gt"] for r in rs) / len(rs)
    lo, hi = S.bootstrap_ci(rows, fn, B=1000, seed=1)
    assert lo < 0.7 < hi


# ---------- scipy/numpy cross-checks (skipped where unavailable) ----------

def test_wilson_vs_numpy():
    np = pytest.importorskip("numpy")
    for k, n in [(15, 17), (0, 45), (67, 80)]:
        lo, hi = S.wilson(k, n)
        p, z = k / n, 1.96
        z2, d = z * z, 1 + 1.96 ** 2 / n
        c = (p + z2 / (2 * n)) / d
        h = (z / d) * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
        assert lo == pytest.approx(max(0, c - h)) and hi == pytest.approx(min(1, c + h))


def test_exact_mcnemar_vs_scipy():
    sp = pytest.importorskip("scipy.stats")
    for b, c in [(2, 4), (1, 3), (13, 18), (45, 1)]:
        ref = sp.binomtest(min(b, c), b + c, 0.5, alternative="two-sided").pvalue
        assert S.exact_mcnemar(b, c) == pytest.approx(ref, abs=1e-9)


# ---------- audit-fix regression tests ----------

def test_bootstrap_ci_interpolation_not_collapsed_at_small_B():
    # the old int(q*L) indexing collapsed to min/max for L<=~40; interpolation must not.
    rows = [{"gt": "X", "pred": "X"}] * 7 + [{"gt": "X", "pred": "Y"}] * 3
    fn = lambda rs: sum(r["pred"] == r["gt"] for r in rs) / len(rs)
    lo, hi = S.bootstrap_ci(rows, fn, B=30, seed=1)
    assert lo is not None and 0.0 < lo < hi < 1.0      # not the full [min,max]=[some,some] degenerate range


def test_macro_avg_excludes_zero_support_class():
    prf = {"A": {"p": 1.0, "r": 0.667, "f1": 0.8, "n": 10}, "B": {"p": 0, "r": 0, "f1": 0, "n": 0}}
    assert S.macro_avg(prf)["f1"] == pytest.approx(0.8)   # not (0.8+0)/2


def test_clustered_bootstrap_wider_than_iid_on_correlated_runs():
    # 4 runs, each internally homogeneous but runs disagree -> run-bootstrap must be WIDER than the
    # iid window bootstrap (which ignores the clustering).
    runs = [[{"gt": "A", "pred": "A"}] * 20, [{"gt": "A", "pred": "A"}] * 20,
            [{"gt": "A", "pred": "B"}] * 20, [{"gt": "A", "pred": "A"}] * 20]
    fn = lambda rs: sum(r["pred"] == "A" for r in rs) / len(rs)
    clo, chi = S.bootstrap_ci_clustered(runs, fn, B=1000, seed=1)
    ilo, ihi = S.bootstrap_ci([r for run in runs for r in run], fn, B=1000, seed=1)
    assert (chi - clo) > (ihi - ilo)


def test_tost_and_holm():
    assert S.tost_equivalence((-0.005, -0.016, 0.005), 0.02)["equivalent"] is True
    assert S.tost_equivalence((-0.005, -0.016, 0.005), 0.01)["equivalent"] is False
    adj = S.holm([("a", 0.04), ("b", 0.005), ("c", 0.5)])
    assert adj["b"] < adj["a"] < adj["c"] and adj["b"] == pytest.approx(0.015)


def test_route_is_mqtt_rejects_tcp_scan_window():
    import prompts
    mqtt_win = "<FLOW_SUMMARY>\nsignals: rate=HIGH(2003/s) | tiny=LOW(0%)\n[0.0s] | <TCP:MQTT> | CONNECT"
    tcp_scan = "<FLOW_SUMMARY>\nsignals: fanout=HIGH(9 dst) | probe=HIGH(98% SYN) | telnet=71%\n[0.0s] | <TCP> | :23"
    coap_win = "<FLOW_START>\n[0.0s] | <UDP:CoAP> | a:5683 -> b:5683 | <RESP>"
    assert prompts.route_is_mqtt(mqtt_win) is True
    assert prompts.route_is_mqtt(tcp_scan) is False     # the BUG1 fix: TCP scan must NOT route to MQTT
    assert prompts.route_is_mqtt(coap_win) is False
