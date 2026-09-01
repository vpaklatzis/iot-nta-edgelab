"""Shared scoring core for the IoT-NTA-Edge test suite. Pure functions, no I/O.

Consumed by:
  - src/eval.py        — offline replay of the held-out test sets
  - src/score_live.py  — live capture-jsonl scoring + live traffic metrics
  - tests/             — pytest deployment gates

Input rows are normalized dicts: {"gt": str, "pred": str, "proto": "coap"|"mqtt"|"tcp", "ms": float?,
"content": str?}. `content` (the window text) is required only for the clean-subset split.

Zero third-party deps (so eval.py and the offline pytest run under plain python3, no venv): pure-python
percentiles, P/R/F1, and confusion matrix. MQTT token rules are shared with the data-audit path through
the side-effect-free traffic_rules module.
"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from traffic_rules import mqtt_tokens, token_consistent  # noqa: E402
import stats as ST  # noqa: E402  (pure-python, dependency-free)


def _percentile(vals, q):
    """Linear-interpolation percentile (matches numpy.percentile's default 'linear' method)."""
    if not vals:
        return None
    s = sorted(vals)
    if len(s) == 1:
        return float(s[0])
    pos = (len(s) - 1) * q / 100.0
    lo = int(pos)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] * (1 - (pos - lo)) + s[hi] * (pos - lo)

ATTACK = {"CoAP Amplification", "MQTT DoS", "MQTT Malformed Data",
          "TCP Scan", "Telnet Brute Force"}
ALL_CLASSES = ["Benign", "CoAP Amplification", "MQTT DoS", "MQTT Malformed Data",
               "TCP Scan", "Telnet Brute Force", "Other"]

# Deployment gates, seeded from measured v5 (the deployed TCP-aware arm; README §6/§8). Single place to tune.
# Each entry: metric_key -> (op, threshold). Clean-subset gates use the token-consistent MQTT subset
# (the raw MQTT ceiling is ~56% due to mislabeled test windows — see audit_test_sets.py). The TCP gates
# only evaluate when the test set carries tcp rows (skipped otherwise, so CoAP/MQTT-only runs still pass).
GATES = {
    "coap_amp_recall":             (">=", 0.80),
    "benign_fp_count":             ("==", 0),     # integer count — security-grade zero false alarms
    "mqtt_dos_recall_clean":       (">=", 0.90),
    "mqtt_malformed_recall_clean": (">=", 0.90),
    "tcp_scan_recall":             (">=", 0.95),  # v5: 1.00 offline & live
    "telnet_bf_recall":            (">=", 0.80),  # v5: 0.82 offline / 0.93 live (v3 was 0.68 / 0.60)
}
REGRESSION_TOL = 0.02   # a headline metric may not drop more than this below the baseline arm


# ---------- per-class P/R/F1 (canonical — eval.py imports this) ----------

def prf(rows):
    """Per-class precision/recall/F1/support over rows carrying .gt/.pred."""
    classes = sorted({r["gt"] for r in rows} | {r["pred"] for r in rows})
    tp, fp, fn = Counter(), Counter(), Counter()
    for r in rows:
        if r["pred"] == r["gt"]:
            tp[r["gt"]] += 1
        else:
            fp[r["pred"]] += 1
            fn[r["gt"]] += 1
    out = {}
    for c in classes:
        p = tp[c] / (tp[c] + fp[c]) if tp[c] + fp[c] else 0.0
        rr = tp[c] / (tp[c] + fn[c]) if tp[c] + fn[c] else 0.0
        out[c] = {"p": round(p, 3), "r": round(rr, 3),
                  "f1": round(2 * p * rr / (p + rr), 3) if p + rr else 0.0,
                  "n": sum(1 for r in rows if r["gt"] == c)}
    return out


def confusion(rows):
    """gt -> {pred -> count}, ordered by ALL_CLASSES then any out-of-vocab labels seen (e.g. a
    re-labelled test set, or an empty live prediction). Always a SQUARE matrix over every present
    label, so _cm_table never KeyErrors."""
    present = {r["gt"] for r in rows} | {r["pred"] for r in rows}
    seen = [c for c in ALL_CLASSES if c in present] + sorted(present - set(ALL_CLASSES))
    cm = {g: {p: 0 for p in seen} for g in seen}
    for r in rows:
        cm[r["gt"]][r["pred"]] += 1
    return cm


def _recall(rows, cls):
    sub = [r for r in rows if r["gt"] == cls]
    return (sum(r["pred"] == cls for r in sub) / len(sub), len(sub)) if sub else (None, 0)


def _recall_kn(rows, cls):
    """(correct, support) for a class — the integers a Wilson CI needs."""
    sub = [r for r in rows if r["gt"] == cls]
    return (sum(r["pred"] == cls for r in sub), len(sub))


def _r4(x):
    return round(x, 4) if x is not None else None


# ---------- classification quality ----------

def classification_metrics(rows):
    """Accuracy, security headline metrics, per-protocol P/R/F1, and a confusion matrix."""
    coap = [r for r in rows if r["proto"] == "coap"]
    mqtt = [r for r in rows if r["proto"] == "mqtt"]
    tcp = [r for r in rows if r["proto"] == "tcp"]
    # benign_fp_rate is the SECURITY false-alarm metric: CoAP-benign mislabeled as an attack
    # (README's "benign-CoAP FP"). MQTT-benign is ceiling-limited (the ~56% representation cap, not a
    # real false alarm) and is reported separately in clean_subset_metrics — do NOT fold it in here.
    benign_coap = [r for r in coap if r["gt"] == "Benign"]
    amp_r, amp_n = _recall(coap, "CoAP Amplification")
    dos_r, dos_n = _recall(mqtt, "MQTT DoS")
    mal_r, mal_n = _recall(mqtt, "MQTT Malformed Data")
    scan_r, scan_n = _recall(tcp, "TCP Scan")
    tel_r, tel_n = _recall(tcp, "Telnet Brute Force")
    fp_count = sum(r["pred"] != "Benign" for r in benign_coap)
    fp = (fp_count / len(benign_coap)) if benign_coap else None
    nb = len(benign_coap)
    pc_coap = prf(coap) if coap else {}
    pc_mqtt = prf(mqtt) if mqtt else {}
    pc_tcp = prf(tcp) if tcp else {}

    # Wilson 95% CIs on the headline proportions (k/n integers). benign FAR uses the zero-event
    # rule-of-three upper bound when fp_count==0. None where the class is absent in this row set.
    def _ci(k, n):
        return list(ST.wilson(k, n)) if n else None
    amp_k, _ = _recall_kn(coap, "CoAP Amplification")
    dos_k, _ = _recall_kn(mqtt, "MQTT DoS")
    mal_k, _ = _recall_kn(mqtt, "MQTT Malformed Data")
    scan_k, _ = _recall_kn(tcp, "TCP Scan")
    tel_k, _ = _recall_kn(tcp, "Telnet Brute Force")

    # Imbalance-robust aggregates (per protocol + combined): macro/weighted P-R-F1, balanced
    # accuracy (mean per-class recall), multiclass MCC. These, not raw accuracy, are the honest
    # headline scores under the benign-heavy class imbalance.
    def _agg(rws, pc):
        return {"macro": ST.macro_avg(pc), "weighted": ST.weighted_avg(pc),
                "balanced_acc": ST.balanced_accuracy(rws), "mcc": ST.mcc(confusion(rws))} if rws else None

    return {
        "n": len(rows),
        "accuracy": _r4(sum(r["pred"] == r["gt"] for r in rows) / len(rows)) if rows else None,
        "headline": {
            "benign_fp_rate": _r4(fp),
            # raw count too: the zero-FP gate is on the integer (a rounded rate can hide 1 FP at
            # large N, e.g. 1/26122 -> 0.0000 -> spuriously "== 0.0").
            "benign_fp_count": fp_count if nb else None,
            "coap_amp_recall": _r4(amp_r),
            "mqtt_dos_recall": _r4(dos_r),
            "mqtt_malformed_recall": _r4(mal_r),
            "tcp_scan_recall": _r4(scan_r),
            "telnet_bf_recall": _r4(tel_r),
        },
        "ci": {   # Wilson 95% CIs, paired with the headline rates above
            "benign_fp_rate": (None if not nb else
                               [0.0, ST.rule_of_three(nb)] if fp_count == 0 else list(ST.wilson(fp_count, nb))),
            "coap_amp_recall": _ci(amp_k, amp_n),
            "mqtt_dos_recall": _ci(dos_k, dos_n),
            "mqtt_malformed_recall": _ci(mal_k, mal_n),
            "tcp_scan_recall": _ci(scan_k, scan_n),
            "telnet_bf_recall": _ci(tel_k, tel_n),
        },
        "aggregates": {
            "coap": _agg(coap, pc_coap), "mqtt": _agg(mqtt, pc_mqtt), "tcp": _agg(tcp, pc_tcp),
            "combined": {"macro_f1": (ST.macro_avg(prf(rows)) or {}).get("f1") if rows else None,
                         "balanced_acc": ST.balanced_accuracy(rows) if rows else None,
                         "mcc": ST.mcc(confusion(rows)) if rows else None},
        },
        "support": {"benign_coap": nb, "coap_amp": amp_n,
                    "mqtt_dos": dos_n, "mqtt_malformed": mal_n,
                    "tcp_scan": scan_n, "telnet_bf": tel_n},
        "per_class_coap": pc_coap,
        "per_class_mqtt": pc_mqtt,
        "per_class_tcp": pc_tcp,
        "confusion": confusion(rows),
    }


def clean_subset_metrics(rows):
    """MQTT recall on the token-consistent subset (the fair denominator under the ~56% raw ceiling).
    Requires window text in r['content']; returns None if absent. Also reports the conflict count."""
    mqtt = [r for r in rows if r["proto"] == "mqtt" and r.get("content")]
    if not mqtt:
        return None
    clean, conflicts = [], 0
    for r in mqtt:
        try:
            rate, tiny = mqtt_tokens(r["content"])
        except (AssertionError, AttributeError):
            continue
        if token_consistent(r["gt"], rate, tiny):
            clean.append(r)
        else:
            conflicts += 1
    dos_r, dos_n = _recall(clean, "MQTT DoS")
    mal_r, mal_n = _recall(clean, "MQTT Malformed Data")
    ben = [r for r in clean if r["gt"] == "Benign"]
    ben_fp = (sum(r["pred"] != "Benign" for r in ben) / len(ben)) if ben else None
    return {
        "mqtt_clean_n": len(clean), "mqtt_conflicts": conflicts, "mqtt_total": len(mqtt),
        "mqtt_dos_recall": _r4(dos_r), "mqtt_dos_n": dos_n,
        "mqtt_malformed_recall": _r4(mal_r), "mqtt_malformed_n": mal_n,
        "mqtt_benign_fp_rate": _r4(ben_fp),
        "mqtt_clean_accuracy": _r4(sum(r["pred"] == r["gt"] for r in clean) / len(clean)) if clean else None,
    }


def latency_stats(rows):
    """p50/p95/max/mean latency overall and per protocol, over rows carrying numeric 'ms'."""
    def pct(vals):
        if not vals:
            return None
        return {"p50": round(_percentile(vals, 50), 1),
                "p95": round(_percentile(vals, 95), 1),
                "p99": round(_percentile(vals, 99), 1),
                "max": round(float(max(vals)), 1),
                "mean": round(sum(vals) / len(vals), 1), "n": len(vals)}
    ms = [r["ms"] for r in rows if isinstance(r.get("ms"), (int, float))]
    if not ms:
        return None
    return {"overall": pct(ms),
            "coap": pct([r["ms"] for r in rows if r["proto"] == "coap" and isinstance(r.get("ms"), (int, float))]),
            "mqtt": pct([r["ms"] for r in rows if r["proto"] == "mqtt" and isinstance(r.get("ms"), (int, float))]),
            "tcp": pct([r["ms"] for r in rows if r["proto"] == "tcp" and isinstance(r.get("ms"), (int, float))])}


def intensity_proxy(rows):
    """Offline stand-in for packets/s: per-window packet-rate distribution (n_packets / 2 s window).
    Requires r['n_packets'] (present in capture jsonl). Returns None if absent."""
    rates = [r["n_packets"] / 2.0 for r in rows if isinstance(r.get("n_packets"), (int, float))]
    if not rates:
        return None
    return {"windows": len(rates),
            "pkts_per_s_p50": round(_percentile(rates, 50), 1),
            "pkts_per_s_p95": round(_percentile(rates, 95), 1),
            "pkts_per_s_max": round(float(max(rates)), 1)}


# ---------- gates ----------

def _cmp(op, val, thr):
    if val is None:
        return None
    return {">=": val >= thr - 1e-9, "==": abs(val - thr) < 1e-9, "<=": val <= thr + 1e-9}[op]


def check_gates(m, clean=None, baseline=None):
    """Evaluate GATES against classification metrics `m` (+ clean subset, + optional baseline headline
    for the no-regression check). Returns [{name, value, threshold, pass}]. A None value (metric not
    present in this row set) is reported as pass=None (skipped, not failed)."""
    h = m["headline"]
    vals = {"coap_amp_recall": h["coap_amp_recall"], "benign_fp_count": h["benign_fp_count"]}
    if clean:
        vals["mqtt_dos_recall_clean"] = clean["mqtt_dos_recall"]
        vals["mqtt_malformed_recall_clean"] = clean["mqtt_malformed_recall"]
    if h.get("tcp_scan_recall") is not None:          # only when the test set carries tcp rows
        vals["tcp_scan_recall"] = h["tcp_scan_recall"]
    if h.get("telnet_bf_recall") is not None:
        vals["telnet_bf_recall"] = h["telnet_bf_recall"]
    out = []
    for name, (op, thr) in GATES.items():
        if name not in vals:
            continue
        v = vals[name]
        out.append({"name": name, "value": v, "threshold": f"{op}{thr}", "pass": _cmp(op, v, thr)})
    if baseline:
        for k in ("coap_amp_recall", "mqtt_dos_recall", "mqtt_malformed_recall",
                  "tcp_scan_recall", "telnet_bf_recall"):
            v, b = h.get(k), baseline.get(k)
            if v is None or b is None:
                continue
            out.append({"name": f"no_regression:{k}", "value": v,
                        "threshold": f">=baseline({b})-{REGRESSION_TOL}",
                        "pass": v >= b - REGRESSION_TOL - 1e-9})
    return out


def gates_passed(gate_rows):
    """True iff every evaluated gate passed; None if NOTHING was evaluated (all skipped/empty) —
    so a metric-less scenario reads as 'no signal', not a green 'PASS'."""
    evaluated = [g for g in gate_rows if g["pass"] is not None]
    return all(g["pass"] for g in evaluated) if evaluated else None


# ---------- rendering ----------

def _cm_table(cm):
    classes = list(cm)
    short = {"Benign": "Ben", "CoAP Amplification": "CoAPamp", "MQTT DoS": "DoS",
             "MQTT Malformed Data": "Malf", "Other": "Oth"}
    head = "gt\\pred".ljust(10) + "".join(short.get(c, c[:7]).rjust(9) for c in classes)
    lines = [head]
    for g in classes:
        lines.append(short.get(g, g[:9]).ljust(10) + "".join(str(cm[g][p]).rjust(9) for p in classes))
    return "\n".join(lines)


def render_report(label, m, clean=None, lat=None, traffic=None, gates=None):
    """Markdown block + structured dict for one arm/scenario."""
    h = m["headline"]
    def pc(x):
        return "n/a" if x is None else f"{x*100:.0f}%"
    md = [f"\n## {label}  (acc {m['accuracy']*100:.1f}%, n={m['n']})" if m["accuracy"] is not None
          else f"\n## {label}  (n={m['n']})"]
    ci = m.get("ci", {})
    def pcci(key):
        return ST.fmt_pct_ci(h[key], ci.get(key))
    md.append(f"  headline: benign-CoAP FP={pcci('benign_fp_rate')} | CoAP-amp recall={pcci('coap_amp_recall')}"
              f" | MQTT-DoS recall={pcci('mqtt_dos_recall')} | MQTT-Malformed recall={pcci('mqtt_malformed_recall')}")
    if h.get("tcp_scan_recall") is not None or h.get("telnet_bf_recall") is not None:
        md.append(f"  TCP headline: Scan recall={pcci('tcp_scan_recall')} | "
                  f"Telnet-Brute-Force recall={pcci('telnet_bf_recall')}")
    agg = m.get("aggregates", {}).get("combined", {})
    if agg.get("mcc") is not None:
        md.append(f"  aggregates: macro-F1={agg.get('macro_f1')} | balanced-acc={agg.get('balanced_acc')} | MCC={agg.get('mcc')}")
    if clean:
        md.append(f"  MQTT clean-subset ({clean['mqtt_clean_n']}/{clean['mqtt_total']}, "
                  f"{clean['mqtt_conflicts']} token-conflicts): DoS={pc(clean['mqtt_dos_recall'])} "
                  f"Malformed={pc(clean['mqtt_malformed_recall'])} acc={pc(clean['mqtt_clean_accuracy'])}")
    if m["per_class_coap"]:
        md.append(f"  CoAP P/R/F1: {m['per_class_coap']}")
    if m["per_class_mqtt"]:
        md.append(f"  MQTT P/R/F1: {m['per_class_mqtt']}")
    if m["per_class_tcp"]:
        md.append(f"  TCP P/R/F1: {m['per_class_tcp']}")
    if lat:
        o = lat["overall"]
        md.append(f"  latency ms: p50={o['p50']} p95={o['p95']} p99={o['p99']} max={o['max']} mean={o['mean']}")
    if traffic:
        md.append("  traffic: " + " | ".join(f"{k}={v}" for k, v in traffic.items()))
    md.append("  confusion:\n" + "\n".join("    " + l for l in _cm_table(m["confusion"]).splitlines()))
    if gates:
        for g in gates:
            tag = "SKIP" if g["pass"] is None else ("PASS" if g["pass"] else "FAIL")
            md.append(f"  [{tag}] {g['name']} = {g['value']} (need {g['threshold']})")
        gp = gates_passed(gates)
        md.append(f"  GATES: {'PASS' if gp else ('NO GATES EVALUATED' if gp is None else 'FAIL')}")
    js = {"label": label, "classification": m, "clean_subset": clean,
          "latency": lat, "traffic": traffic, "gates": gates,
          "gates_passed": gates_passed(gates) if gates else None}
    return "\n".join(md), js
