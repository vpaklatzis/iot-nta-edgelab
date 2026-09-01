"""Uncertainty + aggregate statistics for paper-grade reporting. Pure-python, zero deps (verified
against scipy in tests/test_stats.py, then shipped dependency-free like metrics.py).

Provides what the metrics core lacks for a publishable evaluation:
  - proportion CIs: Wilson score interval (+ rule-of-three one-sided upper bound when 0 events)
  - bootstrap percentile CIs for aggregate scores (macro-F1, MCC, balanced accuracy)
  - imbalance-robust aggregates: macro / weighted P-R-F1, balanced accuracy, multiclass MCC (Gorodkin)
  - exact-binomial two-sided McNemar (valid at the small discordant cells where the χ² approx is not)
  - paired accuracy-difference CI (bootstrap)
"""
import math
import random
from collections import Counter


# ---------- proportion confidence intervals ----------

def wilson(k, n, z=1.96):
    """Wilson score 95% CI (default z=1.96) for a binomial proportion k/n. Robust at the extremes
    (k=0 or k=n) where the normal-approx Wald interval is degenerate. Returns (lo, hi) in [0,1]."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    return (max(0.0, center - half), min(1.0, center + half))


def rule_of_three(n):
    """One-sided 95% upper bound on a rate when 0 events were observed in n trials (~3/n).
    Use for reporting benign-FAR when the FP count is exactly 0 ('0%, 95% upper bound X%')."""
    return 0.0 if n == 0 else min(1.0, 3.0 / n)


def proportion_ci(k, n):
    """Wilson CI, but when k==0 widen the reported upper bound to the rule-of-three value (the
    convention for 'zero events observed') — whichever is larger is the honest upper bound."""
    lo, hi = wilson(k, n)
    if k == 0 and n > 0:
        hi = max(hi, rule_of_three(n))
    return (lo, hi)


# ---------- bootstrap ----------

def _quantile(sorted_vals, q):
    """Linear-interpolation quantile of an already-sorted list (numpy 'linear' convention). Correct at
    small L, unlike int(q*L) indexing which collapses to min/max for L<=~40."""
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (len(sorted_vals) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] * (1 - (pos - lo)) + sorted_vals[hi] * (pos - lo)


def bootstrap_ci(rows, metric_fn, B=2000, seed=1, alpha=0.05):
    """Nonparametric percentile bootstrap CI for metric_fn(rows) -> float|None. Resamples rows with
    replacement B times. Returns (lo, hi); (None, None) if the metric is undefined on the data.

    metric_fn should be TOTAL on resamples (return a number for any non-empty resample). If it returns
    None on >5% of resamples the CI would be conditioned on 'metric defined' (biased), so we bail to
    (None,None) rather than silently shrink B — callers should pass a total metric (e.g. recall over a
    fixed denominator, or accuracy)."""
    base = metric_fn(rows)
    if base is None or not rows:
        return (None, None)
    rng = random.Random(seed)
    n = len(rows)
    vals, dropped = [], 0
    for _ in range(B):
        sample = [rows[rng.randrange(n)] for _ in range(n)]
        v = metric_fn(sample)
        if v is None:
            dropped += 1
        else:
            vals.append(v)
    if not vals or dropped > 0.05 * B:
        return (None, None)
    vals.sort()
    return (_quantile(vals, alpha / 2), _quantile(vals, 1 - alpha / 2))


def bootstrap_ci_clustered(clusters, metric_fn, B=2000, seed=1, alpha=0.05):
    """Cluster (run-level) bootstrap: resample whole CLUSTERS with replacement, pool their rows, recompute
    metric_fn on the pooled rows. For correlated within-run windows this inflates the CI to reflect the
    true independent unit (the run), unlike a window-level bootstrap that assumes iid windows. `clusters`
    is a list of row-lists (one per run). Returns (lo, hi)."""
    clusters = [c for c in clusters if c]
    if len(clusters) < 2:
        return (None, None)
    rng = random.Random(seed)
    K = len(clusters)
    vals = []
    for _ in range(B):
        pooled = []
        for _ in range(K):
            pooled.extend(clusters[rng.randrange(K)])
        v = metric_fn(pooled)
        if v is not None:
            vals.append(v)
    if not vals:
        return (None, None)
    vals.sort()
    return (_quantile(vals, alpha / 2), _quantile(vals, 1 - alpha / 2))


# ---------- imbalance-robust aggregates ----------

def macro_avg(prf_dict):
    """Mean P/R/F1 over classes WITH SUPPORT>0 (each class weighted equally — the right framing when the
    rare attack class is the point). Excludes predicted-only n=0 classes (an off-vocab / hallucinated
    label), matching sklearn's macro over labels present in y_true; otherwise such a phantom class drags
    macro-F1 down. prf_dict: {class: {p,r,f1,n}} from metrics.prf()."""
    ks = [c for c in prf_dict if prf_dict[c]["n"] > 0]
    if not ks:
        return None
    return {m: round(sum(prf_dict[c][m] for c in ks) / len(ks), 4) for m in ("p", "r", "f1")}


def weighted_avg(prf_dict):
    """Support-weighted mean P/R/F1 (population-representative). Reported alongside macro_avg."""
    if not prf_dict:
        return None
    tot = sum(prf_dict[c]["n"] for c in prf_dict)
    if tot == 0:
        return None
    return {m: round(sum(prf_dict[c][m] * prf_dict[c]["n"] for c in prf_dict) / tot, 4)
            for m in ("p", "r", "f1")}


def balanced_accuracy(rows):
    """Mean per-class recall = the imbalance-robust accuracy (plain accuracy is base-rate-misleading
    when benign dominates). rows carry .gt/.pred."""
    classes = {r["gt"] for r in rows}
    if not classes:
        return None
    recalls = []
    for c in classes:
        sub = [r for r in rows if r["gt"] == c]
        recalls.append(sum(r["pred"] == c for r in sub) / len(sub))
    return round(sum(recalls) / len(recalls), 4)


def mcc(confusion):
    """Multiclass Matthews Correlation Coefficient (Gorodkin 2004) from a gt->{pred->count} matrix.
    The most imbalance-robust single score: uses every confusion cell, not inflated by the benign
    majority, and goes to ~0 when a minority class collapses. Reduces to the binary MCC for 2 classes.
    Returns a value in [-1, 1], or None if undefined (a degenerate single-class prediction)."""
    classes = list(confusion)
    s = sum(confusion[g][p] for g in classes for p in classes)
    if s == 0:
        return None
    correct = sum(confusion[k][k] for k in classes)
    t = {k: sum(confusion[k][p] for p in classes) for k in classes}        # true (row) totals
    pr = {k: sum(confusion[g][k] for g in classes) for k in classes}        # pred (col) totals
    cov = correct * s - sum(pr[k] * t[k] for k in classes)
    var_p = s * s - sum(pr[k] ** 2 for k in classes)
    var_t = s * s - sum(t[k] ** 2 for k in classes)
    if var_p <= 0 or var_t <= 0:
        return None
    return round(cov / math.sqrt(var_p * var_t), 4)


# ---------- paired significance ----------

def exact_mcnemar(b, c):
    """Two-sided exact-binomial McNemar p-value for discordant counts (b, c). Valid at small cells
    where the continuity-corrected χ² (erfc) approximation is not — e.g. b=2,c=4 decides 'v3 ties
    E4B'. Under H0 the discordants are Binomial(b+c, 0.5); p = 2·P(X ≤ min(b,c)), capped at 1."""
    n = b + c
    if n == 0:
        return 1.0
    m = min(b, c)
    tail = sum(math.comb(n, i) for i in range(m + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def paired_acc_diff_ci(rows_a, rows_b, B=2000, seed=1, alpha=0.05):
    """Bootstrap CI on the paired accuracy difference acc(a) − acc(b). rows_a/rows_b are aligned
    (same windows, same order). Resamples window indices jointly. Returns (diff, lo, hi)."""
    if len(rows_a) != len(rows_b) or not rows_a:
        return (None, None, None)
    n = len(rows_a)
    ca = [r["pred"] == r["gt"] for r in rows_a]
    cb = [r["pred"] == r["gt"] for r in rows_b]
    diff = (sum(ca) - sum(cb)) / n
    rng = random.Random(seed)
    diffs = []
    for _ in range(B):
        idx = [rng.randrange(n) for _ in range(n)]
        diffs.append((sum(ca[i] for i in idx) - sum(cb[i] for i in idx)) / n)
    diffs.sort()
    lo = diffs[max(0, int((alpha / 2) * B))]
    hi = diffs[min(B - 1, int((1 - alpha / 2) * B))]
    return (round(diff, 4), round(lo, 4), round(hi, 4))


def paired_recall_diff_ci(rows_a, rows_b, cls, B=2000, seed=1, alpha=0.05):
    """Bootstrap CI on the paired difference in RECALL of class `cls`: recall_a(cls) − recall_b(cls),
    over the windows whose GT == cls (the only windows that inform that recall). rows_a/rows_b aligned.
    For the 'v3 ties E4B on amp' claim, this is the amp-specific equivalence object (n=80 amp, not 383)."""
    idx = [i for i in range(min(len(rows_a), len(rows_b))) if rows_a[i]["gt"] == cls]
    if not idx:
        return (None, None, None)
    ca = [rows_a[i]["pred"] == cls for i in idx]
    cb = [rows_b[i]["pred"] == cls for i in idx]
    n = len(idx)
    diff = (sum(ca) - sum(cb)) / n
    rng = random.Random(seed)
    diffs = []
    for _ in range(B):
        s = [rng.randrange(n) for _ in range(n)]
        diffs.append((sum(ca[i] for i in s) - sum(cb[i] for i in s)) / n)
    diffs.sort()
    return (round(diff, 4), round(_quantile(diffs, alpha / 2), 4), round(_quantile(diffs, 1 - alpha / 2), 4))


def tost_equivalence(diff_ci, margin):
    """Two One-Sided Tests verdict from a (1−2α) CI on a paired difference. Equivalence is established
    iff the CI lies entirely within (−margin, +margin). diff_ci = (diff, lo, hi). Returns a dict with the
    verdict and the margin — the correct way to claim 'equivalent' (a non-significant test does NOT)."""
    diff, lo, hi = diff_ci
    if lo is None:
        return {"equivalent": None, "margin": margin, "reason": "undefined"}
    equiv = (lo > -margin) and (hi < margin)
    return {"equivalent": bool(equiv), "margin": margin, "diff": diff, "ci": [lo, hi],
            "reason": ("CI within ±margin" if equiv else "CI exceeds ±margin (not equivalent at this margin)")}


def holm(pvalues):
    """Holm–Bonferroni step-down adjusted p-values for a family of tests. Input: list of (key, p).
    Returns {key: adjusted_p}. Use on the SECONDARY/exploratory comparison family; pre-registered
    primary comparisons are reported uncorrected."""
    items = sorted(pvalues, key=lambda kp: kp[1])
    m = len(items)
    adj = {}
    running = 0.0
    for rank, (key, p) in enumerate(items):
        a = min(1.0, (m - rank) * p)
        running = max(running, a)   # enforce monotonic non-decreasing
        adj[key] = round(running, 6)
    return adj


def fmt_pct_ci(p, ci):
    """Render '88% [82, 93]' for a proportion p with CI (lo, hi). p/ci in [0,1]; None -> 'n/a'."""
    if p is None:
        return "n/a"
    s = f"{p * 100:.0f}%"
    if ci and ci[0] is not None:
        s += f" [{ci[0] * 100:.0f}, {ci[1] * 100:.0f}]"
    return s
