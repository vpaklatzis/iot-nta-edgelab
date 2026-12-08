"""Offline per-protocol validation: replay held-out CoAP, MQTT, and optional TCP windows through GGUF
arms and report per-class P/R/F1, attack recall, benign FP, accuracy, and paired McNemar comparisons.

Each test example's user content ALREADY contains the per-protocol prompt + window (prepare_data), so we
send it verbatim — matching the deployed runtime. Uses the official llama.cpp CUDA docker image per arm
(fast); one container at a time on the single GPU.

Usage: eval.py                         # all registered arms (skips missing GGUFs)
       eval.py e2b_distilled_v5        # one arm; pairs against aligned cached result rows
       eval.py --parallel N <arms...>  # serving concurrency (default 4 = as-deployed)
       eval.py --flip-reps R <arm>     # R repeats to measure prediction-flip rate (determinism note)

Writes results/{arm}__test.jsonl, results/metrics_<arm>.json (incl. footprint + server timings),
results/report.md, and results/significance.json (pairwise McNemar, exact for small discordant cells).
"""
import argparse
import concurrent.futures
import json
import math
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pipeline_config import DATA_DIR, EDGE_ROOT, RESULTS_DIR, WORKSPACE_ROOT  # noqa: E402
from llama_runtime import (  # noqa: E402
    ARMS, ARM_OPTS, CONC, URL, docker_down, docker_up, model_path,
)
from prompts import parse_label  # noqa: E402
import metrics as M  # noqa: E402
import stats as ST  # noqa: E402

ROOT = WORKSPACE_ROOT  # compatibility for callers that resolve ARMS through eval.ROOT
EDGE = EDGE_ROOT
OUT = RESULTS_DIR


def all_arm_keys():
    """Stable evaluation order for the registered GGUF arms."""
    return list(ARMS)


class EvaluationError(RuntimeError):
    """An evaluation arm could not produce a trustworthy result."""


class InferenceError(EvaluationError):
    """llama.cpp failed or returned a malformed completion response."""


def _assert_aligned(rows, test, context="rows"):
    """Fail closed before cache reuse or a paired statistical comparison."""
    if len(rows) != len(test):
        raise ValueError(f"{context}: row count {len(rows)} != test {len(test)}")
    for i, (row, expected) in enumerate(zip(rows, test)):
        for key in ("proto", "content", "gt"):
            if row.get(key) != expected.get(key):
                raise ValueError(f"{context}: misaligned {key} at row {i}")

# Static footprint metadata for the edge-cost table (effective params + quant scheme). GGUF byte
# size is measured at runtime from the file. VRAM/RAM/energy come from the on-device measurement
# script (measure_footprint.py), not from here.
ARM_META = {
    "e2b_finetuned":      {"params": "2B (E2B eff.)", "quant": "Q4_K_M"},
    "e2b_distilled_v3":   {"params": "2B (E2B eff.)", "quant": "Q4_K_M"},
    "e2b_distilled_v4":   {"params": "2B (E2B eff.)", "quant": "Q4_K_M"},
    "e2b_distilled_v5":   {"params": "2B (E2B eff.)", "quant": "Q4_K_M"},
    "e2b_base_q4":        {"params": "2B (E2B eff.)", "quant": "Q4_K_M"},
    "e4b_base_q4":        {"params": "4B (E4B eff.)", "quant": "Q4_K_M"},
    "gemma4_31b_q4":      {"params": "31B",            "quant": "Q4_K_M"},
    "qwen36_27b_q4":      {"params": "27B",            "quant": "Q4_K_M"},
    "nemotron30b_a3b_q4": {"params": "30B-A3B (MoE)",  "quant": "Q4_K_M"},
}


def footprint(arm):
    """Static deployment metadata + measured GGUF bytes for arm (no GPU needed)."""
    p = model_path(ARMS[arm])
    meta = dict(ARM_META.get(arm, {}))
    b = p.stat().st_size if p.exists() else None
    meta["gguf_bytes"] = b
    meta["gguf_gb"] = round(b / 1e9, 2) if b else None        # decimal GB
    meta["gguf_gib"] = round(b / 2**30, 2) if b else None     # binary GiB (matches llama.cpp MiB)
    return meta


def infer(content):
    """Returns (content, wall_ms, timings). timings = llama.cpp server prompt/predict split
    (prefill vs decode) when the server reports it, else None. 3-tuple; callers unpack all three."""
    body = json.dumps({"model": "x", "messages": [{"role": "user", "content": content}],
                       "temperature": 0.0, "max_tokens": 256, "timings_per_token": True,
                       "chat_template_kwargs": {"enable_thinking": False}}).encode()
    t = time.time()
    try:
        req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as response:
            out = json.load(response)
        tm = out.get("timings") or {}
        timings = {k: tm[k] for k in ("prompt_n", "prompt_ms", "predicted_n", "predicted_ms") if k in tm} or None
        return out["choices"][0]["message"]["content"], (time.time() - t) * 1000, timings
    except Exception as exc:
        raise InferenceError(f"llama.cpp inference failed: {exc}") from exc


def load_test(data_dir=DATA_DIR, protocols=("coap", "mqtt", "tcp")):
    """Load the ordered held-out snapshot from a configurable data directory."""
    data_dir = Path(data_dir)
    rows = []
    for proto in protocols:
        fp = data_dir / f"{proto}_test.jsonl"
        if not fp.exists():
            continue   # tcp_test.jsonl only exists once the TCP arm (v5+) is prepared
        with fp.open(encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    content = row["messages"][0]["content"]
                    label = row["meta"]["label"]
                except (IndexError, KeyError, TypeError, json.JSONDecodeError) as exc:
                    raise EvaluationError(
                        f"invalid test row {fp}:{line_number}: {exc}") from exc
                if not isinstance(content, str) or not isinstance(label, str):
                    raise EvaluationError(
                        f"invalid test row {fp}:{line_number}: content and label must be strings")
                rows.append({"proto": proto, "content": content, "gt": label})
    return rows


def require_test_rows(rows):
    """Fail closed instead of emitting an empty, apparently successful report."""
    if not rows:
        raise EvaluationError(f"no test rows found under {DATA_DIR}")
    return rows


def require_protocol_rows(rows, protocols):
    """Require every declared protocol denominator in the evaluation snapshot."""
    present = {row["proto"] for row in rows}
    missing = set(protocols).difference(present)
    if missing:
        raise EvaluationError(
            "test snapshot has no rows for required protocol(s): "
            + ", ".join(sorted(missing))
        )
    return rows


def mcnemar(a, b):  # paired correctness, same order
    """Returns (b_disc, c_disc, p). Uses the EXACT binomial test when the discordant total < 25
    (where the continuity-corrected χ² is invalid — e.g. the b=2,c=4 cell deciding 'v3 ties E4B');
    falls back to the χ² approximation for large cells."""
    if len(a) != len(b):
        raise ValueError(f"McNemar requires equal row counts, got {len(a)} and {len(b)}")
    for i, (x, y) in enumerate(zip(a, b)):
        if any(x.get(k) != y.get(k) for k in ("proto", "content", "gt")):
            raise ValueError(f"McNemar requires identical ordered windows; mismatch at row {i}")
    bd = cd = 0
    for x, y in zip(a, b):
        ac, oc = x["pred"] == x["gt"], y["pred"] == y["gt"]
        if ac and not oc: bd += 1
        elif oc and not ac: cd += 1
    if bd + cd == 0:
        return (bd, cd, 1.0)
    if bd + cd < 25:
        return (bd, cd, ST.exact_mcnemar(bd, cd))
    chi = (abs(bd - cd) - 1) ** 2 / (bd + cd)
    return (bd, cd, math.erfc(math.sqrt(chi / 2)))


def paired_protocol_summary(a, b):
    """Paired McNemar/accuracy objects for every protocol present in an aligned snapshot."""
    out = {}
    for proto in ("coap", "mqtt", "tcp"):
        aa = [row for row in a if row["proto"] == proto]
        bb = [row for row in b if row["proto"] == proto]
        if not aa:
            continue
        bd, cd, p = mcnemar(aa, bb)
        diff, lo, hi = ST.paired_acc_diff_ci(aa, bb)
        out[proto] = {
            "b": bd, "c": cd, "p": p, "test": "exact" if bd + cd < 25 else "chi2",
            "paired_acc_diff": {"diff": diff, "ci": [lo, hi]},
        }
    return out


def replay_arm(arm, test, parallel):
    """Serve `arm`, replay the test windows, return (rows, server_timings_list). One container."""
    rel = ARMS[arm]
    opts = dict(ARM_OPTS.get(arm, {}))
    opts.setdefault("parallel", parallel)
    print(f"[{arm}] starting {rel} {opts}", flush=True)
    if not docker_up(rel, **opts):
        raise EvaluationError(f"{arm}: llama.cpp server did not become healthy")
    try:
        infer("warmup")
        rows = [dict(r) for r in test]
        timings = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=opts["parallel"]) as ex:
            futs = {ex.submit(infer, rows[i]["content"]): i for i in range(len(rows))}
            for f in concurrent.futures.as_completed(futs):
                i = futs[f]
                raw, ms, tm = f.result()
                rows[i]["raw"] = raw
                rows[i]["pred"] = parse_label(raw, rows[i]["proto"])
                rows[i]["ms"] = ms
                if tm:
                    timings.append(tm)
        _assert_aligned(rows, test, context=f"{arm} replay")
        return rows, timings
    finally:
        docker_down()


def server_timing_summary(timings):
    """Aggregate per-request prefill/decode timings into prefill/decode tok/s + ms (for Table 3)."""
    if not timings:
        return None
    pn = sum(t.get("prompt_n", 0) for t in timings)
    pms = sum(t.get("prompt_ms", 0) for t in timings)
    dn = sum(t.get("predicted_n", 0) for t in timings)
    dms = sum(t.get("predicted_ms", 0) for t in timings)
    return {"prefill_tok_per_s": round(pn / pms * 1000, 1) if pms else None,
            "decode_tok_per_s": round(dn / dms * 1000, 1) if dms else None,
            "mean_prefill_ms": round(pms / len(timings), 1),
            "mean_decode_ms": round(dms / len(timings), 1), "n_requests": len(timings)}


def flip_rate(arm, test, parallel, reps):
    """Run `arm` R times and report (a) the prediction-flip rate across reps (the as-deployed
    --parallel>1 batching nondeterminism) AND (b) the per-rep headline recalls -> mean ± SD, so the
    paper's offline headline is 'mean over R reps' rather than a single cherry-picked run (A2)."""
    preds, per_rep = [], []
    require_test_rows(test)
    for r in range(reps):
        rows, _ = replay_arm(arm, test, parallel)
        preds.append([x["pred"] for x in rows])
        m = M.classification_metrics(rows)["headline"]
        per_rep.append({"coap_amp_recall": m["coap_amp_recall"], "benign_fp_count": m["benign_fp_count"],
                        "mqtt_dos_recall": m["mqtt_dos_recall"], "mqtt_malformed_recall": m["mqtt_malformed_recall"]})
        print(f"  [flip] rep {r+1}/{reps}: amp={m['coap_amp_recall']} fp={m['benign_fp_count']}", flush=True)
    flips = sum(1 for j in range(len(test)) if len({preds[r][j] for r in range(reps)}) > 1)
    flipped_idx = [j for j in range(len(test)) if len({preds[r][j] for r in range(reps)}) > 1]
    import statistics
    summary = {}
    for k in ("coap_amp_recall", "mqtt_dos_recall", "mqtt_malformed_recall"):
        vals = [p[k] for p in per_rep if p[k] is not None]
        if vals:
            summary[k] = {"mean": round(statistics.mean(vals), 4),
                          "sd": round(statistics.stdev(vals), 4) if len(vals) > 1 else 0.0,
                          "min": min(vals), "max": max(vals)}
    return {"reps": reps, "parallel": parallel, "windows": len(test),
            "flipped": flips, "flip_rate": round(flips / len(test), 4),
            "flipped_window_protos": [test[j]["proto"] for j in flipped_idx],
            "per_rep_headline": per_rep, "recall_mean_sd": summary}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("arms", nargs="*", help="arms to (re)serve; default = all registered")
    ap.add_argument("--parallel", type=int, default=CONC,
                    help="serving slots (default 4 = as-deployed; use 1 for bit-reproducible numbers)")
    ap.add_argument("--flip-reps", type=int, default=0,
                    help="if >1, measure prediction-flip rate over R repeats (determinism note) and exit")
    args = ap.parse_args()
    if args.parallel <= 0:
        ap.error("--parallel must be a positive integer")
    if args.flip_reps == 1 or args.flip_reps < 0:
        ap.error("--flip-reps must be 0 or at least 2")
    arms = args.arms or all_arm_keys()
    unknown = [arm for arm in arms if arm not in ARMS]
    if unknown:
        ap.error(f"unknown arm(s): {', '.join(unknown)}")
    OUT.mkdir(parents=True, exist_ok=True)
    try:
        test = require_test_rows(load_test())
        required_protocols = {"coap", "mqtt"}
        if {"e2b_distilled_v4", "e2b_distilled_v5"} & set(arms):  # the TCP-trained students
            required_protocols.add("tcp")
        require_protocol_rows(test, required_protocols)
    except EvaluationError as exc:
        ap.error(str(exc))
    print(f"test windows: {len(test)} ({Counter(r['proto'] for r in test)}) | parallel={args.parallel}")

    if args.flip_reps > 1:
        for arm in arms:
            if not model_path(ARMS[arm]).exists():
                print(f"[{arm}] GGUF missing — skipping"); continue
            try:
                fr = flip_rate(arm, test, args.parallel, args.flip_reps)
            except EvaluationError as exc:
                ap.error(str(exc))
            (OUT / f"flip_{arm}.json").write_text(json.dumps(fr, indent=2), encoding="utf-8")
            print(f"[{arm}] flip-rate: {fr['flipped']}/{fr['windows']} = {fr['flip_rate']} "
                  f"at --parallel {args.parallel} over {fr['reps']} reps -> wrote flip_{arm}.json")
        return

    results, timings_by_arm = {}, {}
    for arm in arms:
        if not model_path(ARMS[arm]).exists():
            print(f"[{arm}] GGUF missing: {ARMS[arm]} — skipping"); continue
        try:
            rows, timings = replay_arm(arm, test, args.parallel)
        except EvaluationError as exc:
            ap.error(str(exc))
        results[arm] = rows
        timings_by_arm[arm] = timings
        (OUT / f"{arm}__test.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    # Also load aligned cached rows for arms not re-run this invocation, so a single-arm run can
    # still form paired comparisons against stored base/E4B rows from the exact same snapshot.
    all_rows = dict(results)
    cached = set()
    for arm in all_arm_keys():
        if arm in all_rows:
            continue
        cfp = OUT / f"{arm}__test.jsonl"
        if not cfp.exists():
            continue
        with cfp.open(encoding="utf-8") as source:
            rows = [json.loads(line) for line in source if line.strip()]
        try:
            _assert_aligned(rows, test, context=f"{arm} cached rows")
            all_rows[arm] = rows; cached.add(arm)
        except ValueError as exc:
            print(f"[{arm}] cached rows misaligned with current test set — ignoring ({exc})")

    if not all_rows:
        ap.error("no arm produced aligned evaluation rows")

    # Per-arm metrics via the shared core. No-regression baselines against deployed v5 when present.
    base_arm = "e2b_distilled_v5"   # the deployed TCP-aware arm — no-regression baselines against it
    baseline = M.classification_metrics(all_rows[base_arm])["headline"] if base_arm in all_rows else None
    md = []
    for arm in all_arm_keys():
        if arm not in all_rows:
            continue
        rows = all_rows[arm]
        m = M.classification_metrics(rows)
        clean = M.clean_subset_metrics(rows)
        lat = M.latency_stats(rows)
        gates = M.check_gates(m, clean, baseline=(baseline if arm != base_arm else None))
        block, js = M.render_report(arm + ("  [cached]" if arm in cached else ""),
                                    m, clean, lat, gates=gates)
        js["footprint"] = footprint(arm)        # static + GGUF bytes (always available)
        js["serving"] = {"parallel": args.parallel,
                         "server_timings": server_timing_summary(timings_by_arm.get(arm))}
        md.append(block)
        (OUT / f"metrics_{arm}.json").write_text(json.dumps(js, indent=2), encoding="utf-8")

    # McNemar: every candidate arm (fine-tunes + audition teachers) vs each base reference, overall +
    # MQTT-only. Exact-binomial for small discordant cells. Surfaced to significance.json (Table 5),
    # not only report.md.
    significance = []
    for cand in all_rows:
        if cand in ("e2b_base_q4", "e4b_base_q4"):
            continue
        for ref in ("e2b_base_q4", "e4b_base_q4"):
            if ref not in all_rows:
                continue
            a, b = all_rows[cand], all_rows[ref]
            _assert_aligned(a, test, context=f"{cand} significance")
            _assert_aligned(b, test, context=f"{ref} significance")
            bd, cd, p = mcnemar(a, b)
            diff, dlo, dhi = ST.paired_acc_diff_ci(a, b)
            per_protocol = paired_protocol_summary(a, b)
            mqtt = per_protocol.get("mqtt", {"b": None, "c": None, "p": None, "test": None})
            entry = {
                "candidate": cand, "reference": ref,
                "overall": {"b": bd, "c": cd, "p": p, "test": "exact" if bd + cd < 25 else "chi2"},
                # Kept for compatibility with existing table exporters; full per-protocol output is
                # the comparable headline for the current three-protocol snapshot.
                "mqtt_only": {k: mqtt[k] for k in ("b", "c", "p", "test")},
                "per_protocol": per_protocol,
                "paired_acc_diff": {"diff": diff, "ci": [dlo, dhi]},
                # overall-accuracy equivalence (TOST) at δ=2pp — the correct framing for "ties X"
                # (a non-significant McNemar does NOT prove equivalence).
                "acc_equivalence_2pp": ST.tost_equivalence((diff, dlo, dhi), 0.02),
            }
            # amp-recall-specific equivalence: the headline claim is about CoAP-amp, n=80 (not 383).
            adiff, alo, ahi = ST.paired_recall_diff_ci(a, b, "CoAP Amplification")
            if adiff is not None:
                entry["amp_recall_diff"] = {"diff": adiff, "ci": [alo, ahi]}
                entry["amp_equivalence_10pp"] = ST.tost_equivalence((adiff, alo, ahi), 0.10)
            significance.append(entry)
            md.append(f"\n{cand} vs {ref}: b={bd} c={cd} p={p:.3g} ({'exact' if bd+cd<25 else 'chi2'})"
                      f"  |  MQTT-only: b={mqtt['b']} c={mqtt['c']} p={mqtt['p']}"
                      f"  |  Δacc={diff} [{dlo}, {dhi}]")
    # The per-protocol candidate/reference family is secondary to the predeclared overall paired
    # comparisons. Store Holm-adjusted values instead of silently treating three protocol tests as one.
    family = []
    for entry in significance:
        for proto, result in entry.get("per_protocol", {}).items():
            family.append((f"{entry['candidate']}|{entry['reference']}|{proto}", result["p"]))
    adjusted = ST.holm(family)
    for entry in significance:
        for proto, result in entry.get("per_protocol", {}).items():
            result["holm_p"] = adjusted.get(f"{entry['candidate']}|{entry['reference']}|{proto}")
    (OUT / "significance.json").write_text(json.dumps(significance, indent=2), encoding="utf-8")
    report = "\n".join(md)
    (OUT / "report.md").write_text(report, encoding="utf-8")
    print(report)
    print(f"\nwrote {OUT}/report.md, {OUT}/significance.json, {OUT}/metrics_*.json")


if __name__ == "__main__":
    main()
