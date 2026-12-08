"""Generate versioned training targets by distilling a registered teacher into reasoning traces.

Replays every unique selected protocol window through the shared llama.cpp runtime and keeps only
traces whose label is exactly the ground truth (rejection sampling). Windows the teacher never gets
right fall back to the original template target (tagged meta.target_source).

Parity guarantees:
  - Windows are pre-truncated with windowing.fit_window BEFORE querying the
    teacher, so traces never cite packets the student won't see, and the emitted user content is
    the truncated text itself (train.py will not re-truncate).
  - Accepted traces are re-serialized via json.dumps({"Explanation", "Label"}) — byte-shape
    identical to the v2 targets train.py already consumes.

Outputs: data/<protocol>_train_vN.jsonl plus a versioned distillation report.

Usage: python src/distill_traces.py [--drop-uncovered] [--k 4] [--temp 0.7]
       (stop the compose llama-cpp service first: docker compose stop llama-cpp)
"""
import argparse
import concurrent.futures
import json
import os
import statistics
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from llama_runtime import ARMS, ARM_OPTS, CONC, URL, docker_down, docker_up  # noqa: E402
from pipeline_config import (  # noqa: E402
    BASE_MODEL,
    DATA_DIR,
    WORKSPACE_ROOT,
    PipelineConfigError,
    require_version,
    selected_protocols,
)
from prompts import parse_label            # noqa: E402
from windowing import MAX_LEN, fit_window  # noqa: E402

RESERVE = 384      # token headroom for the teacher trace (max ~1200 chars) + turn end
MAX_EXPL_CHARS = 1200


def infer_t(content, temperature=0.0, seed=None):
    """eval.infer with sampling controls (eval's is hardcoded greedy; do not modify eval.py)."""
    payload = {"model": "x", "messages": [{"role": "user", "content": content}],
               "temperature": temperature, "max_tokens": 256,
               "chat_template_kwargs": {"enable_thinking": False}}
    if temperature > 0:
        payload["top_p"] = 0.95
    if seed is not None:
        payload["seed"] = seed
    body = json.dumps(payload).encode()
    try:
        req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
        out = json.load(urllib.request.urlopen(req, timeout=300))
        return out["choices"][0]["message"]["content"]
    except Exception as e:
        return f"__ERROR__ {e}"


def accept(raw, gt, proto, stats):
    """Strict acceptance gate. Returns the normalized target string, or None."""
    s = (raw or "").strip()
    if s.startswith("__ERROR__"):
        stats["infer_error"] += 1
        return None
    try:
        obj = json.loads(s)
    except (ValueError, TypeError):
        stats["format_reject"] += 1
        return None
    if not isinstance(obj, dict) or set(obj.keys()) != {"Explanation", "Label"}:
        stats["format_reject"] += 1
        return None
    expl = obj["Explanation"]
    if not isinstance(expl, str) or not expl.strip() or len(expl) > MAX_EXPL_CHARS:
        stats["length_reject"] += 1
        return None
    if obj["Label"] != gt:                 # exact string match — never train on fuzzy-only parses
        stats["label_mismatch"] += 1
        return None
    if parse_label(s, proto) != gt:        # the deployed parser must agree too
        stats["parser_disagree"] += 1
        return None
    if proto == "coap" and "<RESP>" not in expl and "<REQ>" not in expl:
        stats["lexical_warn"] += 1         # warn-only: trace doesn't cite direction tags
    return json.dumps({"Explanation": expl, "Label": gt})


def distill_window(idx, win, k, temp):
    """Greedy pass + rejection sampling for one unique window. Returns list of accepted traces
    (each as (target_str, gen_meta)), up to win['mult'] distinct ones."""
    gt, proto, content = win["gt"], win["proto"], win["content"]
    want = min(win["mult"], 2)
    stats = win["stats"] = Counter()
    traces = []

    raw = infer_t(content, temperature=0.0)
    t = accept(raw, gt, proto, stats)
    if t:
        traces.append((t, {"temperature": 0.0, "attempt": 0}))
        stats["greedy_accept"] += 1

    attempt = 0
    while len(traces) < want and attempt < k:
        attempt += 1
        raw = infer_t(content, temperature=temp, seed=100_000 + idx * 100 + attempt)
        t = accept(raw, gt, proto, stats)
        if t and all(t != prev for prev, _ in traces):
            traces.append((t, {"temperature": temp, "attempt": attempt}))
            stats["sampled_accept"] += 1
    return traces


def _model_path(model):
    path = Path(model).expanduser()
    return path.resolve() if path.is_absolute() else (WORKSPACE_ROOT / path).resolve()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", help="artifact suffix such as _v4 (defaults to required NTA_VER)")
    ap.add_argument("--teacher", default=os.environ.get("NTA_TEACHER", "e4b_base_q4"),
                    help="teacher key from llama_runtime.ARMS (or NTA_TEACHER)")
    ap.add_argument("--protocols", help="comma-separated subset; defaults to NTA_PROTOS or all")
    ap.add_argument("--drop-uncovered", action="store_true",
                    help="drop never-correct windows instead of falling back to template targets")
    ap.add_argument("--k", type=int, default=4, help="max sampled attempts per needed trace")
    ap.add_argument("--temp", type=float, default=0.7)
    ap.add_argument("--ctx", type=int,
                    help="teacher server context, total over slots (default: the arm's, 32768)")
    args = ap.parse_args(argv)

    try:
        version = require_version(args.version)
        protocols = selected_protocols(args.protocols)
    except PipelineConfigError as exc:
        ap.error(str(exc))
    if args.teacher not in ARMS:
        ap.error(f"unknown teacher {args.teacher!r}; choose from {', '.join(ARMS)}")
    teacher_rel = ARMS[args.teacher]
    teacher_path = _model_path(teacher_rel)
    if not teacher_path.is_file():
        raise FileNotFoundError(f"teacher GGUF not found: {teacher_path}")
    if not BASE_MODEL.is_dir():
        raise FileNotFoundError(f"student tokenizer/base model not found: {BASE_MODEL}")
    teacher_name = teacher_path.stem
    teacher_opts = dict(ARM_OPTS.get(args.teacher, {}))
    if args.ctx:  # e.g. 16384 when a desktop session holds part of a 32 GB GPU
        teacher_opts["ctx"] = args.ctx
    concurrency = int(teacher_opts.get("parallel", CONC))
    datasets = {proto: DATA_DIR / f"{proto}_train.jsonl" for proto in protocols}
    missing = [str(path) for path in datasets.values()
               if not path.is_file() or path.stat().st_size == 0]
    if missing:
        raise FileNotFoundError(f"missing or empty source training data: {', '.join(missing)}")
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    # ---- load + dedup (keyed on exact user content), keep original line order per file ----
    rows = {}
    for proto, path in datasets.items():
        with path.open(encoding="utf-8") as handle:
            rows[proto] = [json.loads(line) for line in handle if line.strip()]
    uniq = {}                                            # content -> window dict
    for proto, rs in rows.items():
        for r in rs:
            key = r["messages"][0]["content"]
            gt = r["meta"]["label"]
            if key in uniq and (uniq[key]["proto"], uniq[key]["gt"]) != (proto, gt):
                raise ValueError("identical training content has conflicting protocol/label metadata")
            w = uniq.setdefault(key, {"content": key, "proto": proto, "gt": gt,
                                      "template": r["messages"][1]["content"], "mult": 0})
            w["mult"] += 1
    wins = list(uniq.values())
    if not wins:
        raise ValueError("no training windows were loaded")
    print(f"unique windows: {len(wins)} "
          f"({Counter((w['proto'], w['gt']) for w in wins)})", flush=True)

    # ---- pre-truncate for parity (CPU tokenizer; same loop as train.build_examples) ----
    from transformers import AutoTokenizer
    tok = AutoTokenizer.from_pretrained(str(BASE_MODEL))

    def ptoks(content):
        prompt = tok.apply_chat_template([{"role": "user", "content": content}],
                                         tokenize=False, add_generation_prompt=True)
        return tok(prompt, add_special_tokens=False)["input_ids"]

    n_trunc = 0
    for w in wins:
        fitted = fit_window(
            w["content"], lambda content: len(ptoks(content)) + RESERVE, budget=MAX_LEN
        )
        if not fitted.fits:
            raise ValueError(
                f"{w['proto']} training window cannot fit MAX_LEN={MAX_LEN} with reserve={RESERVE}"
            )
        w["content"], w["truncated"] = fitted.content, fitted.truncated
        n_trunc += fitted.truncated
    print(f"pre-truncated {n_trunc}/{len(wins)} windows to fit MAX_LEN={MAX_LEN} - {RESERVE}", flush=True)

    # ---- serve the teacher and distill ----
    print(f"starting teacher {teacher_rel} {teacher_opts or ''} (VER={version}) ...", flush=True)
    if not docker_up(teacher_rel, **teacher_opts):
        print("teacher server not healthy — aborting")
        raise SystemExit(1)
    try:
        warmup = infer_t("warmup")
        if warmup.startswith("__ERROR__"):
            raise RuntimeError(f"teacher warmup failed: {warmup.removeprefix('__ERROR__ ').strip()}")
        t0 = time.time()
        results = [None] * len(wins)
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
            futs = {ex.submit(distill_window, i, wins[i], args.k, args.temp): i
                    for i in range(len(wins))}
            done = 0
            for f in concurrent.futures.as_completed(futs):
                i = futs[f]
                results[i] = f.result()
                done += 1
                if done % 100 == 0:
                    print(f"  {done}/{len(wins)} windows ({time.time()-t0:.0f}s)", flush=True)
    finally:
        docker_down()

    for w, traces in zip(wins, results):
        w["traces"] = traces

    transport_errors = sum(w["stats"]["infer_error"] for w in wins)
    if transport_errors:
        raise RuntimeError(
            f"teacher inference had {transport_errors} transport error(s); "
            "no distilled artifacts were written"
        )

    # ---- emit per-occurrence records preserving original file order ----
    report = {"teacher": teacher_name, "version": version, "params": vars(args), "per_class": {}}
    agg = defaultdict(Counter)
    expl_lens = defaultdict(list)
    for proto, rs in rows.items():
        out_fp = DATA_DIR / f"{proto}_train{version}.jsonl"
        occ_idx = Counter()
        out_lines, n_dropped = [], 0
        for r in rs:
            key = r["messages"][0]["content"]
            w = uniq[key]
            cls = w["gt"]
            k_occ = occ_idx[key]; occ_idx[key] += 1
            meta = dict(r["meta"])
            if w["traces"]:
                tgt, gen = w["traces"][min(k_occ, len(w["traces"]) - 1)]
                meta.update(target_source="teacher", teacher=teacher_name, gen=gen)
                agg[(proto, cls)]["occ_teacher"] += 1
                expl_lens[(proto, cls)].append(len(json.loads(tgt)["Explanation"]))
            elif args.drop_uncovered:
                n_dropped += 1
                agg[(proto, cls)]["occ_dropped"] += 1
                continue
            else:
                tgt = w["template"]
                meta.update(target_source="template_fallback", teacher=teacher_name)
                agg[(proto, cls)]["occ_fallback"] += 1
            out_lines.append(json.dumps({
                "messages": [{"role": "user", "content": w["content"]},
                             {"role": "assistant", "content": tgt}],
                "meta": meta}))
        out_fp.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
        # refresh the raw backup too: fix_v3_targets always re-fixes from raw, so the pair
        # must come from the same distill run
        (DATA_DIR / f"{proto}_train{version}.raw.jsonl").write_text(
            "\n".join(out_lines) + "\n", encoding="utf-8"
        )
        print(f"wrote {out_fp} (+ .raw)  ({len(out_lines)} examples, dropped {n_dropped})", flush=True)

    # ---- report ----
    for w in wins:
        c = agg[(w["proto"], w["gt"])]
        c["uniques"] += 1
        c["uniq_covered"] += bool(w["traces"])
        c["uniq_two_distinct"] += len(w["traces"]) >= 2
        c["pre_truncated"] += w["truncated"]
        for k_, v in w["stats"].items():
            c[k_] += v
    for (proto, cls), c in sorted(agg.items()):
        lens = expl_lens.get((proto, cls), [])
        report["per_class"][f"{proto}/{cls}"] = dict(c) | (
            {"expl_len_mean": round(statistics.mean(lens), 1), "expl_len_max": max(lens)} if lens else {})
        cov = c["uniq_covered"] / c["uniques"] if c["uniques"] else 0
        print(f"  {proto}/{cls}: uniques={c['uniques']} covered={c['uniq_covered']} ({cov*100:.0f}%) "
              f"fallback_occ={c['occ_fallback']} greedy={c['greedy_accept']} sampled={c['sampled_accept']} "
              f"label_mismatch={c['label_mismatch']} format_rej={c['format_reject']} "
              f"lexical_warn={c['lexical_warn']}")
    rep_fp = DATA_DIR / f"distill_traces_report{version}.json"
    rep_fp.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"report -> {rep_fp}")


if __name__ == "__main__":
    main()
