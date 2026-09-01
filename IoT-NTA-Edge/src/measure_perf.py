"""Per-model inference latency and resource usage for the live Table 7 efficiency rows.

LLM arms are served alone in the throwaway CUDA eval container at their deployed config (ctx 16384,
parallel 4; Nemotron parallel 2).  Classical arms are deliberately different: each runs in a fresh
local Python worker, with no Docker or GPU dependency, so its CPU-only RSS is not conflated with the
caller process or with a llama.cpp container.  Both paths replay the same deterministic stratified
held-out CoAP/MQTT sample.  The historical ``gb`` key remains the parity-v1 default; robust RF/NB are
additive, explicitly selected development keys with isolated bundles and output JSON files.

Usage: docker compose stop llama-cpp   # free the GPU, no contention
       python src/measure_perf.py                  # all live-table models, including GB if its bundle exists
       python src/measure_perf.py v3 e4b gb        # historical subset (live keys)
       python src/measure_perf.py rf_robust_v2_dev nb_robust_v2_dev
Output: results/perf_<livekey>.json
"""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import eval as E       # noqa: E402  (docker_up/infer/server_timing_summary/footprint/ARMS)
import metrics as M    # noqa: E402

OUT = E.EDGE / "results"
GB_LIVEKEY = "gb"
GB_WORKER_FLAG = "--gb-worker"
CLASSICAL_WORKER_FLAG = "--classical-worker"
# Additive CPU arms. Do not add them to the no-argument default run: that would change historical
# measure_perf semantics and make development artifacts look like live-table headline models.
CLASSICAL_ARMS = {
    "rf_robust_v2_dev": {
        "algorithm": "rf",
        "arm": "rf_robust_v2_dev",
        "model_name": "rf-robust-v2-dev",
        "factory": "load_rf_predictor",
        "bundle": E.EDGE / "artifacts" / "rf" / "robust_v2_dev",
    },
    "nb_robust_v2_dev": {
        "algorithm": "nb",
        "arm": "nb_robust_v2_dev",
        "model_name": "gaussian-nb-robust-v2-dev",
        "factory": "load_nb_predictor",
        "bundle": E.EDGE / "artifacts" / "nb" / "robust_v2_dev",
    },
}
CLASSICAL_LIVEKEYS = (GB_LIVEKEY, *CLASSICAL_ARMS)
# live-table key -> (eval ARM key, ctx, parallel) at the DEPLOYED serving config
MODELS = {
    "base":        ("e2b_base_q4",        16384, 4),
    "v3":          ("e2b_distilled_v3",   16384, 4),
    "v4":          ("e2b_distilled_v4",   16384, 4),
    "v5":          ("e2b_distilled_v5",   16384, 4),
    "e4b":         ("e4b_base_q4",        16384, 4),
    "gemma4_31b":  ("gemma4_31b_q4",      16384, 4),
    "qwen36_27b":  ("qwen36_27b_q4",      16384, 4),
    "nemotron30b": ("nemotron30b_a3b_q4", 16384, 2),
}


def load_sample_rows():
    """Deterministic stratified sample of held-out windows: ~50 CoAP (spanning the file so the big
    amp-flood windows are included) + ~50 MQTT. Identical inputs across models → a fair latency compare."""
    test = E.load_test()
    coap = [r for r in test if r["proto"] == "coap"]
    mqtt = [r for r in test if r["proto"] == "mqtt"]
    return coap[:: max(1, len(coap) // 50)][:50] + mqtt[:: max(1, len(mqtt) // 50)][:50]


def load_sample():
    """Backward-compatible content-only view used by the llama.cpp measurement path."""
    return [r["content"] for r in load_sample_rows()]


def gpu_used_mib():
    out = subprocess.run(["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
                         capture_output=True, text=True).stdout.strip().splitlines()
    return int(out[0]) if out else 0


def container_rss_mib():
    try:
        pid = subprocess.run(["docker", "inspect", "nta-eval", "--format", "{{.State.Pid}}"],
                             capture_output=True, text=True).stdout.strip()
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) / 1024
    except Exception:
        return None
    return None


def process_peak_rss_mib(pid):
    """Linux high-water RSS for a local worker, in MiB (None if the worker has exited)."""
    try:
        with open(f"/proc/{pid}/status") as status:
            for line in status:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024
    except (OSError, ValueError):
        return None
    return None


def gb_artifact_dir():
    """The default persisted parity-safe GB bundle (the same default as gb_baseline.load_predictor)."""
    return E.EDGE / "artifacts" / "gb" / "parity_v1"


def classical_artifact_dir(livekey):
    """Resolve an exact versioned classical bundle without altering the historical GB default."""
    if livekey == GB_LIVEKEY:
        return gb_artifact_dir()
    try:
        return CLASSICAL_ARMS[livekey]["bundle"]
    except KeyError as exc:
        raise ValueError(f"unknown classical live key: {livekey}") from exc


def artifact_kib(path, algorithm="gb"):
    """Disk size of three serialized estimators, defaulting to historical GB artifacts.

    Selection/CV JSON is valuable provenance but is not loaded to classify a window, so it is excluded
    from the deployable model-artifact size reported in Table 7.
    """
    try:
        paths = [path / f"{proto}_{algorithm}.joblib" for proto in ("coap", "mqtt", "tcp")]
        return round(sum(p.stat().st_size for p in paths if p.is_file()) / 1024, 1)
    except OSError:
        return None


def precise_latency_stats(values):
    """Latency summary retaining sub-millisecond GB timings (metrics.latency_stats rounds to 0.1 ms)."""
    if not values:
        return None
    return {
        "p50": round(M._percentile(values, 50), 4),
        "p95": round(M._percentile(values, 95), 4),
        "p99": round(M._percentile(values, 99), 4),
        "mean": round(sum(values) / len(values), 4),
    }


def _worker_send(value):
    print(json.dumps(value), flush=True)


def classical_worker(livekey, model_dir=None):
    """Fresh-process CPU inference server for one exact classical arm.

    The parent measures worker VmHWM after bundle load and after predictions.  Per-window elapsed time
    is measured *inside* this worker, excluding stdin/stdout transport and one-time model loading while
    including the production feature-extraction and prediction call.
    """
    try:
        if livekey == GB_LIVEKEY:
            from gb_baseline import load_predictor
            predictor = load_predictor(model_dir=model_dir)
            expected_algorithm = "gb"
        else:
            try:
                config = CLASSICAL_ARMS[livekey]
            except KeyError as exc:
                raise ValueError(f"unknown classical live key: {livekey}") from exc
            import classical_robust
            resolved_dir = Path(model_dir) if model_dir else config["bundle"]
            predictor = getattr(classical_robust, config["factory"])(resolved_dir)
            expected_algorithm = config["algorithm"]
        if getattr(predictor, "algorithm", expected_algorithm) != expected_algorithm:
            raise RuntimeError(
                f"worker algorithm mismatch: expected {expected_algorithm}, "
                f"loaded {getattr(predictor, 'algorithm', None)}"
            )
        schema = (getattr(predictor, "feature_schema", None)
                  or getattr(predictor, "feature_schema_version", None))
        if schema is None:
            try:
                from gb_features import FEATURE_SCHEMA_VERSION
                schema = FEATURE_SCHEMA_VERSION
            except Exception:
                schema = None
        _worker_send({"ok": True, "feature_schema": schema, "algorithm": expected_algorithm,
                      "peak_rss_mib": process_peak_rss_mib(os.getpid())})
    except Exception as exc:
        _worker_send({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return 2

    for line in sys.stdin:
        try:
            req = json.loads(line)
            if req.get("cmd") == "close":
                _worker_send({"ok": True, "peak_rss_mib": process_peak_rss_mib(os.getpid())})
                return 0
            start = time.perf_counter()
            label, _ = predictor.predict_window(req["content"], req["proto"])
            elapsed_ms = (time.perf_counter() - start) * 1000
            _worker_send({"ok": True, "label": label, "ms": elapsed_ms,
                          "peak_rss_mib": process_peak_rss_mib(os.getpid())})
        except Exception as exc:
            _worker_send({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
    return 0


def gb_worker(model_dir=None):
    """Backward-compatible parity-v1 GB worker API used by ``measure_gb``."""
    return classical_worker(GB_LIVEKEY, model_dir=model_dir)


def _worker_call(proc, request, worker_name="GB"):
    """One newline-delimited JSON request/response, with a useful error if the worker dies."""
    try:
        proc.stdin.write(json.dumps(request) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
    except (BrokenPipeError, OSError) as exc:
        raise RuntimeError(f"{worker_name} worker pipe failed: {exc}") from exc
    if not line:
        stderr = proc.stderr.read().strip() if proc.stderr else ""
        raise RuntimeError(
            f"{worker_name} worker exited before responding{': ' + stderr if stderr else ''}"
        )
    try:
        response = json.loads(line)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{worker_name} worker emitted non-JSON output: {line!r}") from exc
    if not response.get("ok"):
        raise RuntimeError(response.get("error", f"{worker_name} worker failed"))
    return response


def _fmt_ms(value):
    return "--" if value is None else f"{value:.4f}"


def measure_classical(livekey, rows):
    """Measure one exact classical bundle on CPU in a fresh worker process.

    ``peak_rss_mib`` is the worker's VmHWM after deserializing the bundle and processing the sample;
    it intentionally includes Python/sklearn runtime overhead required by this serving path.  GPU/tokens
    fields are null rather than zero because classical estimators have neither a GPU requirement nor a
    decode stage.
    """
    if livekey not in CLASSICAL_LIVEKEYS:
        raise ValueError(f"unknown classical live key: {livekey}")
    is_gb = livekey == GB_LIVEKEY
    algorithm = "gb" if is_gb else CLASSICAL_ARMS[livekey]["algorithm"]
    bundle = classical_artifact_dir(livekey)
    if not bundle.exists():
        print(f"[{livekey}] bundle missing: {bundle} — skipping")
        return None
    if not rows:
        print(f"[{livekey}] no held-out CoAP/MQTT windows — skipping")
        return None

    worker_args = [sys.executable, str(Path(__file__).resolve())]
    if is_gb:
        # Keep this command byte-for-byte compatible with the historical worker invocation.
        worker_args.append(GB_WORKER_FLAG)
    else:
        worker_args.extend((CLASSICAL_WORKER_FLAG, livekey, str(bundle)))
    worker_name = "GB" if is_gb else livekey
    try:
        proc = subprocess.Popen(
            worker_args,
            cwd=str(E.EDGE), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
    except OSError as exc:
        print(f"[{livekey}] could not start fresh CPU worker: {exc} — skipping")
        return None
    peak_rss = None
    try:
        ready_line = proc.stdout.readline()
        if not ready_line:
            stderr = proc.stderr.read().strip()
            raise RuntimeError(
                f"{livekey} worker did not start{': ' + stderr if stderr else ''}"
            )
        ready = json.loads(ready_line)
        if not ready.get("ok"):
            print(
                f"[{livekey}] bundle could not load: "
                f"{ready.get('error', 'unknown error')} — skipping"
            )
            return None
        if ready.get("algorithm", algorithm) != algorithm:
            raise RuntimeError(
                f"worker loaded {ready.get('algorithm')} instead of expected {algorithm}"
            )
        peak_rss = ready.get("peak_rss_mib") or process_peak_rss_mib(proc.pid)

        # Warm one valid routed window.  Do not send prompt text such as "warmup": the strict parity
        # parser must see the same complete representation it sees during evaluation and replay.
        warm = _worker_call(proc, rows[0], worker_name)
        peak_rss = max((x for x in (peak_rss, warm.get("peak_rss_mib"), process_peak_rss_mib(proc.pid))
                        if x is not None), default=None)

        latencies = []
        for row in rows:
            response = _worker_call(proc, row, worker_name)
            latencies.append(response["ms"])
            peak_rss = max((x for x in (peak_rss, response.get("peak_rss_mib"), process_peak_rss_mib(proc.pid))
                            if x is not None), default=None)
        # Ask for a final HWM before graceful exit; it may be a little higher after allocator cleanup.
        closing = _worker_call(proc, {"cmd": "close"}, worker_name)
        peak_rss = max((x for x in (peak_rss, closing.get("peak_rss_mib")) if x is not None), default=None)
    except (RuntimeError, json.JSONDecodeError) as exc:
        print(f"[{livekey}] measurement failed: {exc} — skipping")
        return None
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    latency = precise_latency_stats(latencies)
    perf = {
        "livekey": livekey,
        "kind": "classical_tabular",
        "execution": "cpu",
        "feature_schema": ready.get("feature_schema"),
        "n_windows": len(rows),
        "latency_scope": "feature_extraction_plus_prediction_excluding_bundle_load",
        "lat_p50_ms": latency["p50"], "lat_p95_ms": latency["p95"],
        "lat_p99_ms": latency["p99"], "lat_mean_ms": latency["mean"],
        "artifact_kib": artifact_kib(bundle, algorithm=algorithm),
        "peak_rss_mib": round(peak_rss, 1) if peak_rss is not None else None,
        "peak_vram_gb": None,
        "prefill_tok_per_s": None,
        "decode_tok_per_s": None,
    }
    if not is_gb:
        perf.update({
            "arm": CLASSICAL_ARMS[livekey]["arm"],
            "model_name": CLASSICAL_ARMS[livekey]["model_name"],
            "algorithm": algorithm,
            "development_only": True,
            "headline_eligible": False,
        })
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"perf_{livekey}.json").write_text(json.dumps(perf, indent=2))
    print(f"[{livekey}] CPU p50={_fmt_ms(perf['lat_p50_ms'])}ms p95={_fmt_ms(perf['lat_p95_ms'])}ms "
          f"artifact={perf['artifact_kib']}KiB RSS={perf['peak_rss_mib']}MiB "
          f"(VRAM/tok-s=N/A) -> perf_{livekey}.json", flush=True)
    return perf


def measure_gb(rows):
    """Backward-compatible parity-safe Gradient Boosting measurement API."""
    return measure_classical(GB_LIVEKEY, rows)


def measure(livekey, arm, ctx, parallel, windows):
    rel = E.ARMS[arm]
    if not (E.ROOT / rel).exists():
        print(f"[{livekey}] GGUF missing: {rel} — skipping"); return None
    baseline_vram = gpu_used_mib()
    print(f"[{livekey}] serving {arm} ctx={ctx} parallel={parallel} (baseline VRAM {baseline_vram} MiB)", flush=True)
    if not E.docker_up(rel, ctx=ctx, parallel=parallel):
        print(f"[{livekey}] server not healthy — skipping"); return None
    try:
        E.infer("warmup")
        peak = {"vram": 0, "rss": 0.0}
        stop = threading.Event()

        def sampler():
            while not stop.is_set():
                peak["vram"] = max(peak["vram"], gpu_used_mib())
                r = container_rss_mib()
                if r:
                    peak["rss"] = max(peak["rss"], r)
                time.sleep(0.5)
        th = threading.Thread(target=sampler, daemon=True); th.start()

        # SEQUENTIAL replay (one request in flight) — this matches the live classifier, which calls
        # classifyWindow one window at a time, so the per-request latency is the SOLO latency (no
        # queueing). Firing all windows concurrently would inflate latency ~2x with artificial backlog
        # that the live system never has. The server still runs at --parallel N (sets KV/VRAM).
        lat, timings = [], []
        for w in windows:
            _, ms, tm = E.infer(w)
            lat.append(ms)
            if tm:
                timings.append(tm)
        stop.set(); th.join(timeout=2)
    finally:
        E.docker_down()

    L = M.latency_stats([{"ms": x, "proto": "x"} for x in lat])["overall"]
    st = E.server_timing_summary(timings) or {}
    model_vram = max(0, peak["vram"] - baseline_vram)   # attribute to the model (sole GPU process)
    perf = {
        "livekey": livekey, "arm": arm, "ctx": ctx, "parallel": parallel, "n_windows": len(windows),
        "lat_p50_ms": L["p50"], "lat_p95_ms": L["p95"], "lat_p99_ms": L["p99"], "lat_mean_ms": L["mean"],
        "prefill_tok_per_s": st.get("prefill_tok_per_s"), "decode_tok_per_s": st.get("decode_tok_per_s"),
        "peak_vram_gb": round(model_vram / 1024, 2), "peak_vram_total_gb": round(peak["vram"] / 1024, 2),
        "peak_rss_gb": round(peak["rss"] / 1024, 2) if peak["rss"] else None,
        "gguf_gib": E.footprint(arm).get("gguf_gib"),
    }
    (OUT / f"perf_{livekey}.json").write_text(json.dumps(perf, indent=2))
    print(f"[{livekey}] p50={perf['lat_p50_ms']}ms p95={perf['lat_p95_ms']}ms decode={perf['decode_tok_per_s']}tok/s "
          f"VRAM={perf['peak_vram_gb']}GB RSS={perf['peak_rss_gb']}GB -> perf_{livekey}.json", flush=True)
    return perf


def main():
    keys = sys.argv[1:] or [*MODELS, GB_LIVEKEY]
    unknown = [k for k in keys if k not in MODELS and k not in CLASSICAL_LIVEKEYS]
    if unknown:
        sys.exit(
            f"unknown live key(s): {', '.join(unknown)}; choose from "
            f"{', '.join([*MODELS, *CLASSICAL_LIVEKEYS])}"
        )
    sample_rows = load_sample_rows()
    windows = [r["content"] for r in sample_rows]
    if any(k in MODELS for k in keys):
        print(f"perf sample: {len(windows)} held-out windows; live llama-cpp must be STOPPED for LLM arms")
    else:
        print(
            f"perf sample: {len(sample_rows)} held-out windows; classical arms run CPU-only "
            "(no llama-cpp/GPU required)"
        )
    for k in keys:
        if k in CLASSICAL_LIVEKEYS:
            if k == GB_LIVEKEY:
                measure_gb(sample_rows)
            else:
                measure_classical(k, sample_rows)
            continue
        arm, ctx, par = MODELS[k]
        measure(k, arm, ctx, par, windows)
    if any(k in MODELS for k in keys):
        print("done. Restore the live stack on v3 (docker-compose -m -> v3 GGUF, docker compose up -d).")
    else:
        print("done.")


if __name__ == "__main__":
    if GB_WORKER_FLAG in sys.argv:
        # Keep the protocol private to this module; production callers use `python src/measure_perf.py gb`.
        sys.exit(gb_worker())
    if CLASSICAL_WORKER_FLAG in sys.argv:
        index = sys.argv.index(CLASSICAL_WORKER_FLAG)
        try:
            worker_livekey = sys.argv[index + 1]
            worker_model_dir = Path(sys.argv[index + 2])
        except IndexError:
            sys.exit("--classical-worker requires LIVEKEY MODEL_DIR")
        sys.exit(classical_worker(worker_livekey, model_dir=worker_model_dir))
    main()
