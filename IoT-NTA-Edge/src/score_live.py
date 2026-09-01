"""Live-side scoring front-end for the IoT-NTA-Edge test suite. Feeds the same metrics core as eval.py.

Three modes:

  Mode A — score a capture jsonl (what the live model actually predicted, end-to-end):
      python src/score_live.py /tmp/eval/coap_chaos.jsonl
    Reads run_scenario.sh's frozen windows (meta.label = ground truth, meta.live_combined8 = the live
    prediction), scores per-class classification + clean subset + an intensity-proxy traffic summary.
    This is the REAL gateway-labeling -> windowing -> routing -> classifier path, scored.

  Mode B — live traffic metrics from the running stack:
      python src/score_live.py --live
    Pulls /api/stats + /api/classifications/stats (packets/s, counts, dropped, agreement_rate, avg
    latency) and the per-class window distribution; no model replay.

  Optional replay parity (with a capture jsonl): re-run the captured window text through a GGUF arm or
  the serialized classical GB predictor to compare "what the live model said" vs "what model X says on
  the same frozen traffic":
      python src/score_live.py /tmp/eval/coap_chaos.jsonl --replay e2b_distilled_v3
      python src/score_live.py /tmp/eval/coap_chaos.jsonl --replay gb \\
          --replay-rows-out results/replays/gb/coap_chaos.jsonl

Output: prints the metrics report; --json <path> also writes the structured dict.

`--replay gb` deliberately imports the GB module only when requested.  Its primary contract is:

    gb_baseline.load_predictor(model_dir=None) -> predictor
    predictor.predict_window(content, proto) -> (label, elapsed_ms)

where ``content`` is the exact prompted window used by the LLM replay.  The normalized replay rows are
written separately from the immutable capture, together with hashes and predictor provenance, so replay
never overwrites ``meta.live_combined8`` or otherwise edits a source capture.
"""
import argparse
import datetime as DT
import hashlib
import importlib
import inspect
import json
import os
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import metrics as M  # noqa: E402
from prompts import route_proto, parse_label, build_prompt  # noqa: E402

DASH = os.environ.get("NTA_DASHBOARD_URL", "http://localhost:8085").rstrip("/")
EDGE = Path(__file__).resolve().parent.parent
DEFAULT_GB_FACTORY = "gb_baseline:load_predictor"
DEFAULT_GB_MODEL_DIR = EDGE / "artifacts" / "gb" / "parity_v1"
REPLAY_ROW_SCHEMA = "iot-nta-edge.replay-row/v1"


class ReplayError(RuntimeError):
    """A replay configuration or predictor-contract error (without touching source captures)."""


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _path_fingerprint(path):
    """Small, JSON-safe artifact fingerprint for replay provenance.

    GB artifacts are expected to be small directories.  Hashing files rather than merely recording a
    pathname makes a later replay auditable even if a bundle is replaced in place.
    """
    p = Path(path)
    out = {"path": str(p), "exists": p.exists()}
    if not p.exists():
        return out
    if p.is_file():
        out.update({"kind": "file", "bytes": p.stat().st_size, "sha256": _sha256_file(p)})
        return out
    if not p.is_dir():
        out["kind"] = "other"
        return out
    files = sorted(x for x in p.rglob("*") if x.is_file())
    tree = hashlib.sha256()
    entries = []
    for f in files:
        rel = f.relative_to(p).as_posix()
        digest = _sha256_file(f)
        tree.update(rel.encode("utf-8"))
        tree.update(b"\0")
        tree.update(digest.encode("ascii"))
        tree.update(b"\n")
        entries.append({"path": rel, "bytes": f.stat().st_size, "sha256": digest})
    out.update({"kind": "directory", "files": entries, "tree_sha256": tree.hexdigest()})
    return out


def _json_safe(value):
    """Coerce optional third-party predictor metadata into JSON-safe provenance."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return repr(value)


def _atomic_write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                     prefix=f".{path.name}.", suffix=".tmp", delete=False) as f:
        f.write(text)
        tmp = Path(f.name)
    tmp.replace(path)


def _get(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.load(r)


def load_capture(path, require_pred=True):
    """Normalize a capture jsonl into metric rows.

    Capture content is the BARE window (no prompt); we route proto from it, then prepend the
    per-protocol prompt so r['content'] is the TRUE model input (matches eval's rows) — required for
    --replay to be correct. pred is the live prediction (meta.live_combined8).

    require_pred=True (Mode A scoring): rows whose live prediction is missing/empty (the model never
    classified that window) are dropped and counted, rather than silently scored as wrong (which would
    inflate FP / deflate recall). require_pred=False (--replay): keep every window — pred is about to
    be overwritten by the replayed model, so the live prediction is irrelevant."""
    source = Path(path).resolve()
    source_sha256 = _sha256_file(source)
    rows, skipped = [], 0
    for line_no, line in enumerate(open(source, encoding="utf-8"), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
            bare = r["messages"][0]["content"]
            meta = r["meta"]
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as e:
            raise ReplayError(f"invalid capture row {source}:{line_no}: {e}") from e
        pred = (meta.get("live_combined8") or "").strip()
        if require_pred and not pred:
            skipped += 1
            continue
        proto = route_proto(bare)
        rows.append({
            "gt": meta["label"],
            "pred": pred,
            "proto": proto,
            "content": build_prompt(bare, proto),
            "n_packets": meta.get("n_packets"),
            "n_attack_packets": meta.get("n_attack_packets"),
            "intensity": meta.get("intensity"),
            "heuristic": meta.get("heuristic"),   # live gateway heuristic_label (for GT-noise floor)
            # Ground-truth composition is retained only as an audit field.  It is never passed to
            # a replay predictor, and lets aggregation disclose majority-labeled boundary windows.
            "label_counts": meta.get("label_counts"),
            # Source identity is retained in replay sidecars; raw capture files are never rewritten.
            "source_capture": str(source),
            "source_capture_sha256": source_sha256,
            "source_line": line_no,
            "source_idx": r.get("idx"),
        })
    if skipped:
        print(f"[load_capture] skipped {skipped} window(s) with no live prediction "
              f"(meta.live_combined8 empty) — not scored")
    return rows


def _load_factory(factory_spec):
    """Resolve ``module:attribute`` without importing the GB stack during normal LLM scoring."""
    if ":" not in factory_spec:
        raise ReplayError("--gb-factory must be MODULE:ATTRIBUTE "
                          f"(got {factory_spec!r})")
    module_name, attr = factory_spec.split(":", 1)
    if not module_name or not attr:
        raise ReplayError("--gb-factory must be MODULE:ATTRIBUTE "
                          f"(got {factory_spec!r})")
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as e:
        if e.name == module_name:
            raise ReplayError(
                f"GB replay is unavailable: could not import {module_name!r}. "
                "Train/export the GB bundle first, or pass --gb-factory MODULE:ATTRIBUTE.") from e
        raise ReplayError(
            f"GB replay could not import dependency {e.name!r} while loading {module_name!r}. "
            "Install the GB evaluation dependencies in the active environment.") from e
    factory = getattr(module, attr, None)
    if not callable(factory):
        raise ReplayError(f"GB replay factory {factory_spec!r} is missing or not callable")
    return factory, module


def _call_factory(factory, model_dir):
    """Call the documented ``load_predictor(model_dir=None)`` API, with a safe legacy fallback."""
    try:
        params = inspect.signature(factory).parameters
    except (TypeError, ValueError):
        # C-extension/wrapped callables: use the documented keyword rather than masking any error.
        return factory(model_dir=model_dir)
    if "model_dir" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD
                                    for p in params.values()):
        return factory(model_dir=model_dir)
    positional = [p for p in params.values()
                  if p.kind in (inspect.Parameter.POSITIONAL_ONLY,
                                inspect.Parameter.POSITIONAL_OR_KEYWORD)]
    if positional:
        return factory(model_dir)
    if model_dir is None:
        return factory()
    raise ReplayError("GB replay factory does not accept model_dir; implement "
                      "load_predictor(model_dir=None) or use a compatible wrapper")


def _predictor_metadata(predictor, module):
    """Optional model metadata is helpful but must never be required for inference."""
    for owner in (predictor, module):
        for attr in ("provenance", "metadata"):
            value = getattr(owner, attr, None)
            if callable(value):
                try:
                    value = value()
                except TypeError:
                    continue
            if value is not None:
                return _json_safe(value)
    return None


def load_gb_predictor(factory_spec=DEFAULT_GB_FACTORY, model_dir=DEFAULT_GB_MODEL_DIR):
    """Lazily construct the non-GGUF predictor used by ``--replay gb``.

    The normal score/LLM paths never call this function, so a checkout made before ``gb_baseline.py``
    exists still imports and runs normally.  The primary API is intentionally narrow; the factory's
    return object must expose ``predict_window(content, proto)``.
    """
    factory, module = _load_factory(factory_spec)
    model_dir = Path(model_dir) if model_dir is not None else None
    try:
        predictor = _call_factory(factory, model_dir)
    except ReplayError:
        raise
    except Exception as e:
        raise ReplayError(
            f"GB predictor initialization failed for {factory_spec!r} at {model_dir}: "
            f"{type(e).__name__}: {e}") from e
    if predictor is None:
        raise ReplayError(f"GB replay factory {factory_spec!r} returned None")
    if not (callable(getattr(predictor, "predict_window", None)) or
            callable(getattr(predictor, "predict_one", None)) or callable(predictor) or
            callable(getattr(predictor, "predict", None))):
        raise ReplayError("GB predictor must expose predict_window(content, proto) "
                          "(or a documented compatible prediction method)")
    provenance = {
        "kind": "non_gguf_predictor",
        "factory": factory_spec,
        "module": module.__name__,
        "predictor_type": f"{type(predictor).__module__}.{type(predictor).__qualname__}",
        "algorithm": _json_safe(getattr(predictor, "algorithm", None)),
        "model_artifact": _path_fingerprint(model_dir) if model_dir is not None else None,
        "predictor_metadata": _predictor_metadata(predictor, module),
    }
    return predictor, provenance


def _unpack_prediction(result, wall_ms):
    """Accept the canonical ``(label, elapsed_ms)`` result plus narrow compatibility forms."""
    label, elapsed_ms = result, None
    if isinstance(result, dict):
        label = result.get("label", result.get("pred"))
        elapsed_ms = result.get("ms", result.get("elapsed_ms"))
    elif isinstance(result, (tuple, list)):
        if not result:
            raise ReplayError("GB predictor returned an empty prediction")
        label = result[0]
        if len(result) > 1:
            elapsed_ms = result[1]
    if not isinstance(label, str) or not label.strip():
        raise ReplayError(f"GB predictor returned a non-string label: {label!r}")
    if elapsed_ms is None:
        elapsed_ms = wall_ms
    if not isinstance(elapsed_ms, (int, float)) or elapsed_ms < 0:
        raise ReplayError(f"GB predictor returned invalid elapsed_ms: {elapsed_ms!r}")
    return label.strip(), float(elapsed_ms)


def _predict_window(predictor, content, proto):
    """Call a predictor without giving it capture metadata or hidden raw-packet fields.

    ``predict_window`` is the supported GB interface.  The remaining paths preserve compatibility for
    small wrappers, but deliberately pass only ``(content, proto)`` so a raw sklearn estimator cannot
    accidentally bypass the parity-safe extractor.
    """
    if callable(getattr(predictor, "predict_window", None)):
        call = predictor.predict_window
    elif callable(getattr(predictor, "predict_one", None)):
        call = predictor.predict_one
    elif callable(predictor):
        call = predictor
    elif callable(getattr(predictor, "predict", None)):
        call = predictor.predict
    else:  # guarded in load_gb_predictor; retained for direct callers in tests/scripts.
        raise ReplayError("GB predictor has no supported prediction method")
    started = time.perf_counter()
    try:
        result = call(content, proto)
    except ReplayError:
        raise
    except Exception as e:
        raise ReplayError(f"GB prediction failed for routed {proto!r} window: {type(e).__name__}: {e}") from e
    return _unpack_prediction(result, (time.perf_counter() - started) * 1000.0)


def replay_gb(rows, predictor):
    """Replay normalized rows through an already-loaded predictor (load time is excluded from latency)."""
    for row in rows:
        label, elapsed_ms = _predict_window(predictor, row["content"], row["proto"])
        row["pred"] = label
        row["ms"] = elapsed_ms
    return rows


def _replay_gguf(rows, arm):
    """Re-run each captured window through a GGUF arm (the existing eval serving behavior)."""
    import eval as E  # imported lazily — only this mode needs docker/serving
    if arm not in E.ARMS:
        raise ReplayError(f"unknown GGUF replay arm {arm!r}; use one of {', '.join(sorted(E.ARMS))}, or gb")
    rel = E.ARMS[arm]
    if not (E.ROOT / rel).exists():
        raise ReplayError(f"GGUF missing for arm {arm}: {rel}")
    opts = E.ARM_OPTS.get(arm, {})
    print(f"[replay] serving {arm} ({rel}) {opts or ''}", flush=True)
    if not E.docker_up(rel, **opts):
        raise ReplayError("replay server not healthy")
    try:
        E.infer("warmup")
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=opts.get("parallel", E.CONC)) as ex:
            futs = {ex.submit(E.infer, rows[i]["content"]): i for i in range(len(rows))}
            for f in concurrent.futures.as_completed(futs):
                i = futs[f]
                raw, ms, _ = f.result()    # infer() now returns (content, ms, server_timings)
                rows[i]["pred"] = parse_label(raw, rows[i]["proto"])
                rows[i]["ms"] = ms
    finally:
        E.docker_down()
    return rows


def replay_with_provenance(rows, arm, *, gb_factory=DEFAULT_GB_FACTORY,
                           gb_model_dir=DEFAULT_GB_MODEL_DIR, predictor=None,
                           predictor_provenance=None):
    """Replay a row set and return ``(rows, provenance)``.

    Supplying ``predictor`` lets an aggregate replay load GB once and reuse it across independent
    capture runs.  GGUF behavior remains one server lifecycle per invocation, as before.
    """
    if arm.casefold() == "gb":
        if predictor is None:
            predictor, predictor_provenance = load_gb_predictor(gb_factory, gb_model_dir)
        replay_gb(rows, predictor)
        provenance = dict(predictor_provenance or {})
        provenance.setdefault("kind", "non_gguf_predictor")
        provenance["replay_arm"] = "gb"
        return rows, provenance
    rows = _replay_gguf(rows, arm)
    return rows, {"kind": "gguf", "replay_arm": arm, "gguf_path": str(arm)}


def replay(rows, arm):
    """Backward-compatible replay entry point: return rows only, as older callers expect."""
    return replay_with_provenance(rows, arm)[0]


def normalized_replay_row(row):
    """The durable row schema scored by metrics and consumed by aggregate replay artifacts."""
    keys = ("proto", "content", "gt", "pred", "ms", "n_packets", "intensity", "heuristic",
            "source_capture", "source_capture_sha256", "source_line", "source_idx")
    return {key: _json_safe(row.get(key)) for key in keys if key in row}


def capture_provenance(rows):
    """Summarize the immutable source captures represented by a set of normalized rows."""
    captures = {}
    for row in rows:
        path = row.get("source_capture")
        if not path:
            continue
        ent = captures.setdefault(path, {
            "path": path,
            "sha256": row.get("source_capture_sha256"),
            "rows": 0,
            "source_lines": [],
        })
        ent["rows"] += 1
        if row.get("source_line") is not None:
            ent["source_lines"].append(row["source_line"])
    out = []
    for _, ent in sorted(captures.items()):
        lines = ent.pop("source_lines")
        if lines:
            ent["source_line_range"] = [min(lines), max(lines)]
        out.append(ent)
    return out


def _assert_replay_destinations_safe(rows, *destinations):
    sources = {Path(r["source_capture"]).resolve() for r in rows if r.get("source_capture")}
    for destination in destinations:
        if destination is None:
            continue
        if Path(destination).resolve() in sources:
            raise ReplayError(f"refusing to overwrite source capture with replay artifact: {destination}")


def write_replay_artifacts(rows, rows_out, provenance, *, provenance_out=None):
    """Write normalized replay rows plus a sidecar manifest, never modifying source captures."""
    rows_out = Path(rows_out)
    provenance_out = (Path(provenance_out) if provenance_out else
                      rows_out.with_suffix(".provenance.json"))
    _assert_replay_destinations_safe(rows, rows_out, provenance_out)
    normalized = [normalized_replay_row(row) for row in rows]
    _atomic_write(rows_out, "".join(json.dumps(row, sort_keys=True) + "\n" for row in normalized))
    manifest = dict(provenance or {})
    manifest.update({
        "schema_version": REPLAY_ROW_SCHEMA,
        "created_at_utc": DT.datetime.now(DT.timezone.utc).replace(microsecond=0).isoformat(),
        "captures": capture_provenance(rows),
        "normalized_rows": {
            "path": str(rows_out.resolve()),
            "sha256": _sha256_file(rows_out),
            "rows": len(normalized),
        },
    })
    _atomic_write(provenance_out, json.dumps(_json_safe(manifest), indent=2, sort_keys=True) + "\n")
    return {"rows_path": str(rows_out.resolve()), "rows_sha256": _sha256_file(rows_out),
            "provenance_path": str(provenance_out.resolve()), "rows": len(normalized)}


def intensity_breakdown(rows):
    """CoAP-Amplification recall stratified by the capture's intensity bucket (stealth/low/mid/flood).
    Scoped to CoAP-amp only — the intensity bucket is an attack-packet-rate tag most meaningful for the
    amplification flood; MQTT attacks use the same field but aren't broken out here."""
    buckets = {}
    for r in rows:
        if r["gt"] != "CoAP Amplification" or not r.get("intensity"):
            continue
        b = buckets.setdefault(r["intensity"], {"hit": 0, "n": 0})
        b["n"] += 1
        b["hit"] += r["pred"] == "CoAP Amplification"
    return {k: {"recall": round(v["hit"] / v["n"], 3), "n": v["n"]}
            for k, v in sorted(buckets.items()) if v["n"]}


def live_traffic():
    """Mode B: assemble traffic metrics from the running dashboard's stats endpoints."""
    s = _get(f"{DASH}/api/stats")
    c = _get(f"{DASH}/api/classifications/stats")
    return {
        "packets_per_second": round(s["packets_per_second"], 1),
        "total_packets": s["total_packets"],
        "benign_packets": s["benign_count"],
        "attack_packets": s["attack_count"],
        "dropped_packets": s["dropped_count"],
        "total_windows": c["total_windows"],
        "avg_latency_ms": round(c["avg_latency_ms"], 1),
        "agreement_rate_pct": round(c["agreement_rate"], 1),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture", nargs="?", help="capture jsonl from run_scenario.sh (Mode A)")
    ap.add_argument("--live", action="store_true", help="Mode B: pull live traffic metrics only")
    ap.add_argument("--replay", metavar="ARM", help="re-score captured windows through a GGUF arm or 'gb'")
    ap.add_argument("--gb-factory", default=DEFAULT_GB_FACTORY, metavar="MODULE:ATTRIBUTE",
                    help="lazy GB predictor factory (default: %(default)s)")
    ap.add_argument("--gb-model-dir", default=DEFAULT_GB_MODEL_DIR, metavar="PATH",
                    help=f"GB bundle directory (default: {DEFAULT_GB_MODEL_DIR})")
    ap.add_argument("--model-key", default=None,
                    help="model identifier stored in replay provenance (defaults to --replay)")
    ap.add_argument("--replay-rows-out", "--replay-out", dest="replay_rows_out", metavar="PATH",
                    help="write normalized replay rows here; source capture is never modified")
    ap.add_argument("--replay-provenance-out", metavar="PATH",
                    help="sidecar manifest path (defaults beside --replay-rows-out)")
    ap.add_argument("--label", default=None, help="report label (defaults to the capture filename)")
    ap.add_argument("--json", metavar="PATH", help="also write the structured report dict here")
    args = ap.parse_args()

    if (args.replay_rows_out or args.replay_provenance_out) and not args.replay:
        ap.error("--replay-rows-out/--replay-provenance-out require --replay")
    if args.replay_provenance_out and not args.replay_rows_out:
        ap.error("--replay-provenance-out requires --replay-rows-out")

    if args.live and not args.capture:
        traffic = live_traffic()
        print("## live traffic (running stack)\n  " +
              " | ".join(f"{k}={v}" for k, v in traffic.items()))
        if args.json:
            Path(args.json).write_text(json.dumps({"traffic": traffic}, indent=2))
        return

    if not args.capture:
        ap.error("provide a capture jsonl, or --live for traffic-only")

    try:
        rows = load_capture(args.capture, require_pred=not args.replay)
    except (OSError, ReplayError) as e:
        ap.error(str(e))
    label = args.label or Path(args.capture).stem
    replay_provenance, replay_artifacts = None, None
    if args.replay:
        try:
            rows, replay_provenance = replay_with_provenance(
                rows, args.replay, gb_factory=args.gb_factory, gb_model_dir=args.gb_model_dir)
            replay_provenance = dict(replay_provenance)
            replay_provenance["model_key"] = args.model_key or args.replay
            replay_provenance["mode"] = "frozen_window_replay"
            if args.replay_rows_out:
                replay_artifacts = write_replay_artifacts(
                    rows, args.replay_rows_out, replay_provenance,
                    provenance_out=args.replay_provenance_out)
        except (OSError, ReplayError) as e:
            ap.error(str(e))
        label = f"{label} (replay:{args.replay})"

    m = M.classification_metrics(rows)
    clean = M.clean_subset_metrics(rows)
    lat = M.latency_stats(rows)          # present only after --replay
    traffic = M.intensity_proxy(rows)
    if args.live:
        try:
            traffic = {**(traffic or {}), **live_traffic()}
        except Exception as e:
            print(f"[--live] could not fetch live traffic metrics: {e}")
    gates = M.check_gates(m, clean)
    block, js = M.render_report(label, m, clean, lat, traffic=traffic, gates=gates)
    js["amp_intensity_breakdown"] = intensity_breakdown(rows)
    if replay_provenance:
        js["replay"] = replay_provenance
        js["replay_artifacts"] = replay_artifacts
    print(block)
    ib = js["amp_intensity_breakdown"]
    if ib:
        print("  CoAP-amp recall by intensity: " +
              " | ".join(f"{k}={v['recall']*100:.0f}%(n={v['n']})" for k, v in ib.items()))
    if args.json:
        Path(args.json).write_text(json.dumps(js, indent=2))
        print(f"\nwrote {args.json}")


if __name__ == "__main__":
    main()
