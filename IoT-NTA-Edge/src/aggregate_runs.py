"""Aggregate N independent live runs of a scenario into paper-grade numbers.

For each class (and CoAP-amp intensity bucket) reports:
  - POOLED recall over all runs' windows, with a Wilson 95% CI on the pooled denominator
  - BETWEEN-RUN mean ± SD of the per-run recalls — exposes pipeline variance (sim RNG + windowing
    + batching) distinct from the within-sample binomial uncertainty. If between-run SD >> the
    binomial SD, the pipeline (not sampling) is the noise source, and the paper should say so.

It also writes an exact-row-backed CoAP Amplification-vs-Benign binary confusion (TP/FP/TN/FN,
precision/recall/F1/MCC) and an ordered raw-capture SHA-256 sequence.  The latter is the strict
cross-model comparability key consumed by ``export_tables --require-capture-alignment``.

Scores each run via score_live.load_capture (Mode A: pred = the deployed model's live prediction),
so this measures the as-deployed system end-to-end. Reuses metrics for the counting.  ``--replay gb``
instead loads the parity-safe serialized GB predictor once, replays each immutable capture, and writes
separate normalized rows + provenance before aggregating.  It never edits the captures.

Usage: python src/aggregate_runs.py coap_chaos            # globs /tmp/eval/coap_chaos_run*.jsonl
       python src/aggregate_runs.py mqtt_dos run1.jsonl run2.jsonl ...
       python src/aggregate_runs.py coap_chaos --replay gb --model-key gb \\
           --capture-glob '/durable/captures/coap_chaos_run*.jsonl'
Output: results/aggregate_<scenario>.json (legacy) or results/aggregate_<scenario>_<model-key>.json.
"""
import argparse
import glob
import hashlib
import json
import math
import re
import statistics
import sys
from collections.abc import Mapping
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import stats as ST  # noqa: E402
import score_live as SL  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "results"
CLASSES = ["Benign", "CoAP Amplification", "MQTT DoS", "MQTT Malformed Data", "TCP Scan", "Telnet Brute Force"]
MIN_N = 10   # per-bucket guard: below this, report the count but flag the CI as unreliable
MODEL_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*$")
SHA256_RE = re.compile(r"[0-9a-f]{64}$")
COAP_BINARY_POSITIVE = "CoAP Amplification"
COAP_BINARY_NEGATIVE = "Benign"

# Backward-compatible import surface for ad-hoc scripts that used aggregate_runs.load_capture.
load_capture = SL.load_capture


class CaptureAlignmentError(ValueError):
    """A live-result comparison would mix different immutable capture sequences."""


def _sha256_sequence(values):
    """Hash an ordered sequence without making concatenation ambiguous."""
    digest = hashlib.sha256()
    for value in values:
        digest.update(str(value).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def _row_fingerprint(rows):
    """Stable fingerprint of the exact scored rows behind an aggregate metric.

    The fingerprint deliberately includes the capture hash and source line when available, rather
    than a pathname.  A moved capture therefore remains the same immutable input, while a changed
    capture or prediction sequence cannot silently retain the same metric provenance.
    """
    digest = hashlib.sha256()
    for run_index, row_index, row in rows:
        identity = {
            "run_index": run_index,
            "row_index": row_index,
            "source_capture_sha256": row.get("source_capture_sha256"),
            "source_line": row.get("source_line"),
            "proto": row.get("proto"),
            "gt": row.get("gt"),
            "pred": row.get("pred"),
        }
        digest.update(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def build_capture_alignment(files, per_run_rows, *, capture_sha256s=None):
    """Create an auditable, ordered immutable-capture identity for one scenario.

    ``files`` is deliberately an ordered run list: aggregate comparisons are valid only when every
    arm scores the same capture at the same run index.  The sequence is kept alongside the existing
    human-readable ``capture_provenance`` manifest because that manifest is path-sorted and cannot
    establish run order on its own.
    """
    if len(files) != len(per_run_rows):
        raise CaptureAlignmentError(
            f"capture/run mismatch: {len(files)} source files but {len(per_run_rows)} row groups")
    if capture_sha256s is not None and len(capture_sha256s) != len(files):
        raise CaptureAlignmentError(
            f"capture hash/run mismatch: {len(capture_sha256s)} hashes but {len(files)} source files")

    captures = []
    for run_index, (source, rows) in enumerate(zip(files, per_run_rows), start=1):
        path = str(Path(source).resolve())
        expected_sha = (capture_sha256s[run_index - 1] if capture_sha256s is not None
                        else SL._sha256_file(path))
        if not isinstance(expected_sha, str) or not SHA256_RE.fullmatch(expected_sha):
            raise CaptureAlignmentError(f"invalid SHA-256 for capture run {run_index}: {path}")

        # ``load_capture`` records the raw input hash on every retained row.  Verify it against the
        # hash captured at aggregate start so a concurrently changed source cannot be mixed in.
        observed_hashes = {r.get("source_capture_sha256") for r in rows
                           if r.get("source_capture_sha256") is not None}
        observed_paths = {str(Path(r["source_capture"]).resolve()) for r in rows
                          if r.get("source_capture")}
        if observed_hashes and observed_hashes != {expected_sha}:
            raise CaptureAlignmentError(
                f"capture changed while loading run {run_index}: {path} "
                f"(expected {expected_sha}, observed {sorted(observed_hashes)})")
        if observed_paths and observed_paths != {path}:
            raise CaptureAlignmentError(
                f"row provenance does not match capture run {run_index}: expected {path}, "
                f"observed {sorted(observed_paths)}")
        captures.append({"run_index": run_index, "path": path,
                         "sha256": expected_sha, "rows_scored": len(rows)})

    sequence = [entry["sha256"] for entry in captures]
    return {
        "algorithm": "sha256",
        "ordered_capture_sha256": sequence,
        "sequence_sha256": _sha256_sequence(sequence),
        "runs": len(captures),
        "captures": captures,
    }


def capture_sha256_sequence(aggregate):
    """Read and integrity-check the ordered capture sequence stored in an aggregate artifact.

    This is intentionally fail-closed: the legacy path-sorted ``capture_provenance`` list is not a
    sufficient substitute because it cannot prove that two model arms used the same run ordering.
    Regenerate a legacy aggregate from immutable captures before requesting strict alignment.
    """
    if not isinstance(aggregate, Mapping):
        raise CaptureAlignmentError("aggregate artifact must be a mapping")
    alignment = aggregate.get("capture_alignment")
    if not isinstance(alignment, Mapping):
        raise CaptureAlignmentError(
            "aggregate lacks capture_alignment; regenerate it from immutable source captures "
            "before requesting a strict cross-model comparison")
    sequence = alignment.get("ordered_capture_sha256")
    if not isinstance(sequence, list) or not sequence:
        raise CaptureAlignmentError("aggregate capture_alignment has no ordered SHA-256 sequence")
    if any(not isinstance(value, str) or not SHA256_RE.fullmatch(value) for value in sequence):
        raise CaptureAlignmentError("aggregate capture_alignment contains an invalid SHA-256 value")
    if alignment.get("runs") != len(sequence):
        raise CaptureAlignmentError(
            "aggregate capture_alignment run count does not match its ordered SHA-256 sequence")
    expected_digest = _sha256_sequence(sequence)
    if alignment.get("sequence_sha256") != expected_digest:
        raise CaptureAlignmentError(
            "aggregate capture_alignment sequence SHA-256 does not match its ordered capture hashes")
    captures = alignment.get("captures")
    if not isinstance(captures, list) or [entry.get("sha256") for entry in captures] != sequence:
        raise CaptureAlignmentError(
            "aggregate capture_alignment capture entries do not match its ordered SHA-256 sequence")
    return tuple(sequence)


def _load_aggregate_artifact(value):
    if isinstance(value, (str, Path)):
        try:
            return json.loads(Path(value).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CaptureAlignmentError(f"could not read aggregate artifact {value}: {exc}") from exc
    if isinstance(value, Mapping):
        return value
    raise CaptureAlignmentError("aggregate comparison input must be a mapping or JSON artifact path")


def validate_capture_alignment(scenario, aggregates):
    """Refuse a cross-model scenario comparison unless ordered capture hashes are identical.

    ``aggregates`` maps a human/model key to an in-memory aggregate dict or an aggregate JSON path.
    It is reusable by table/figure exporters and deliberately validates even one artifact, which
    catches corrupt or provenance-free inputs before a future second arm is added.
    """
    if not isinstance(aggregates, Mapping) or not aggregates:
        raise CaptureAlignmentError("provide at least one named aggregate artifact to validate")

    reference_name = reference_sequence = None
    for name, artifact in aggregates.items():
        aggregate = _load_aggregate_artifact(artifact)
        observed_scenario = aggregate.get("scenario")
        if observed_scenario != scenario:
            raise CaptureAlignmentError(
                f"aggregate {name!r} is for scenario {observed_scenario!r}, not {scenario!r}")
        sequence = capture_sha256_sequence(aggregate)
        if reference_sequence is None:
            reference_name, reference_sequence = name, sequence
            continue
        if sequence != reference_sequence:
            first_difference = next((i for i, pair in enumerate(zip(reference_sequence, sequence), start=1)
                                     if pair[0] != pair[1]), None)
            if first_difference is None:
                first_difference = min(len(reference_sequence), len(sequence)) + 1
            raise CaptureAlignmentError(
                f"cannot mix captures for scenario {scenario!r}: aggregate {name!r} has a different "
                f"ordered SHA-256 sequence from {reference_name!r} (first difference at run "
                f"{first_difference})")
    return {
        "scenario": scenario,
        "models": list(aggregates),
        "ordered_capture_sha256": list(reference_sequence),
        "sequence_sha256": _sha256_sequence(reference_sequence),
        "runs": len(reference_sequence),
    }


def recall_kn(rows, cls):
    sub = [r for r in rows if r["gt"] == cls]
    return (sum(r["pred"] == cls for r in sub), len(sub))


def _recall_fn(cls):
    def f(rows):
        k, n = recall_kn(rows, cls)
        return k / n if n else None
    return f


def pooled(per_run_rows, cls):
    """Pooled recall over all runs with TWO uncertainty channels:
      - within-sample Wilson CI on the pooled denominator (OPTIMISTIC — assumes iid windows, but 2s
        windows within a run/burst are correlated);
      - run-level (cluster) bootstrap CI — resamples whole runs, so it reflects the true independent
        unit and is the CI OF RECORD; plus between-run mean ± SAMPLE SD (runs are a sample, so /(N-1))."""
    k = n = 0
    per_run = []
    for rows in per_run_rows:
        rk, rn = recall_kn(rows, cls)
        k += rk
        n += rn
        if rn:
            per_run.append(rk / rn)
    if n == 0:
        return None
    lo, hi = ST.wilson(k, n)
    out = {"recall": round(k / n, 4), "k": k, "n": n,
           "ci95_wilson_iid": [round(lo, 4), round(hi, 4)],   # optimistic within-sample
           "runs_with_class": len(per_run), "reliable": n >= MIN_N}
    if len(per_run) >= 2:
        rlo, rhi = ST.bootstrap_ci_clustered(per_run_rows, _recall_fn(cls), B=2000, seed=1)
        out["ci95_run_bootstrap"] = [round(rlo, 4), round(rhi, 4)] if rlo is not None else None
        out["between_run_mean"] = round(statistics.mean(per_run), 4)
        out["between_run_sd"] = round(statistics.stdev(per_run), 4)   # sample SD (Bessel /(N-1))
        out["binomial_sd"] = round(math.sqrt((k / n) * (1 - k / n) / n), 4)
    return out


def benign_far(per_run_rows):
    """Pooled benign-CoAP false-alarm count/rate + CI (rule-of-three upper bound when 0)."""
    k = n = 0
    for rows in per_run_rows:
        ben = [r for r in rows if r["proto"] == "coap" and r["gt"] == "Benign"]
        k += sum(r["pred"] != "Benign" for r in ben)
        n += len(ben)
    if n == 0:
        return None
    ci = [0.0, round(ST.rule_of_three(n), 4)] if k == 0 else [round(x, 4) for x in ST.wilson(k, n)]
    return {"fp_count": k, "n": n, "far": round(k / n, 4), "ci95": ci}


def _ratio(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None


def _binary_mcc(tp, fp, tn, fn):
    denominator = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return round((tp * tn - fp * fn) / denominator, 4) if denominator else None


def coap_binary_metrics(per_run_rows, *, capture_alignment=None, replay_artifacts=None):
    """Exact binary CoAP-amplification metrics, with row-level artifact provenance.

    The scope intentionally contains only CoAP rows whose ground truth is one of the two reported
    detection classes.  Prediction is mapped to positive *only* for the exact ``CoAP Amplification``
    label; an ``Other``/off-vocabulary prediction is conservatively negative for this class-specific
    metric.  This is distinct from ``benign_far`` above, whose contractual scope treats *any*
    non-Benign prediction as a benign false alarm.
    """
    scored, excluded_other = [], 0
    for run_index, rows in enumerate(per_run_rows, start=1):
        for row_index, row in enumerate(rows, start=1):
            if row.get("proto") != "coap":
                continue
            if row.get("gt") not in (COAP_BINARY_NEGATIVE, COAP_BINARY_POSITIVE):
                excluded_other += 1
                continue
            scored.append((run_index, row_index, row))

    if not scored:
        return None
    tp = fp = tn = fn = 0
    for _, _, row in scored:
        actual_positive = row["gt"] == COAP_BINARY_POSITIVE
        predicted_positive = row.get("pred") == COAP_BINARY_POSITIVE
        if actual_positive and predicted_positive:
            tp += 1
        elif actual_positive:
            fn += 1
        elif predicted_positive:
            fp += 1
        else:
            tn += 1

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = (round(2 * precision * recall / (precision + recall), 4)
          if precision is not None and recall is not None and precision + recall else 0.0)
    artifact = {
        "kind": "exact_coap_classification_rows",
        "row_count": len(scored),
        "row_fingerprint_sha256": _row_fingerprint(scored),
    }
    if capture_alignment:
        artifact["capture_sequence_sha256"] = capture_alignment.get("sequence_sha256")
    if replay_artifacts:
        artifact["normalized_replay_artifacts"] = [
            {"path": entry.get("rows_path"), "sha256": entry.get("rows_sha256"),
             "rows": entry.get("rows")}
            for entry in replay_artifacts
        ]
    else:
        artifact["prediction_source"] = "immutable_source_capture"

    return {
        "positive_label": COAP_BINARY_POSITIVE,
        "negative_label": COAP_BINARY_NEGATIVE,
        "prediction_positive_rule": f"pred == {COAP_BINARY_POSITIVE!r}",
        "scope": "proto == 'coap' and gt in {'Benign', 'CoAP Amplification'}",
        "n": len(scored),
        "excluded_other_coap_rows": excluded_other,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "mcc": _binary_mcc(tp, fp, tn, fn),
        "artifact": artifact,
    }


def by_intensity(per_run_rows):
    """CoAP-amp recall per intensity bucket, pooled across runs, with Wilson CI + min-n guard."""
    buckets = {}
    for rows in per_run_rows:
        for r in rows:
            if r["gt"] != "CoAP Amplification" or not r.get("intensity"):
                continue
            b = buckets.setdefault(r["intensity"], {"k": 0, "n": 0})
            b["n"] += 1
            b["k"] += r["pred"] == "CoAP Amplification"
    out = {}
    for name, b in sorted(buckets.items()):
        lo, hi = ST.wilson(b["k"], b["n"])
        out[name] = {"recall": round(b["k"] / b["n"], 4), "k": b["k"], "n": b["n"],
                     "ci95": [round(lo, 4), round(hi, 4)], "reliable": b["n"] >= MIN_N}
    return out


def coap_benign_composition(per_run_rows):
    """Disclose whether strict CoAP-benign FAR negatives contain attack-labelled packets.

    ``benign_far`` remains the predeclared strict metric: every routed CoAP row with majority
    ground truth ``Benign`` is a negative.  Raw live windows can straddle a phase boundary or a
    deliberately decoy-mixed stealth phase, however.  This diagnostic makes that composition
    visible without recoding a mixed window or shrinking the headline denominator.
    """
    out = {
        "scope": "proto == 'coap' and gt == 'Benign'",
        "headline_metric": "benign_far uses this complete strict scope",
        "headline_alert_rule": "pred != 'Benign'",
        "coap_amp_alert_rule": "pred == 'CoAP Amplification'",
        "n": 0,
        "strict_fp_count": 0,
        "strict_coap_amp_fp_count": 0,
        "pure_benign_n": 0,
        "pure_benign_fp_count": 0,
        "pure_benign_coap_amp_fp_count": 0,
        "mixed_with_amp_n": 0,
        "mixed_with_amp_fp_count": 0,
        "mixed_with_amp_coap_amp_fp_count": 0,
        "composition_unavailable_n": 0,
    }
    for rows in per_run_rows:
        for row in rows:
            if row.get("proto") != "coap" or row.get("gt") != COAP_BINARY_NEGATIVE:
                continue
            out["n"] += 1
            is_alert = row.get("pred") != COAP_BINARY_NEGATIVE
            is_coap_amp_alert = row.get("pred") == COAP_BINARY_POSITIVE
            out["strict_fp_count"] += int(is_alert)
            out["strict_coap_amp_fp_count"] += int(is_coap_amp_alert)
            counts = row.get("label_counts")
            if not isinstance(counts, Mapping):
                out["composition_unavailable_n"] += 1
                continue
            try:
                attack_packets = int(counts.get(COAP_BINARY_POSITIVE, 0) or 0)
            except (TypeError, ValueError):
                out["composition_unavailable_n"] += 1
                continue
            if attack_packets > 0:
                out["mixed_with_amp_n"] += 1
                out["mixed_with_amp_fp_count"] += int(is_alert)
                out["mixed_with_amp_coap_amp_fp_count"] += int(is_coap_amp_alert)
            else:
                out["pure_benign_n"] += 1
                out["pure_benign_fp_count"] += int(is_alert)
                out["pure_benign_coap_amp_fp_count"] += int(is_coap_amp_alert)
    return out


def _model_key(value):
    if value is None:
        return None
    if not MODEL_KEY_RE.fullmatch(value):
        raise ValueError("model key must use only letters, digits, '.', '_' or '-' and cannot start with punctuation")
    return value


def resolve_capture_files(scenario, files=None, capture_glob=None):
    """Resolve explicit files or exactly one capture glob, preserving deterministic run order."""
    files = list(files or [])
    if files and capture_glob:
        raise ValueError("pass explicit run files or --capture-glob, not both")
    pattern = capture_glob or f"/tmp/eval/{scenario}_run*.jsonl"
    resolved = files or sorted(glob.glob(pattern))
    if not resolved:
        raise ValueError(f"no capture files for scenario {scenario!r} (looked for {pattern!r})")
    return [str(Path(f).resolve()) for f in resolved]


def aggregate_output_path(scenario, model_key=None, output=None):
    """Default to the legacy filename unless a model key makes the comparison arm explicit."""
    if output:
        return Path(output)
    suffix = f"_{model_key}" if model_key else ""
    return OUT / f"aggregate_{scenario}{suffix}.json"


def _capture_manifest(per_run_rows):
    """Flatten per-run capture provenance while retaining one immutable identity per input file."""
    by_path = {}
    for rows in per_run_rows:
        for entry in SL.capture_provenance(rows):
            previous = by_path.get(entry["path"])
            if previous is None:
                by_path[entry["path"]] = entry
            else:
                previous["rows"] += entry["rows"]
                lo, hi = entry.get("source_line_range", [None, None])
                if lo is not None:
                    old_lo, old_hi = previous.get("source_line_range", [lo, hi])
                    previous["source_line_range"] = [min(old_lo, lo), max(old_hi, hi)]
    return [by_path[k] for k in sorted(by_path)]


def aggregate_capture_files(scenario, files, *, model_key=None, replay_arm=None,
                            gb_factory=SL.DEFAULT_GB_FACTORY,
                            gb_model_dir=SL.DEFAULT_GB_MODEL_DIR, replay_dir=None):
    """Load/replay independent capture runs and return an aggregate dict.

    In GB mode the predictor is initialized once outside the per-run loop, so per-window ``ms`` measures
    extraction+prediction rather than artifact load.  Every replay gets its own sidecar in ``replay_dir``;
    raw capture jsonl files remain read-only inputs.
    """
    model_key = _model_key(model_key)
    if replay_arm and not model_key:
        raise ValueError("--replay requires --model-key so aggregate outputs cannot overwrite another arm")
    if replay_dir is not None and not replay_arm:
        raise ValueError("--replay-dir requires --replay")

    files = [str(Path(f).resolve()) for f in files]
    # Hash each raw input before it is loaded.  The later row-provenance check in
    # ``build_capture_alignment`` catches a source modified during aggregation.
    capture_sha256s = [SL._sha256_file(source) for source in files]
    predictor = predictor_provenance = None
    if replay_arm and replay_arm.casefold() == "gb":
        # Deliberately lazy: normal live aggregation does not import gb_baseline or scikit-learn.
        predictor, predictor_provenance = SL.load_gb_predictor(gb_factory, gb_model_dir)

    replay_dir = (Path(replay_dir) if replay_dir else OUT / "replays" / model_key / scenario) if replay_arm else None
    per_run_rows, replay_artifacts, replay_provenance = [], [], None
    for run_index, source in enumerate(files, start=1):
        rows = load_capture(source, require_pred=not replay_arm)
        if replay_arm:
            if replay_arm.casefold() == "gb":
                rows, run_provenance = SL.replay_with_provenance(
                    rows, replay_arm, gb_factory=gb_factory, gb_model_dir=gb_model_dir,
                    predictor=predictor, predictor_provenance=predictor_provenance)
            else:
                rows, run_provenance = SL.replay_with_provenance(
                    rows, replay_arm, gb_factory=gb_factory, gb_model_dir=gb_model_dir)
            run_provenance = dict(run_provenance)
            run_provenance.update({"model_key": model_key, "scenario": scenario,
                                   "mode": "frozen_window_replay"})
            source_name = Path(source).stem
            rows_path = replay_dir / f"{run_index:03d}_{source_name}__{model_key}.jsonl"
            artifact = SL.write_replay_artifacts(rows, rows_path, run_provenance)
            artifact["source_capture"] = source
            replay_artifacts.append(artifact)
            replay_provenance = run_provenance
        per_run_rows.append(rows)

    capture_alignment = build_capture_alignment(
        files, per_run_rows, capture_sha256s=capture_sha256s)
    counts = [len(r) for r in per_run_rows]

    # GT-noise floor: windows where the capture's majority GT (meta.label) disagrees with the live
    # gateway heuristic_label (meta.heuristic). The labeling pipeline's own self-inconsistency bounds
    # how precisely live recall can be measured (A6).
    gt_noise = []
    for rows in per_run_rows:
        labeled = [r for r in rows if r.get("heuristic")]
        mism = sum(1 for r in labeled if r["gt"] != r["heuristic"])
        gt_noise.append({
            "available": bool(labeled),
            "mismatch": mism if labeled else None,
            "labeled": len(labeled),
            "unlabeled_rows": len(rows) - len(labeled),
        })

    agg = {"schema_version": "iot-nta-edge.live-aggregate/v3",
           "scenario": scenario, "model_key": model_key,
           "mode": "frozen_window_replay" if replay_arm else "deployed_capture_predictions",
           "runs": len(files), "files": files,
           "windows_per_run": counts,
           "per_class": {c: pooled(per_run_rows, c) for c in CLASSES},
           "benign_far": benign_far(per_run_rows),
           "coap_binary": coap_binary_metrics(
               per_run_rows, capture_alignment=capture_alignment,
               replay_artifacts=replay_artifacts),
           "coap_benign_composition": coap_benign_composition(per_run_rows),
           "coap_amp_by_intensity": by_intensity(per_run_rows),
           "gt_noise_per_run": gt_noise,
           "capture_provenance": _capture_manifest(per_run_rows),
           "capture_alignment": capture_alignment}
    if replay_arm:
        agg["replay"] = replay_provenance
        agg["replay_artifacts"] = replay_artifacts
    # drop classes absent from this scenario
    agg["per_class"] = {c: v for c, v in agg["per_class"].items() if v}
    return agg


def _write_aggregate(path, aggregate):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # score_live's atomic helper keeps a partially-written aggregate from masquerading as a result.
    SL._atomic_write(path, json.dumps(aggregate, indent=2, sort_keys=True) + "\n")


def _print_aggregate(agg, output_path):
    scenario = agg["scenario"]
    counts = agg["windows_per_run"]
    print(f"[aggregate] {scenario}: {agg['runs']} runs, windows/run={counts} (total {sum(counts)})")

    for c, v in agg["per_class"].items():
        boot = (f" | run-bootstrap [{v['ci95_run_bootstrap'][0]}, {v['ci95_run_bootstrap'][1]}]"
                if v.get("ci95_run_bootstrap") else "")
        extra = (f" | between-run {v['between_run_mean']}±{v['between_run_sd']} "
                 f"(binom sd {v['binomial_sd']})") if "between_run_sd" in v else ""
        flag = "" if v["reliable"] else "  [LOW-N]"
        print(f"  {c}: recall={v['recall']} wilson[{v['ci95_wilson_iid'][0]}, {v['ci95_wilson_iid'][1]}]"
              f"{boot} (k={v['k']}/n={v['n']}){extra}{flag}")
    gt_noise = agg["gt_noise_per_run"]
    labeled = sum(g.get("labeled", 0) for g in gt_noise)
    if labeled:
        tot_mis = sum(g.get("mismatch") or 0 for g in gt_noise)
        print(f"  GT-noise (label vs heuristic): {tot_mis}/{labeled} mismatches across "
              f"{agg['runs']} runs (~{tot_mis/max(agg['runs'], 1):.1f}/run)")
    else:
        print("  GT-noise (label vs heuristic): unavailable (raw captures contain no heuristic labels)")
    if agg["benign_far"]:
        f = agg["benign_far"]
        print(f"  benign-CoAP FAR={f['far']} (FP {f['fp_count']}/{f['n']}) CI{f['ci95']}")
        composition = agg.get("coap_benign_composition") or {}
        if composition.get("n"):
            print("  CoAP benign composition (diagnostic; strict FAR unchanged): "
                  f"pure={composition.get('pure_benign_n', 0)} "
                  f"(FP {composition.get('pure_benign_fp_count', 0)}), "
                  f"mixed-with-amp={composition.get('mixed_with_amp_n', 0)} "
                  f"(FP {composition.get('mixed_with_amp_fp_count', 0)}), "
                  f"unknown={composition.get('composition_unavailable_n', 0)}; "
                  f"CoAP-amp-only FP={composition.get('strict_coap_amp_fp_count', 0)}")
    if agg.get("coap_binary"):
        b = agg["coap_binary"]
        print("  CoAP binary (Amp vs Benign): "
              f"TP={b['tp']} FP={b['fp']} TN={b['tn']} FN={b['fn']} "
              f"P/R/F1/MCC={b['precision']}/{b['recall']}/{b['f1']}/{b['mcc']}")
    if agg["coap_amp_by_intensity"]:
        print("  amp by intensity: " + " | ".join(
            f"{k}={v['recall']} [{v['ci95'][0]},{v['ci95'][1]}](n={v['n']}){'' if v['reliable'] else '*'}"
            for k, v in agg["coap_amp_by_intensity"].items()))
    print(f"wrote {output_path}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scenario", help="scenario name used in the aggregate filename and default capture glob")
    ap.add_argument("files", nargs="*", help="explicit capture jsonl files (otherwise use --capture-glob/default)")
    ap.add_argument("--capture-glob", metavar="GLOB",
                    help="explicit source-capture glob; quote it so the shell does not expand it")
    ap.add_argument("--replay", metavar="ARM",
                    help="replay each frozen capture through a GGUF arm or 'gb'; requires --model-key")
    ap.add_argument("--model-key", metavar="KEY",
                    help="explicit output/comparison key, e.g. gb -> aggregate_<scenario>_gb.json")
    ap.add_argument("--output", metavar="PATH", help="override aggregate output path")
    ap.add_argument("--replay-dir", metavar="DIR",
                    help="where normalized replay rows/provenance are written (replay mode only)")
    ap.add_argument("--gb-factory", default=SL.DEFAULT_GB_FACTORY, metavar="MODULE:ATTRIBUTE",
                    help="lazy GB predictor factory (default: %(default)s)")
    ap.add_argument("--gb-model-dir", default=SL.DEFAULT_GB_MODEL_DIR, metavar="PATH",
                    help=f"GB bundle directory (default: {SL.DEFAULT_GB_MODEL_DIR})")
    args = ap.parse_args()

    try:
        key = _model_key(args.model_key)
        if args.replay and not key:
            ap.error("--replay requires --model-key (for example: --replay gb --model-key gb)")
        files = resolve_capture_files(args.scenario, args.files, args.capture_glob)
        agg = aggregate_capture_files(
            args.scenario, files, model_key=key, replay_arm=args.replay,
            gb_factory=args.gb_factory, gb_model_dir=args.gb_model_dir, replay_dir=args.replay_dir)
        output = aggregate_output_path(args.scenario, key, args.output)
        _write_aggregate(output, agg)
    except (OSError, SL.ReplayError, ValueError) as e:
        ap.error(str(e))
    _print_aggregate(agg, output)


if __name__ == "__main__":
    main()
