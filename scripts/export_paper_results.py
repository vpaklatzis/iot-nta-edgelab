#!/usr/bin/env python3
"""Validate and export the explicitly selected public results (standard library only).

Run from any directory; --check is read-only and verifies tables and manifest.
This checks published aggregate consistency, not absent raw captures or weights.
"""

import argparse
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import re
import sys

SCENARIOS = {
    "coap_chaos": "CoAP Amplification",
    "mqtt_dos": "MQTT DoS",
    "mqtt_malformed": "MQTT Malformed Data",
    "tcp_scan": "TCP Scan",
    "telnet_bf": "Telnet Brute Force",
}
ARMS = {"gb": "GB", "rf": "RF", "nb": "GaussianNB"}
LLMS = ("base", "v4", "v5", "e4b", "gemma4_31b", "qwen36_27b", "nemotron30b")
INTENSITIES = ("flood", "mid", "low", "stealth")
RESULTS = "IoT-NTA-Edge/results/"
OUT = "docs/results/"
REPORTS = (
    "IoT-NTA-Edge/CLASSICAL_ROBUST_V2_PER_CLASS_METRICS.md",
    "IoT-NTA-Edge/CLASSICAL_ROBUST_V2_GO_RESULTS.md",
    OUT + "README.md",
)


def aggregate_path(scenario, arm):
    suffix = "gb_robust_v2_dev_inloop" if arm == "gb" else f"{arm}_robust_v2_dev_on_gb_robust_v2_live"
    return RESULTS + f"aggregate_{scenario}_{suffix}.json"


SOURCE_PATHS = tuple(aggregate_path(s, a) for s in SCENARIOS for a in ARMS) + (
    RESULTS + "metrics_gb_robust_v2_dev.json",
    RESULTS + "perf_rf_robust_v2_dev.json",
    RESULTS + "perf_nb_robust_v2_dev.json",
) + tuple(RESULTS + f"perf_{model}.json" for model in LLMS) + (RESULTS + "system_resources.json",)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def number(value):
    return isinstance(value, (float, int)) and not isinstance(value, bool) and math.isfinite(value)


def ratio(metric, numerator="k", rate="recall", interval="ci95_wilson_iid"):
    k, n = metric[numerator], metric["n"]
    require(type(k) is int and type(n) is int and 0 <= k <= n and n > 0, "invalid count/support")
    require(number(metric[rate]) and abs(metric[rate] - k / n) <= 0.000051, "rate disagrees with counts")
    lo, hi = metric[interval]
    require(0 <= lo <= hi <= 1 and lo - 0.000051 <= k / n <= hi + 0.000051, "invalid interval")


def portable(value):
    if isinstance(value, dict):
        for item in value.values():
            portable(item)
    elif isinstance(value, list):
        for item in value:
            portable(item)
    elif isinstance(value, str):
        require(not re.search(r"/(?:home|Users)/", value), "workstation home path in source")


def validate_aggregate(data, scenario, arm):
    expected_key = Path(aggregate_path(scenario, arm)).stem.removeprefix(f"aggregate_{scenario}_")
    require(data["model_key"] == expected_key and data["scenario"] == scenario, "wrong aggregate identity")
    expected_mode = "deployed_capture_predictions" if arm == "gb" else "frozen_window_replay"
    require(data["mode"] == expected_mode, "wrong prediction measurement scope")
    alignment, windows = data["capture_alignment"], data["windows_per_run"]
    sequence, captures = alignment["ordered_capture_sha256"], alignment["captures"]
    require(alignment["algorithm"] == "sha256", "unsupported alignment algorithm")
    require(data["runs"] == alignment["runs"] == len(sequence) == len(windows) == len(captures) == 5,
            "inconsistent five-run alignment")
    require(all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in sequence), "invalid capture hash")
    digest = hashlib.sha256("".join(item + "\n" for item in sequence).encode("ascii")).hexdigest()
    require(digest == alignment["sequence_sha256"], "capture sequence digest mismatch")
    for index, capture in enumerate(captures):
        require(capture["run_index"] == index + 1 and capture["sha256"] == sequence[index]
                and capture["rows_scored"] == windows[index] and windows[index] > 0,
                "capture/window count mismatch")
    for metric in data["per_class"].values():
        ratio(metric)
    require(sum(item["n"] for item in data["per_class"].values()) == sum(windows), "class/window count mismatch")
    require(SCENARIOS[scenario] in data["per_class"], "missing attack class")
    if scenario == "coap_chaos":
        buckets = data["coap_amp_by_intensity"]
        require(set(buckets) == set(INTENSITIES) | {"benign"}, "unexpected CoAP intensity scope")
        for metric in buckets.values():
            ratio(metric, interval="ci95")
        attack = data["per_class"][SCENARIOS[scenario]]
        require(all(sum(item[field] for item in buckets.values()) == attack[field] for field in ("k", "n")),
                "intensity/all-attack count mismatch")
        far = data["benign_far"]
        ratio(far, "fp_count", "far", "ci95")
        benign = data["per_class"]["Benign"]
        require(far["n"] == benign["n"] and far["fp_count"] == benign["n"] - benign["k"],
                "strict benign false-alarm count mismatch")
    return sequence, windows


def read_sources(root):
    sources = {}
    for path in SOURCE_PATHS:
        data = json.loads((root / path).read_text(encoding="utf-8"))
        portable(data)
        sources[path] = data
    for scenario in SCENARIOS:
        reference = None
        denominators = None
        for arm in ARMS:
            data = sources[aggregate_path(scenario, arm)]
            alignment = validate_aggregate(data, scenario, arm)
            support = {key: value["n"] for key, value in data["per_class"].items()}
            if scenario == "coap_chaos":
                support.update({"intensity_" + key: value["n"] for key, value in data["coap_amp_by_intensity"].items()})
            require(reference is None or alignment == reference, "cross-model capture alignment mismatch")
            require(denominators is None or support == denominators, "cross-model denominator mismatch")
            reference, denominators = alignment, support
    return sources


def csv_bytes(rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-8")


def tex(value):
    if value is None or value == "":
        return "---"
    escapes = {"\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#",
               "_": r"\_", "{": r"\{", "}": r"\}", "~": r"\textasciitilde{}", "^": r"\textasciicircum{}"}
    return "".join(escapes.get(char, char) for char in str(value))


def tex_bytes(title, headers, rows, note):
    lines = ["% Generated by scripts/export_paper_results.py; do not edit.",
             "% Sources: companion CSV source column and docs/results/manifest.json.", r"\begingroup\small",
             r"\noindent " + tex(title) + r"\par\smallskip", r"\noindent\begin{tabular}{" + "l" * len(headers) + "}",
             r"\hline", " & ".join(map(tex, headers)) + r" \\", r"\hline"]
    lines.extend(" & ".join(map(tex, row)) + r" \\" for row in rows)
    lines.extend([r"\hline", r"\end{tabular}\par\smallskip", r"\noindent\footnotesize " + tex(note) + r"\par", r"\endgroup", ""])
    return "\n".join(lines).encode("utf-8")


def exports(sources):
    outputs = {}

    def table(name, rows, headers, display, note):
        outputs[OUT + f"tables/{name}.csv"] = csv_bytes(rows)
        outputs[OUT + f"tables/{name}.tex"] = tex_bytes(name.replace("_", " ").title(), headers, display, note)

    recalls, intensities = [], []
    for scenario, attack in SCENARIOS.items():
        for arm, model in ARMS.items():
            path = aggregate_path(scenario, arm)
            data = sources[path]
            metric = data["per_class"][attack]
            base = {"model": model, "variant": "robust_v2_dev", "prediction_scope": data["mode"], "scenario": scenario}
            recalls.append(dict(base, metric="recall", attack=attack, k=metric["k"], n=metric["n"],
                                rate=metric["recall"], ci95_low=metric["ci95_wilson_iid"][0],
                                ci95_high=metric["ci95_wilson_iid"][1], source=path))
            if scenario != "coap_chaos":
                continue
            far = data["benign_far"]
            recalls.append(dict(base, metric="strict_coap_benign_far", attack="Benign", k=far["fp_count"],
                                n=far["n"], rate=far["far"], ci95_low=far["ci95"][0], ci95_high=far["ci95"][1], source=path))
            buckets = data["coap_amp_by_intensity"]
            for intensity in (*INTENSITIES, "benign"):
                metric = buckets[intensity]
                intensities.append(dict(base, intensity=intensity, scope="boundary_attack" if intensity == "benign" else "named_intensity",
                                        k=metric["k"], n=metric["n"], recall=metric["recall"], source=path))
            k, n = (sum(buckets[key][field] for key in INTENSITIES) for field in ("k", "n"))
            intensities.append(dict(base, intensity="named_subtotal", scope="named_intensities_only", k=k, n=n, recall=k / n, source=path))
    table("classical_recall", recalls, ["Model", "Attack / metric", "k/n", "Rate (%)"],
          [[r["model"], "CoAP benign FAR" if r["metric"] != "recall" else r["attack"], f'{r["k"]}/{r["n"]}', f'{100*r["rate"]:.2f}'] for r in recalls],
          "Development-only robust_v2_dev controls. GB: persisted Go predictions; RF/GaussianNB: replays of those same five runs. CoAP recall includes every GT attack window; FAR uses strictly CoAP-benign windows. CSV retains source intervals.")
    table("coap_intensity", intensities, ["Model", "Intensity / scope", "k/n", "Recall (%)"],
          [[r["model"], "benign bucket (GT attack)" if r["intensity"] == "benign" else r["intensity"], f'{r["k"]}/{r["n"]}', f'{100*r["recall"]:.2f}'] for r in intensities],
          "Development-only robust_v2_dev controls; same GB captures for all models. Named flood/mid/low/stealth subtotal excludes the retained GT attack in the benign intensity bucket. The broader all-attack denominator includes that boundary window.")

    cpu = []
    for arm, model in ARMS.items():
        path = RESULTS + ("metrics_gb_robust_v2_dev.json" if arm == "gb" else f"perf_{arm}_robust_v2_dev.json")
        data = sources[path]
        require(data["arm"] == f"{arm}_robust_v2_dev" and data["development_only"] is True and data["headline_eligible"] is False, "wrong CPU arm scope")
        if arm == "gb":
            latency = data["latency"]["overall"]
            require(latency["n"] == data["classification"]["n"] == 503, "GB frozen-test workload changed")
            row = dict(model=model, workload="separate_frozen_test_503", n_windows=latency["n"],
                       latency_scope="feature_extraction_plus_prediction", lat_p50_ms=latency["p50"],
                       lat_p95_ms=latency["p95"], lat_p99_ms=latency["p99"],
                       artifact_kib=data["footprint"]["artifact_bytes"] / 1024, peak_rss_mib=None)
        else:
            require(data["n_windows"] == 100 and data["execution"] == "cpu", "wrong dedicated CPU workload")
            require(data["latency_scope"] == "feature_extraction_plus_prediction_excluding_bundle_load", "wrong CPU latency scope")
            row = dict(model=model, workload="dedicated_held_out_coap_mqtt_100",
                       **{field: data[field] for field in ("n_windows", "latency_scope", "lat_p50_ms", "lat_p95_ms", "lat_p99_ms", "artifact_kib", "peak_rss_mib")})
        require(0 <= row["lat_p50_ms"] <= row["lat_p95_ms"] <= row["lat_p99_ms"], "invalid CPU latency quantiles")
        require(number(row["artifact_kib"]) and row["artifact_kib"] > 0, "invalid CPU artifact size")
        require(arm == "gb" or number(row["peak_rss_mib"]) and row["peak_rss_mib"] > 0, "invalid CPU RSS")
        cpu.append(dict(row, source=path))
    table("cpu_efficiency", cpu, ["Model", "Windows", "p50 (ms)", "p95 (ms)", "KiB", "RSS (MiB)"],
          [[r["model"], r["n_windows"], r["lat_p50_ms"], r["lat_p95_ms"], f'{r["artifact_kib"]:.2f}', r["peak_rss_mib"]] for r in cpu],
          "Development-only robust_v2_dev controls. GB uses a separate 503-window frozen test with rounded latency; RF/NB use 100 held-out CoAP/MQTT windows in fresh workers, excluding bundle load. These workloads do not support a direct speed ranking. GB RSS was not recorded (---). CPU inference, not end-to-end Go/HTTP/database latency.")

    llm = []
    fields = ("livekey", "arm", "ctx", "parallel", "n_windows", "lat_p50_ms", "lat_p95_ms", "lat_p99_ms", "lat_mean_ms",
              "prefill_tok_per_s", "decode_tok_per_s", "peak_vram_gb", "peak_vram_total_gb", "peak_rss_gb", "gguf_gib")
    for model in LLMS:
        path = RESULTS + f"perf_{model}.json"
        data = sources[path]
        require(data["livekey"] == model and data["n_windows"] == 100, "wrong LLM performance identity/workload")
        require(all(number(data[field]) and data[field] >= 0 for field in fields[2:]), "invalid serving measurement")
        require(data["lat_p50_ms"] <= data["lat_p95_ms"] <= data["lat_p99_ms"], "invalid serving quantiles")
        llm.append(dict({field: data[field] for field in fields}, source=path))
    table("llm_efficiency", llm, ["Model", "Parallel", "p50 (ms)", "p95 (ms)", "VRAM*", "RSS*", "GGUF GiB"],
          [[r["livekey"], r["parallel"], r["lat_p50_ms"], r["lat_p95_ms"], r["peak_vram_gb"], r["peak_rss_gb"], r["gguf_gib"]] for r in llm],
          "100-window serving records; CSV retains context and parallel-slot configuration. *Memory columns retain the original JSON fields peak_vram_gb and peak_rss_gb, without unit reinterpretation. CSV also includes total-device VRAM, p99/mean latency and prefill/decode tokens/s. Serving records do not establish live detection recall.")

    path = RESULTS + "system_resources.json"
    system = sources[path]
    resources = []
    for component in system["components"]:
        for phase in ("idle", "load"):
            values = component[phase]
            if values is None:
                values = dict.fromkeys(component["load"])
            else:
                require(all(number(value) and value >= 0 for value in values.values()), "invalid system resource value")
            resources.append(dict(component=component["container"], label=component["label"].replace(r"\,", " "),
                                  is_core=component["is_core"], phase=phase,
                                  **values, model_vram_load_delta_gib=component.get("vram_gib") if phase == "load" else None,
                                  source=path))
    table("system_resources", resources, ["Component", "Phase", "CPU avg %", "CPU peak %", "RAM avg MiB", "RAM peak MiB"],
          [[r["component"], r["phase"], r["cpu_pct_mean"], r["cpu_pct_peak"], r["ram_mib_mean"], r["ram_mib_peak"]] for r in resources],
          f'Historical {system["deployed"]["model"]} stack measurement: {system["phases"]["n_samples"]} samples on {system["host"]["cpus"]} CPUs; CPU 100% is one core. The original dashboard label specifies a 5 s loop. This is distinct from per-model serving efficiency. Simulator idle was unmeasured (---); simulator is workload, not a core detector component.')
    return outputs


def bundle(root):
    outputs = exports(read_sources(root))
    records = []
    for path in sorted((*SOURCE_PATHS, *REPORTS, *outputs)):
        content = outputs[path] if path in outputs else (root / path).read_bytes()
        kind = "export" if path in outputs else "source" if path in SOURCE_PATHS else "documentation"
        records.append(dict(path=path, kind=kind, bytes=len(content), sha256=hashlib.sha256(content).hexdigest()))
    manifest = {"schema_version": 1, "hash_algorithm": "sha256", "source_json_count": len(SOURCE_PATHS), "files": records}
    outputs[OUT + "manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    return outputs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--check", action="store_true", help="verify exports and all manifest hashes without writes")
    args = parser.parse_args(argv)
    try:
        outputs = bundle(args.repo_root)
        if args.check:
            mismatches = [path for path, content in outputs.items() if not (args.repo_root / path).is_file()
                          or (args.repo_root / path).read_bytes() != content]
            require(not mismatches, "missing or stale published files: " + ", ".join(mismatches))
        else:
            for path, content in outputs.items():
                destination = args.repo_root / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(content)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"results export failed: {exc}", file=sys.stderr)
        return 1
    print(f'{"Verified" if args.check else "Generated"} 10 tables and manifest from {len(SOURCE_PATHS)} selected JSON sources.')
    return 0


if __name__ == "__main__":
    sys.exit(main())
