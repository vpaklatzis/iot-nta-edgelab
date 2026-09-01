"""Measure on-device inference footprint for Table 3 — run this ON the edge target (Raspberry Pi 5,
Jetson Orin Nano), not on the dev box. Replays the held-out test windows through a llama.cpp server
already serving the GGUF on that device, and records latency percentiles, prefill/decode throughput,
and peak memory. Emits results/footprint_<device>.json, which export_tables.py Table 3 ingests.

Dependency-free (urllib + /proc); no torch/numpy/docker needed on the device.

On the device:
  1. serve the model with llama.cpp, e.g.:
       ./llama-server -m NTA-Gemma4-E2B-PerProto-v3-q4_k_m.gguf --host 0.0.0.0 --port 8080 \
                      --ctx-size 16384 --parallel 4 --jinja        # match the deployed config
  2. python3 src/measure_footprint.py --device jetson_orin_nano --arm e2b_distilled_v3 \
         --url http://localhost:8080 --pid $(pgrep -f llama-server) [--energy-cmd tegrastats]

Notes: --pid lets it sample RSS from /proc/<pid>/status (peak VmHWM). On Jetson, unified memory means
VRAM is part of RSS; on a discrete GPU pass the server's host PID and read VRAM separately. Energy is
optional: provide --energy-cmd (e.g. 'tegrastats' on Jetson, or a USB-meter reader) — its mean power
line is parsed best-effort; otherwise energy is left null (report as future work).
"""
import argparse
import json
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from metrics import _percentile  # noqa: E402  (pure-python percentile)

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
OUT = ROOT / "results"


def load_windows(limit):
    rows = []
    for proto in ("coap", "mqtt"):
        fp = DATA / f"{proto}_test.jsonl"
        if fp.exists():
            for line in open(fp):
                rows.append(json.loads(line)["messages"][0]["content"])
    return rows[:limit] if limit else rows


def infer(url, content):
    body = json.dumps({"model": "x", "messages": [{"role": "user", "content": content}],
                       "temperature": 0.0, "max_tokens": 256, "timings_per_token": True,
                       "chat_template_kwargs": {"enable_thinking": False}}).encode()
    t = time.time()
    req = urllib.request.Request(url + "/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    out = json.load(urllib.request.urlopen(req, timeout=600))
    return (time.time() - t) * 1000, out.get("timings") or {}


def peak_rss_mib(pid):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmHWM:"):       # peak resident set size
                return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        return None
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", required=True, help="device tag, e.g. jetson_orin_nano / rpi5")
    ap.add_argument("--arm", required=True, help="which model is being served (for Table 3 join)")
    ap.add_argument("--url", default="http://localhost:8080")
    ap.add_argument("--pid", type=int, default=0, help="llama-server PID for peak-RSS sampling")
    ap.add_argument("--limit", type=int, default=0, help="sample only the first N windows (0=all)")
    ap.add_argument("--energy-cmd", default="", help="optional power sampler (e.g. tegrastats)")
    args = ap.parse_args()

    wins = load_windows(args.limit)
    if not wins:
        sys.exit("no test windows found under data/")
    print(f"[{args.device}] serving {args.arm} at {args.url}; replaying {len(wins)} windows sequentially")

    # sequential (per-window deployment latency, not batched throughput)
    infer(args.url, "warmup")
    lat, pn, pms, dn, dms = [], 0, 0, 0, 0
    powers = []
    energy_proc = None
    if args.energy_cmd:
        try:
            energy_proc = subprocess.Popen(args.energy_cmd.split(), stdout=subprocess.PIPE, text=True)
        except Exception as e:
            print(f"  energy sampler failed to start: {e}")
    t0 = time.time()
    for i, w in enumerate(wins):
        ms, tm = infer(args.url, w)
        lat.append(ms)
        pn += tm.get("prompt_n", 0); pms += tm.get("prompt_ms", 0)
        dn += tm.get("predicted_n", 0); dms += tm.get("predicted_ms", 0)
        if (i + 1) % 50 == 0:
            print(f"  {i+1}/{len(wins)} ({time.time()-t0:.0f}s)", flush=True)
    wall = time.time() - t0

    if energy_proc:
        energy_proc.terminate()
        try:
            out = energy_proc.communicate(timeout=5)[0] or ""
            powers = [int(m) for m in re.findall(r"(\d+)mW", out)]   # tegrastats VDD_*_mW fields
        except Exception:
            pass

    fp = {
        "device": args.device, "arm": args.arm, "n_windows": len(wins),
        "lat_p50_ms": round(_percentile(lat, 50), 1), "lat_p95_ms": round(_percentile(lat, 95), 1),
        "lat_p99_ms": round(_percentile(lat, 99), 1), "lat_max_ms": round(max(lat), 1),
        "lat_mean_ms": round(sum(lat) / len(lat), 1),
        "windows_per_s": round(len(wins) / wall, 3),
        "prefill_tok_per_s": round(pn / pms * 1000, 1) if pms else None,
        "decode_tok_per_s": round(dn / dms * 1000, 1) if dms else None,
        "peak_rss_mib": peak_rss_mib(args.pid) if args.pid else None,
        "mean_power_mw": round(sum(powers) / len(powers), 1) if powers else None,
        "energy_j_per_window": round((sum(powers) / len(powers) / 1000) * (sum(lat) / len(lat) / 1000), 4) if powers else None,
    }
    OUT.mkdir(exist_ok=True)
    (OUT / f"footprint_{args.device}.json").write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))
    print(f"wrote {OUT}/footprint_{args.device}.json")


if __name__ == "__main__":
    main()
