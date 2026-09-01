"""Build the per-protocol training sets for IoT-NTA-Edge from two sources:

  (1) RE-KEY existing windows (IoT-NTA-Trainer/data/{coap_binary,mqtt_multiclass}_*.jsonl): strip the
      legacy "Analyze this..." wrapper down to the bare <FLOW...> text (so the input == the deployed
      BuildPrompt: per-protocol prompt + "\n\n" + bare flow), map labels to the per-protocol class sets,
      and attach per-protocol grounded reasoning.
  (2) MERGE fresh CoAP captures (data/sim_captures/*.jsonl from iot-dashboard/cmd/capture): these are
      already bare FormatFlowWindow text (byte-exact), labeled in meta.label — used to fix the CoAP-amp
      recall gap (amp-amid-benign + varied intensities) and benign high-cardinality FP-robustness.

Then: dedup on exact window text (per protocol), leakage-free 3-way split (per protocol), oversample the
CoAP-amp class, and write coap_{train,val,test}.jsonl + mqtt_{train,val,test}.jsonl.

Reuses dedup_pool/split_3way/_sig logic from the archived prepare_combined8.py; gen_reasoning is SPLIT
per protocol so CoAP cites request/response matched-vs-unmatched (the 41%->~100% lever) and MQTT cites
the rate/tiny signal tokens.
"""
import argparse
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pipeline_config import (  # noqa: E402
    DATA_DIR,
    WORKSPACE_ROOT,
    PipelineConfigError,
    path_from_env,
    selected_protocols,
)
from prompts import build_prompt  # noqa: E402

DEFAULT_TRAINER = path_from_env("NTA_TRAINER_DATA", WORKSPACE_ROOT / "IoT-NTA-Trainer" / "data")
DEFAULT_FRESH = path_from_env("NTA_CAPTURE_DIR", DATA_DIR / "sim_captures")
DEFAULT_OUT = DATA_DIR
HARD_NEG = {"Mirai UDP Flooding", "Mirai TCP Flooding", "TCP Scan", "Telnet Brute Force"}
COAP_AMP_OVERSAMPLE = 2  # weight the failing positive class in the CoAP train split


# ── window-text helpers ──────────────────────────────────────────────────────
def bare_flow(user: str) -> str:
    """Strip the legacy 'Analyze this...' wrapper to the bare FormatFlowWindow text (from the first
    <FLOW... marker onward) so it matches what the live dashboard sends after the prompt."""
    i = user.find("<FLOW")
    return user[i:] if i >= 0 else user.strip()


def _sig(flow, key, d="?"):
    m = re.search(rf"\b{key}=([A-Z][A-Z-]*)", flow)
    return m.group(1) if m else d


def reasoning_coap(flow, cls):
    n_req = flow.count("<REQ>")
    n_resp = flow.count("<RESP>")
    if cls == "CoAP Amplification":
        return (f"The decisive evidence is DIRECTION, not the number of sources: this window carries ~{n_resp} "
                f"<RESP> responses against only ~{n_req} <REQ> requests, so the responses are UNSOLICITED — a "
                f"flood of responses arriving at the victim on port 5683 with no matching requests to justify "
                f"them. Many distinct sources is NOT benign by itself (an amplification attack uses many "
                f"reflectors); the signature is responses without matching requests, so this is CoAP Amplification.")
    if cls == "Benign":
        return (f"The decisive evidence is DIRECTION, not the number of sources: every <RESP> here is matched by a "
                f"prior <REQ> (~{n_req} requests, ~{n_resp} responses) — each client sends a request to the server "
                f"on port 5683 and receives its corresponding reply. The responses are SOLICITED request/response "
                f"pairs, so this is normal multi-device polling and is Benign no matter how many distinct clients "
                f"or how high the request volume — high source count alone is never an attack.")
    return ("There is no <UDP:CoAP> request/response pattern on port 5683 and no flood of unsolicited responses, "
            "so this is Other.")


def reasoning_mqtt(flow, cls):
    rate = _sig(flow, "rate"); tiny = _sig(flow, "tiny")
    if cls == "MQTT DoS":
        return (f"The <TCP:MQTT> window's signal token is rate={rate} — an elevated-rate burst of MQTT control "
                f"messages exhausting the broker. The rate={rate} token is the DoS signature, so this is MQTT DoS.")
    if cls == "MQTT Malformed Data":
        return (f"The <TCP:MQTT> window's signal token is tiny={tiny} (a high fraction of truncated/corrupted tiny "
                f"packets) at rate={rate} — the tiny={tiny} token, NOT the rate, is the parser-abuse signature, so "
                f"this is MQTT Malformed Data.")
    if cls == "Benign":
        return (f"The <TCP:MQTT> window shows rate={rate} with tiny={tiny} — a normal pub/sub rate (not a flood, so "
                f"not MQTT DoS) and no truncated payloads (not Malformed), so this is benign MQTT traffic.")
    return "Traffic with no <TCP:MQTT> marker or an MQTT pattern that fits none of the known classes, so Other."


def reasoning_tcp(flow, cls):
    fanout = _sig(flow, "fanout"); probe = _sig(flow, "probe")
    data = _sig(flow, "data"); ports = _sig(flow, "ports")
    m = re.search(r"top_port=(\d+)", flow); top = m.group(1) if m else "?"
    if cls == "TCP Scan":
        return (f"The decisive signal tokens are fanout={fanout} and probe={probe} with data={data} — one source "
                f"spraying SYN-only probes across MANY distinct destination hosts with little or no payload, the "
                f"horizontal port/host scan signature. fanout={fanout} + probe={probe} is TCP Scan, so this is TCP Scan.")
    if cls == "Telnet Brute Force":
        return (f"The decisive signal tokens are fanout={fanout} with data={data} and ports={ports} on top_port={top} — "
                f"repeated login attempts (completed handshakes plus PSH/Telnet credential pushes) against ONE victim on "
                f"port 23, reconnecting from new source ports, NOT a host sweep. data={data} on a single host is Telnet "
                f"Brute Force, so this is Telnet Brute Force.")
    if cls == "Benign":
        return (f"The decisive signal tokens are fanout={fanout} with probe={probe} — a few established connections "
                f"exchanging data, no host fan-out and no probe sweep, so this is Benign.")
    return "Traffic with no <TCP> marker or a TCP pattern that fits none of the known classes, so Other."


def reasoning(flow, cls, proto):
    if proto == "mqtt":
        return reasoning_mqtt(flow, cls)
    if proto == "tcp":
        return reasoning_tcp(flow, cls)
    return reasoning_coap(flow, cls)


# ── loaders ──────────────────────────────────────────────────────────────────
def _read_jsonl(path):
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def load_existing(split, trainer_data=DEFAULT_TRAINER, protocols=("coap", "mqtt")):
    items = []
    trainer_data = Path(trainer_data)
    if "coap" in protocols:
        cb = trainer_data / f"coap_binary_{split}.jsonl"
        for r in _read_jsonl(cb):
            sub = r["meta"]["subtype"]
            flow = bare_flow(r["messages"][0]["content"])
            if sub == "CoAP Amplification":
                items.append({"flow": flow, "cls": "CoAP Amplification", "proto": "coap", "sub": sub})
            elif sub == "Benign-CoAP":
                items.append({"flow": flow, "cls": "Benign", "proto": "coap", "sub": sub})
            elif sub in HARD_NEG:
                items.append({"flow": flow, "cls": "Other", "proto": "coap", "sub": sub})
    if "mqtt" in protocols:
        mm = trainer_data / f"mqtt_multiclass_{split}.jsonl"
        for r in _read_jsonl(mm):
            lbl = r["meta"]["label"]
            flow = bare_flow(r["messages"][0]["content"])
            if lbl in ("MQTT DoS", "MQTT Malformed Data", "Benign"):
                items.append({"flow": flow, "cls": lbl, "proto": "mqtt", "sub": lbl})
            # legacy MQTT Brute Force / Publish Flood / SlowITe -> dropped (not deployed)
    return items


def load_fresh(capture_dir=DEFAULT_FRESH):
    """Fresh CoAP capture JSONL (already bare FormatFlowWindow text). Label by ATTACK-PRESENCE from
    meta.label_counts (not the capture tool's majority): a window with amplification packets is a
    CoAP Amplification window even when benign decoys/sensor pairs are mixed in (the amp-amid-benign
    case); a window with none is Benign."""
    items = []
    for fp in sorted(Path(capture_dir).glob("*.jsonl")):
        if fp.name.startswith("tcp_"):
            continue  # TCP attack captures are loaded by load_tcp(), not as CoAP
        for r in _read_jsonl(fp):
            counts = r["meta"].get("label_counts", {})
            flow = r["messages"][0]["content"]
            amp = counts.get("CoAP Amplification", 0)
            cls = "CoAP Amplification" if amp >= 3 else "Benign"
            items.append({"flow": flow, "cls": cls, "proto": "coap", "sub": r["meta"].get("scenario", "fresh")})
    return items


def load_tcp(capture_dir=DEFAULT_FRESH):
    """Fresh TCP-attack captures (data/sim_captures/tcp_{scan,telnet}.jsonl) — already bare
    FormatFlowWindow text carrying the TCP <FLOW_SUMMARY>, labeled in meta.label. Attack-only:
    TCP Scan + Telnet Brute Force (no Benign/Other TCP source in this deployment)."""
    items = []
    capture_dir = Path(capture_dir)
    for name in ("tcp_scan.jsonl", "tcp_telnet.jsonl"):
        fp = capture_dir / name
        for r in _read_jsonl(fp):
            lbl = r["meta"]["label"]
            if lbl in ("TCP Scan", "Telnet Brute Force"):
                items.append({"flow": r["messages"][0]["content"], "cls": lbl, "proto": "tcp",
                              "sub": r["meta"].get("scenario", "tcp")})
    return items


# ── dedup / split / balance (ported from prepare_combined8.py) ───────────────
def dedup_pool(items):
    by_text = defaultdict(list)
    for it in items:
        by_text[it["flow"]].append(it)
    uniq, conflicts = [], 0
    for group in by_text.values():
        if len({g["cls"] for g in group}) > 1:
            conflicts += 1
            continue
        uniq.append(group[0])
    return uniq, conflicts, len(items) - len(by_text)


def split_3way(items, fr_val=0.15, fr_test=0.20, seed=42):
    rng = random.Random(seed)
    by = defaultdict(list)
    for it in items:
        by[it["cls"]].append(it)
    tr, va, te = [], [], []
    for lst in by.values():
        lst = lst[:]; rng.shuffle(lst)
        n = len(lst); n_te = int(round(n * fr_test)); n_va = int(round(n * fr_val))
        te += lst[:n_te]; va += lst[n_te:n_te + n_va]; tr += lst[n_te + n_va:]
    return tr, va, te


def balance_coap_train(tr):
    """Oversample the CoAP-amp class (the failing positive) in the CoAP train split only."""
    out = []
    for it in tr:
        out.append(it)
        if it["cls"] == "CoAP Amplification":
            out += [it] * (COAP_AMP_OVERSAMPLE - 1)
    random.Random(42).shuffle(out)
    return out


def to_record(it):
    user = build_prompt(it["flow"], it["proto"])
    asst = json.dumps({"Explanation": reasoning(it["flow"], it["cls"], it["proto"]), "Label": it["cls"]})
    return {"messages": [{"role": "user", "content": user},
                         {"role": "assistant", "content": asst}],
            "meta": {"label": it["cls"], "protocol": it["proto"], "subtype": it["sub"]}}


def _require_nonempty_files(paths, description):
    paths = list(paths)
    if not paths:
        raise FileNotFoundError(f"no {description} files were found")
    missing = [str(path) for path in paths if not path.is_file() or path.stat().st_size == 0]
    if missing:
        raise FileNotFoundError(f"missing or empty {description}: {', '.join(missing)}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--trainer-data", type=Path, default=DEFAULT_TRAINER,
                    help="legacy IoT-NTA-Trainer data directory (or NTA_TRAINER_DATA)")
    ap.add_argument("--capture-dir", type=Path, default=DEFAULT_FRESH,
                    help="fresh labeled capture directory (or NTA_CAPTURE_DIR)")
    ap.add_argument("--output-dir", type=Path, default=DEFAULT_OUT,
                    help="destination for protocol train/val/test JSONL (or NTA_DATA_DIR)")
    ap.add_argument("--protocols", help="comma-separated subset; defaults to NTA_PROTOS or all")
    args = ap.parse_args(argv)

    # NTA_PROTOS restricts which arms to (re)build, e.g. NTA_PROTOS=tcp to add the TCP arm without
    # rebuilding (or overwriting) the coap/mqtt splits — and without needing the IoT-NTA-Trainer source.
    try:
        want = selected_protocols(args.protocols)
    except PipelineConfigError as exc:
        ap.error(str(exc))
    want_set = set(want)
    trainer_data = args.trainer_data.expanduser().resolve()
    capture_dir = args.capture_dir.expanduser().resolve()
    output_dir = args.output_dir.expanduser().resolve()

    legacy_protocols = tuple(p for p in ("coap", "mqtt") if p in want_set)
    if legacy_protocols:
        inputs = []
        for split in ("train", "test"):
            if "coap" in legacy_protocols:
                inputs.append(trainer_data / f"coap_binary_{split}.jsonl")
            if "mqtt" in legacy_protocols:
                inputs.append(trainer_data / f"mqtt_multiclass_{split}.jsonl")
        _require_nonempty_files(inputs, "legacy training input")
    if "coap" in want_set:
        fresh_coap = [path for path in capture_dir.glob("*.jsonl")
                      if not path.name.startswith("tcp_")]
        _require_nonempty_files(fresh_coap, "fresh CoAP capture")
    if "tcp" in want_set:
        _require_nonempty_files(
            [capture_dir / "tcp_scan.jsonl", capture_dir / "tcp_telnet.jsonl"],
            "TCP training capture",
        )

    pool = []
    if legacy_protocols:
        pool.extend(load_existing("train", trainer_data, legacy_protocols))
        pool.extend(load_existing("test", trainer_data, legacy_protocols))
    if "coap" in want_set:
        pool.extend(load_fresh(capture_dir))
    coap = [it for it in pool if it["proto"] == "coap"]
    mqtt = [it for it in pool if it["proto"] == "mqtt"]
    tcp = load_tcp(capture_dir) if "tcp" in want_set else []
    print(f"pooled: coap={len(coap)} mqtt={len(mqtt)} tcp={len(tcp)} (build: {list(want)})")

    output_dir.mkdir(parents=True, exist_ok=True)
    for proto, items in [("coap", coap), ("mqtt", mqtt), ("tcp", tcp)]:
        if proto not in want_set:
            continue
        if not items:
            raise RuntimeError(f"no {proto} records were loaded; refusing to write empty splits")
        uniq, conflicts, dups = dedup_pool(items)
        print(f"[{proto}] {len(items)} -> unique-text {len(uniq)} (dropped {dups} dup, {conflicts} conflict)")
        tr, va, te = split_3way(uniq)
        sets = {k: {x["flow"] for x in v} for k, v in [("tr", tr), ("va", va), ("te", te)]}
        assert not (sets["tr"] & sets["va"]) and not (sets["tr"] & sets["te"]) and not (sets["va"] & sets["te"]), \
            f"LEAKAGE in {proto}"
        if proto == "coap":
            tr = balance_coap_train(tr)
        for split, lst in [("train", tr), ("val", va), ("test", te)]:
            destination = output_dir / f"{proto}_{split}.jsonl"
            with destination.open("w", encoding="utf-8") as f:
                for it in lst:
                    f.write(json.dumps(to_record(it)) + "\n")
            print(f"  {proto}_{split}: {len(lst)}  {dict(Counter(it['cls'] for it in lst))}")
    print("leakage check PASSED (per protocol)")


if __name__ == "__main__":
    main()
