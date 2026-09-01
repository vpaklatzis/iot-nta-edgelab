"""Post-Gate-A surgical fixes for the reviewed v3/v4 distillation targets.

The Gate-A adversarial review found three blockers and three concerns in the raw distill output:
  B1  mqtt template_fallback cohort: v2 templates hardcode the conclusion from the gt label while
      interpolating the OBSERVED signal token, asserting rule-inverted text ("rate=ELEVATED ... a
      normal pub/sub rate ... Benign"). Fix: DROP token-conflicted fallbacks (the label genuinely
      contradicts the prompt's decisive token — the MQTT representation limit), regenerate coherent
      explanations for token-consistent ones.
  B2  4/70 boundary-defining mixed CoAP-amp windows carry teacher explanations that invert the
      flood direction (blame the server's matched replies, ignore the unsolicited <RESP> flood INTO
      :5683). Fix: detect by phrase sweep over ALL mixed windows + replace with grounded,
      direction-correct explanations computed from the actual window.
  B3  CoAP Benign teacher explanations are a recycled source-count-led skeleton (the v1 shortcut).
      Fix: regenerate all 145 from the window itself — matching/direction first, true approximate
      counts, source count explicitly dismissed, rotated phrasings.
  C1  58/60 coap fallback amp explanations cite counts from the pre-truncation window. Fix:
      regenerate with counts recomputed from the v3 (truncated) window text.
  C2  11/70 Other teacher explanations end "does not fit ... or Other" while labeling Other. Fix:
      string surgery on the contradictory clause.
  C3  164 mqtt teacher explanations are degenerate (<30 chars, e.g. "rate=ELEVATED"). Fix: expand
      to a full sentence naming the decisive token.

Each fix is verified against the data before being applied; the script aborts if a claimed pattern
is absent. Raw files are backed up to *_v3.raw.jsonl. Output schema is unchanged; meta.target_source
gains values "grounded_template" (regenerated) and "teacher_patched" (string surgery).
"""
import json
import re
import shutil
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pipeline_config import DATA_DIR, require_version  # noqa: E402
from prompts import parse_label  # noqa: E402
from traffic_rules import coap_stats, mqtt_tokens, token_consistent  # noqa: E402

DEGENERATE_LEN = 30


def _new_report():
    """Create per-invocation state; importing this module must not mutate global audit state."""
    return {"coap": Counter(), "mqtt": Counter(), "dropped_mqtt": []}


def amp_grounded(st):
    flood = st["resp_into_5683"] or st["resp"]
    if st["req"] == 0:
        detail = (f"the window is a one-sided stream of ~{st['resp']} <RESP> packets aimed at the "
                  f"victim on port 5683 with ZERO <REQ> anywhere — nothing solicited them")
    else:
        detail = (f"~{flood} <RESP> packets arrive AT port 5683 that no <REQ> solicited; the "
                  f"~{st['req']} <REQ> and ~{st['resp_from_5683']} server replies alongside them "
                  f"are ordinary matched traffic mixed into the same window")
    return (f"The decisive evidence is DIRECTION, not the number of sources: {detail}. "
            f"A substantial flood of UNMATCHED, unsolicited <RESP> toward the victim is the "
            f"amplification signature no matter how many or few senders it comes from — source "
            f"count never decides — so this is CoAP Amplification.")


def benign_expl(i, q, r, c):
    ports = f"{c} distinct client port" + ("s" if c != 1 else "")
    if r > q:
        cover = (f"~{q} <REQ> cover ~{r} <RESP> — essentially every response is matched, and the "
                 f"~{r - q} extra <RESP> at the window edge answers a request cut off by the "
                 f"window boundary, not an unsolicited flood")
    else:
        cover = (f"~{q} <REQ> cover ~{r} <RESP> — every response is matched by a prior request, "
                 f"and no unsolicited <RESP> flood toward port 5683 exists")
    variants = [
        f"Direction and matching decide this window: {cover}. The {ports} are irrelevant to the "
        f"decision; a high source count alone is never an attack. Solicited request/response "
        f"pairs make this Benign.",
        f"Checking the DECISIVE TEST first: {cover}. That the traffic comes from {ports} does not "
        f"matter — direction and matching, not source count, decide — so the label is Benign.",
        f"The responses in this window are SOLICITED: {cover}. Source cardinality ({ports}) is "
        f"not evidence of attack, so the label is Benign.",
        f"No amplification signature is present — the DECISIVE TEST compares <RESP> volume to "
        f"the <REQ> that could justify it, and here {cover}. The {ports} carry no weight by "
        f"themselves, so this is Benign.",
    ]
    return variants[i % len(variants)]

# Inversion sweeps are REVIEW-DERIVED and TEACHER-SPECIFIC — a pattern lifted from one teacher's
# failure text over-matches another teacher's correct contrastive phrasing (the 31B teacher writes
# "in a normal exchange, responses originate from the server (5683)" as correct normative teaching,
# which the E4B-derived patterns would wrongly flag). Key them by version.
INVERSION_PATTERNS_BY_VER = {
    "_v3": [  # E4B trace failure texts (Gate-A review 2026-06-12)
        r"originating from the server", r"from the server \(", r"directed to various clients",
        r"server[^.]{0,60}sending[^.]{0,60}unsolicited",
        r"implied to be the source of the responses", r"arriving before a corresponding request",
    ],
    "_v4": [  # gemma-4-31B trace failure texts (v4 review): garbled mechanics / soft inversion
        r"victim is spoofed as the server", r"servers to send unsolicited responses",
    ],
}
# Adversarial-review verdicts pinned to raw-file line numbers (stable per version — distill_traces
# freezes *.raw.jsonl). v4: muddled per-port solicitation tests with false port evidence (L60/68/671),
# incoherent mechanism (L52), soft inversion (L702); regexes alone would over-match correct traces.
FLAGGED_MIXED_BY_VER = {"_v4": {52, 60, 68, 671, 702}}
OTHER_BAD = "Benign, CoAP Amplification, or Other"


def fix_coap(rows, *, version="_v3", report_state=None):
    report_state = report_state if report_state is not None else _new_report()
    inversion_patterns = INVERSION_PATTERNS_BY_VER.get(version, [])
    flagged_mixed = []
    for i, r in enumerate(rows):
        gt = r["meta"]["label"]
        tgt = json.loads(r["messages"][1]["content"])
        expl = tgt["Explanation"]
        st = coap_stats(r["messages"][0]["content"])
        if gt == "Benign":                                              # B3: regenerate all
            new = benign_expl(i, st["req"], st["resp"], max(st["distinct_clients"], 1))
            r["messages"][1]["content"] = json.dumps({"Explanation": new, "Label": gt})
            r["meta"]["target_source"] = "grounded_template"
            report_state["coap"]["benign_regenerated"] += 1
        elif gt == "CoAP Amplification":
            if r["meta"]["target_source"] == "template_fallback":      # C1: stale counts
                r["messages"][1]["content"] = json.dumps(
                    {"Explanation": amp_grounded(st), "Label": gt})
                r["meta"]["target_source"] = "grounded_template"
                report_state["coap"]["amp_fallback_regenerated"] += 1
            elif st["req"] > 0 and (any(re.search(p, expl) for p in inversion_patterns)
                                    or (i + 1) in FLAGGED_MIXED_BY_VER.get(version, set())):
                flagged_mixed.append(i)                                 # B2: inverted/muddled direction
                r["messages"][1]["content"] = json.dumps(
                    {"Explanation": amp_grounded(st), "Label": gt})
                r["meta"]["target_source"] = "grounded_template"
                report_state["coap"]["amp_mixed_inverted_fixed"] += 1
        elif gt == "Other" and OTHER_BAD in expl:                       # C2: clause surgery
            tgt["Explanation"] = expl.replace(OTHER_BAD, "Benign or CoAP Amplification")
            if not tgt["Explanation"].rstrip(". ").endswith("Other"):
                tgt["Explanation"] = tgt["Explanation"].rstrip(". ") + \
                    ", which the rubric defines as Other (no <UDP:CoAP> marker)."
            r["messages"][1]["content"] = json.dumps(tgt)
            r["meta"]["target_source"] = "teacher_patched"
            report_state["coap"]["other_clause_patched"] += 1
    print(f"coap: inverted mixed-window records fixed at lines {[i+1 for i in flagged_mixed]}")
    if version == "_v3":
        # self-check against the v3 adversarial review's known-bad records; the sweep count is
        # teacher-dependent, so other versions just report it (review new-teacher traces separately)
        assert report_state["coap"]["amp_mixed_inverted_fixed"] >= 4, \
            "expected the 4 inverted/muddled mixed-window records the review found — sweep matched fewer"
    assert report_state["coap"]["benign_regenerated"] == 145   # same train windows for every teacher
    return rows


# ---------- MQTT ----------


def mqtt_coherent(gt, rate, tiny):
    if gt == "MQTT DoS":
        word = "an elevated" if rate == "ELEVATED" else "a high"
        return (f"The decisive signal token is rate={rate} — {word}-rate burst of MQTT control "
                f"messages exhausting the broker, which is the MQTT DoS signature (tiny={tiny} "
                f"does not change this call).")
    if gt == "MQTT Malformed Data":
        return (f"The decisive signal token is tiny=HIGH — a high fraction of truncated (<10B) "
                f"packets abusing the broker's parser at rate={rate}; tiny=HIGH, not the rate, "
                f"is the Malformed signature.")
    return (f"The signals line shows rate=NORMAL with tiny=LOW — an ordinary pub/sub rate with no "
            f"truncated tiny packets, so neither the MQTT DoS signature (rate=ELEVATED|HIGH) nor "
            f"the Malformed signature (tiny=HIGH) is present; this is Benign.")


def fix_mqtt(rows, *, report_state=None):
    report_state = report_state if report_state is not None else _new_report()
    out = []
    for i, r in enumerate(rows):
        gt = r["meta"]["label"]
        rate, tiny = mqtt_tokens(r["messages"][0]["content"])
        src = r["meta"]["target_source"]
        expl = json.loads(r["messages"][1]["content"])["Explanation"]
        if src == "template_fallback":
            if not token_consistent(gt, rate, tiny):                    # B1: drop conflicted
                report_state["mqtt"][f"dropped_conflicted[{gt}]"] += 1
                report_state["dropped_mqtt"].append(
                    {"line": i + 1, "gt": gt, "rate": rate, "tiny": tiny})
                continue
            r["messages"][1]["content"] = json.dumps(                   # B1: coherent regen
                {"Explanation": mqtt_coherent(gt, rate, tiny), "Label": gt})
            r["meta"]["target_source"] = "grounded_template"
            report_state["mqtt"]["fallback_regenerated"] += 1
        elif len(expl) < DEGENERATE_LEN:                                # C3: expand degenerate
            r["messages"][1]["content"] = json.dumps(
                {"Explanation": mqtt_coherent(gt, rate, tiny), "Label": gt})
            r["meta"]["target_source"] = "teacher_patched"
            report_state["mqtt"]["degenerate_expanded"] += 1
        out.append(r)
    # Drops are the fallbacks whose CURRENT window tokens contradict the prompt's rule for the gt
    # label (the MQTT representation limit — e.g. Benign-labeled windows showing tiny=HIGH or
    # rate=ELEVATED). Recheck census says all 192 Benign fallbacks conflict; DoS/Malformed split
    # is determined here. Defense in depth: every KEPT record is re-asserted token-consistent and
    # token-truthful below.
    n_drop = sum(v for k, v in report_state["mqtt"].items() if k.startswith("dropped"))
    assert 150 <= n_drop <= 379, f"implausible conflicted-fallback count: {n_drop}"
    for r in out:
        rate, tiny = mqtt_tokens(r["messages"][0]["content"])
        gt = r["meta"]["label"]
        assert token_consistent(gt, rate, tiny), f"kept record violates token rule: {gt} {rate} {tiny}"
        expl = json.loads(r["messages"][1]["content"])["Explanation"]
        for m in re.finditer(r"rate=(NORMAL|ELEVATED|HIGH)", expl):
            assert m.group(1) == rate, f"explanation cites rate={m.group(1)}, window says {rate}"
        for m in re.finditer(r"tiny=(LOW|HIGH)", expl):
            assert m.group(1) == tiny, f"explanation cites tiny={m.group(1)}, window says {tiny}"
    return out


def main():
    version = require_version()
    report = _new_report()
    if version not in INVERSION_PATTERNS_BY_VER:
        print(f"WARNING: no inversion-pattern review recorded for VER={version} — "
              "adversarially review the raw traces and add patterns/line flags before trusting the fix")
    print(f"fixing targets for VER={version}")
    for proto in ("coap", "mqtt"):
        fp = DATA_DIR / f"{proto}_train{version}.jsonl"
        raw = DATA_DIR / f"{proto}_train{version}.raw.jsonl"
        if not raw.exists():
            shutil.copy(fp, raw)
        with raw.open(encoding="utf-8") as source:
            rows = [json.loads(line) for line in source if line.strip()]  # always fix from raw
        before = len(rows)
        rows = (fix_coap(rows, version=version, report_state=report) if proto == "coap"
                else fix_mqtt(rows, report_state=report))
        # final integrity: every target parses, exact keys, label matches, deployed parser agrees
        for r in rows:
            obj = json.loads(r["messages"][1]["content"])
            assert set(obj) == {"Explanation", "Label"} and obj["Label"] == r["meta"]["label"]
            assert parse_label(r["messages"][1]["content"], proto) == r["meta"]["label"]
            assert len(obj["Explanation"]) <= 1200
        fp.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        cls = Counter(r["meta"]["label"] for r in rows)
        src = Counter(r["meta"]["target_source"] for r in rows)
        print(f"{proto}: {before} -> {len(rows)} | classes={dict(cls)} | sources={dict(src)}")
        report[proto]["rows_before"], report[proto]["rows_after"] = before, len(rows)
        report[proto + "_final_sources"] = dict(src)

    rep = {k: (dict(v) if isinstance(v, Counter) else v) for k, v in report.items()}
    rep_fp = DATA_DIR / ("fix_v3_report.json" if version == "_v3"
                         else f"fix_targets_report{version}.json")
    rep_fp.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(f"report -> {rep_fp}")


if __name__ == "__main__":
    main()
