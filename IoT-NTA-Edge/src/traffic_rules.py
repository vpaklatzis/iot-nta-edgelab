"""Pure parsing helpers shared by training-data audits and evaluation.

The rendered window is the source of truth.  These helpers deliberately ignore
the protocol prompt prepended to a window so prompt examples cannot be mistaken
for observed traffic signals.
"""

import re
from collections import Counter


def _flow_body(content: str) -> str:
    """Return the rendered flow body and fail clearly for malformed examples."""
    assert isinstance(content, str), "flow content must be text"
    assert "<FLOW_START>" in content, "window without <FLOW_START>"
    assert "<FLOW_END>" in content, "window without <FLOW_END>"
    return content.split("<FLOW_START>", 1)[1].split("<FLOW_END>", 1)[0]


def coap_stats(content: str) -> Counter:
    """Count burst-expanded CoAP directions in the rendered flow body.

    Port comparisons are exact.  In particular, an ephemeral port such as
    56834 must never be interpreted as the CoAP service port 5683.
    """
    body = _flow_body(content)
    stats = Counter()
    request_sources = set()
    for line in body.splitlines():
        if "|" not in line:
            continue
        burst = re.search(r"<BURST: (\d+) pkts>", line)
        count = int(burst.group(1)) if burst else 1
        endpoints = re.search(
            r"\| ([\w.]+):([\d.]+) -> ([\w.]+):([\d.]+) \|", line
        )
        dst_5683 = bool(endpoints and endpoints.group(4) == "5683.0")
        src_5683 = bool(endpoints and endpoints.group(2) == "5683.0")
        if "<REQ>" in line:
            stats["req"] += count
            if dst_5683:
                stats["req_into_5683"] += count
                request_sources.add((endpoints.group(1), endpoints.group(2)))
        elif "<RESP>" in line:
            stats["resp"] += count
            if dst_5683:
                stats["resp_into_5683"] += count
            elif src_5683:
                stats["resp_from_5683"] += count
    stats["distinct_clients"] = len(request_sources)
    return stats


def mqtt_tokens(content: str) -> tuple[str, str]:
    """Read the discrete MQTT rate/tiny tokens from the window summary.

    The prompt itself contains strings such as ``rate=NORMAL``.  Requiring the
    numeric suffix used by the rendered ``signals:`` line prevents those prompt
    examples from shadowing the observed tokens.
    """
    assert isinstance(content, str), "flow content must be text"
    summary = content.find("<FLOW_SUMMARY>")
    assert summary >= 0, "MQTT window without <FLOW_SUMMARY>"
    flow = content[summary:]
    rate = re.search(r"rate=(\w+)\(", flow)
    tiny = re.search(r"tiny=(\w+)\(", flow)
    assert rate and tiny, f"signals tokens not found in window: {flow[:200]!r}"
    return rate.group(1), tiny.group(1)


def token_consistent(label: str, rate: str, tiny: str) -> bool:
    """Whether the deployed MQTT token rules support ``label``."""
    if label == "MQTT DoS":
        return rate in {"ELEVATED", "HIGH"}
    if label == "MQTT Malformed Data":
        return tiny == "HIGH"
    if label == "Benign":
        return rate == "NORMAL" and tiny == "LOW"
    return True
