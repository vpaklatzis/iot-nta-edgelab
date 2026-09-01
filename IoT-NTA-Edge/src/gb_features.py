"""Parity-safe, rendered-window features for the Gradient Boosting baseline.

This module is intentionally independent of sklearn and of any capture/database schema.  Its only
input is the exact user content passed to an LLM arm: the prompt plus a rendered two-second flow
window.  That makes it safe to use for frozen-split training, offline scoring, and capture replay.

``parity_v1`` has two important parsing rules:

* packet data are read only from one concrete, line-anchored ``<FLOW_START>``/``<FLOW_END>`` body;
* MQTT/TCP summary values are read only from a concrete ``<FLOW_SUMMARY>`` block immediately before
  that body.  The natural-language prompt is never searched for feature tokens.

The public extractor returns an insertion-ordered regular ``dict`` whose keys are the fixed candidate
vector for the requested protocol and whose values are always floats (including ``math.nan`` for a
visible-but-missing summary value).  Selection, imputation, and scaling belong to the training
pipeline, not here.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Final


FEATURE_SCHEMA_VERSION: Final[str] = "parity_v1"


class FeatureParseError(ValueError):
    """Raised when rendered window framing or a present formatter field is malformed.

    A missing attached MQTT/TCP summary is represented by its documented presence feature and NaN
    values.  In contrast, a summary that is present but syntactically malformed is an error: silently
    treating it as a different representation would break train/serve parity.
    """


_COAP_FEATURES: Final[tuple[str, ...]] = (
    "has_coap_marker",
    "flow_truncated",
    "visible_packet_n",
    "visible_line_n",
    "visible_burst_line_n",
    "visible_duration_s",
    "visible_rate_pps",
    "req_n",
    "resp_n",
    "req_into_5683_n",
    "resp_into_5683_n",
    "resp_from_5683_n",
    "direction_other_n",
    "resp_minus_req",
    "resp_to_req",
    "resp_into_5683_share",
    "resp_from_5683_share",
    "req_into_5683_share",
    "one_sided_resp",
    "request_client_n",
    "visible_src_host_n",
    "visible_dst_host_n",
    "visible_src_port_n",
    "visible_dst_port_n",
    "burst_max",
    "burst_mean",
    "burst_packet_share",
    "len_min",
    "len_mean",
    "len_std",
    "len_max",
)

_MQTT_MESSAGE_TYPES: Final[tuple[str, ...]] = (
    "CONNECT",
    "CONNACK",
    "PUBLISH",
    "PUBACK",
    "PUBREC",
    "PUBREL",
    "PUBCOMP",
    "SUBSCRIBE",
    "SUBACK",
    "UNSUBSCRIBE",
    "UNSUBACK",
    "PINGREQ",
    "PINGRESP",
    "DISCONNECT",
    "AUTH",
)

_MQTT_FEATURES: Final[tuple[str, ...]] = (
    "mqtt_summary_present",
    "flow_truncated",
    "duration_s",
    "packet_n",
    "rate_pps",
    "tcp_len_min",
    "tcp_len_mean",
    "tcp_len_max",
    "tiny_pct",
    "large_pct",
    "fin_pct",
    "dup_pct",
    "rate_ELEVATED",
    "rate_HIGH",
    "payload_SMALL",
    "payload_LARGE",
    "tiny_HIGH",
    "msg_CONNECT_HEAVY",
    *(f"msg_{name}_share" for name in _MQTT_MESSAGE_TYPES),
    "msg_OTHER_share",
    "qos0_share",
    "qos1_share",
    "keepalive_present",
    "keepalive_distinct_n",
    "keepalive_min",
    "keepalive_max",
)

_TCP_FEATURES: Final[tuple[str, ...]] = (
    "tcp_summary_present",
    "flow_truncated",
    "duration_s",
    "packet_n",
    "rate_pps",
    "fanout_hosts",
    "probe_pct",
    "data_pct",
    "targeted_port_n",
    "syn_pct",
    "synack_pct",
    "ack_pct",
    "psh_pct",
    "rst_pct",
    "fin_pct",
    "top_port",
    "top_port_pct",
    "distinct_ports",
    "distinct_hosts",
    "telnet_pct",
    "fanout_HIGH",
    "probe_HIGH",
    "data_HIGH",
    "ports_FEW",
    "ports_MANY",
    "top_port_is_23",
    "top_port_is_2323",
)

_FEATURES_BY_PROTO: Final[dict[str, tuple[str, ...]]] = {
    "coap": _COAP_FEATURES,
    "mqtt": _MQTT_FEATURES,
    "tcp": _TCP_FEATURES,
}

_FLOW_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"(?ms)^<FLOW_START>[ \t]*\n(?P<body>.*?)^<FLOW_END>[ \t]*(?=\n|\Z)"
)
_SUMMARY_BLOCK_RE: Final[re.Pattern[str]] = re.compile(
    r"(?ms)^<FLOW_SUMMARY>[ \t]*\n(?P<body>.*?)^<FLOW_SUMMARY_END>[ \t]*(?=\n|\Z)"
)
_PACKET_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^\[(?P<timestamp>-?\d+(?:\.\d+)?)s\]\s*\|\s*<(?P<protocol>[^>]+)>\s*\|(?P<tail>.*)$"
)
_BURST_RE: Final[re.Pattern[str]] = re.compile(r"<BURST:\s*(?P<count>\d+)\s+pkts>")
_ENDPOINT_PAIR_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?P<src>[^|]+?)\s*->\s*(?P<dst>[^|]+?)\s*\|"
)
_PORT_RE: Final[re.Pattern[str]] = re.compile(r":(?P<port>\d+)\.0$")
_LEN_RE: Final[re.Pattern[str]] = re.compile(
    r"\|\s*Len:\s*(?P<lo>\d+(?:\.\d+)?)(?:\s*-\s*(?P<hi>\d+(?:\.\d+)?))?"
)
_NUMBER: Final[str] = r"\d+(?:\.\d+)?"


@dataclass(frozen=True)
class _FlowBlock:
    """A line-anchored rendered flow body and the start index of its marker."""

    body: str
    start: int


@dataclass(frozen=True)
class _PacketLine:
    """The small subset of a rendered body line needed for CoAP parity features."""

    timestamp: float
    protocol: str
    burst: int
    src_host: str | None
    src_port: int | None
    dst_host: str | None
    dst_port: int | None
    length: float | None
    has_req: bool
    has_resp: bool


def candidate_feature_names(proto: str) -> list[str]:
    """Return a fresh, deterministic list of candidate feature names for ``proto``.

    The returned list is intentionally a copy so callers cannot mutate the module-level schema.
    Accepted protocol values are case-insensitive ``coap``, ``mqtt``, and ``tcp``.
    """

    return list(_FEATURES_BY_PROTO[_normalise_proto(proto)])


def extract_features(content: str, proto: str) -> dict[str, float]:
    """Extract the fixed parity-safe candidate vector from one rendered LLM input.

    Args:
        content: Full ``messages[0].content`` text, including prompt and rendered window.
        proto: Routed protocol: ``coap``, ``mqtt``, or ``tcp``.

    Returns:
        A regular insertion-ordered dict in exactly ``candidate_feature_names(proto)`` order.

    Raises:
        FeatureParseError: if framing is ambiguous/missing, or if a present formatter field is
            malformed.  It never falls back to prompt text, raw packet metadata, or recomputation of
            MQTT/TCP summary statistics.
    """

    normalised_proto = _normalise_proto(proto)
    text = _normalise_content(content)
    flow = _isolate_flow(text)

    if normalised_proto == "coap":
        values = _extract_coap(flow.body)
    else:
        summary = _attached_summary(text, flow.start)
        if normalised_proto == "mqtt":
            values = _extract_mqtt(summary, flow.body)
        else:
            values = _extract_tcp(summary, flow.body)

    names = _FEATURES_BY_PROTO[normalised_proto]
    unexpected = set(values).difference(names)
    missing = set(names).difference(values)
    if unexpected or missing:
        raise RuntimeError(
            f"internal {FEATURE_SCHEMA_VERSION} schema error for {normalised_proto}: "
            f"unexpected={sorted(unexpected)}, missing={sorted(missing)}"
        )
    # float() provides a narrow, stable public contract even if an internal helper used an int.
    return {name: float(values[name]) for name in names}


def _normalise_proto(proto: str) -> str:
    if not isinstance(proto, str):
        raise FeatureParseError(f"proto must be a string, got {type(proto).__name__}")
    normalised = proto.strip().lower()
    if normalised not in _FEATURES_BY_PROTO:
        raise FeatureParseError(
            f"unsupported protocol {proto!r}; expected one of {', '.join(_FEATURES_BY_PROTO)}"
        )
    return normalised


def _normalise_content(content: str) -> str:
    if not isinstance(content, str):
        raise FeatureParseError(f"content must be a string, got {type(content).__name__}")
    # Renderers use LF.  Accept CRLF capture exports without changing any feature semantics.
    return content.replace("\r\n", "\n").replace("\r", "\n")


def _isolate_flow(text: str) -> _FlowBlock:
    matches = list(_FLOW_BLOCK_RE.finditer(text))
    if len(matches) != 1:
        raise FeatureParseError(
            "expected exactly one line-anchored <FLOW_START>...<FLOW_END> block; "
            f"found {len(matches)}"
        )
    match = matches[0]
    return _FlowBlock(body=match.group("body"), start=match.start())


def _attached_summary(text: str, flow_start: int) -> str | None:
    """Return the concrete summary immediately before the selected flow, if any.

    Looking for an adjacent block is deliberate: prompts may mention ``<FLOW_SUMMARY>`` or even
    contain illustrative values, but the Go formatter writes the real block directly before
    ``<FLOW_START>``.  A present adjacent block must start with the formatter's duration line.
    """

    attached = [
        match
        for match in _SUMMARY_BLOCK_RE.finditer(text)
        if text[match.end() : flow_start].strip() == ""
    ]
    if len(attached) > 1:
        raise FeatureParseError("found multiple <FLOW_SUMMARY> blocks attached to one flow")
    if not attached:
        return None

    body = attached[0].group("body")
    if not body.startswith("duration="):
        raise FeatureParseError("attached <FLOW_SUMMARY> must begin with a duration= formatter line")
    return body


def _flow_truncated(body: str) -> float:
    return float("<TRUNCATED_DUE_TO_SIZE>" in body)


def _parse_body_lines(body: str) -> list[_PacketLine]:
    packets: list[_PacketLine] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or "<TRUNCATED_DUE_TO_SIZE>" in line:
            continue
        match = _PACKET_LINE_RE.fullmatch(line)
        if match is None:
            raise FeatureParseError(f"unrecognised rendered packet line: {raw_line!r}")

        burst_matches = list(_BURST_RE.finditer(line))
        if "<BURST:" in line and len(burst_matches) != 1:
            raise FeatureParseError(f"malformed burst annotation in packet line: {raw_line!r}")
        burst = int(burst_matches[0].group("count")) if burst_matches else 1
        if burst < 1:
            raise FeatureParseError(f"burst count must be positive in packet line: {raw_line!r}")

        tail = match.group("tail")
        src_host: str | None = None
        src_port: int | None = None
        dst_host: str | None = None
        dst_port: int | None = None
        endpoint_match = _ENDPOINT_PAIR_RE.match(tail)
        if endpoint_match is not None:
            src_host, src_port = _split_endpoint(endpoint_match.group("src"))
            dst_host, dst_port = _split_endpoint(endpoint_match.group("dst"))

        length_match = _LEN_RE.search(tail)
        length: float | None = None
        if length_match is not None:
            lo = float(length_match.group("lo"))
            hi_text = length_match.group("hi")
            # A burst-range line exposes endpoints of a range rather than an unseen exact size.
            # Its midpoint is the deterministic visible-only representative for a weighted statistic.
            length = (lo + float(hi_text)) / 2.0 if hi_text is not None else lo

        protocol = match.group("protocol")
        has_req = "<REQ>" in tail
        has_resp = "<RESP>" in tail
        if has_req and has_resp:
            raise FeatureParseError(f"packet line cannot be both <REQ> and <RESP>: {raw_line!r}")

        packets.append(
            _PacketLine(
                timestamp=float(match.group("timestamp")),
                protocol=protocol,
                burst=burst,
                src_host=src_host,
                src_port=src_port,
                dst_host=dst_host,
                dst_port=dst_port,
                length=length,
                has_req=has_req,
                has_resp=has_resp,
            )
        )
    return packets


def _split_endpoint(endpoint: str) -> tuple[str | None, int | None]:
    endpoint = endpoint.strip()
    if not endpoint:
        return None, None
    match = _PORT_RE.search(endpoint)
    if match is None:
        return endpoint, None
    host = endpoint[: match.start()].strip()
    return (host or None), int(match.group("port"))


def _extract_coap(body: str) -> dict[str, float]:
    packets = _parse_body_lines(body)
    n_lines = len(packets)
    visible_packet_n = sum(packet.burst for packet in packets)
    timestamps = [packet.timestamp for packet in packets]
    duration = max(timestamps) - min(timestamps) if len(timestamps) >= 2 else 0.0

    coap_packets = [packet for packet in packets if packet.protocol == "UDP:CoAP"]
    req_n = sum(packet.burst for packet in coap_packets if packet.has_req)
    resp_n = sum(packet.burst for packet in coap_packets if packet.has_resp)
    direction_other_n = sum(
        packet.burst for packet in coap_packets if not packet.has_req and not packet.has_resp
    )
    req_into_5683_n = sum(
        packet.burst
        for packet in coap_packets
        if packet.has_req and packet.dst_port == 5683
    )
    resp_into_5683_n = sum(
        packet.burst
        for packet in coap_packets
        if packet.has_resp and packet.dst_port == 5683
    )
    resp_from_5683_n = sum(
        packet.burst
        for packet in coap_packets
        if packet.has_resp and packet.src_port == 5683
    )

    request_clients = {
        (packet.src_host, packet.src_port)
        for packet in coap_packets
        if packet.has_req and packet.src_host is not None
    }
    src_hosts = {packet.src_host for packet in packets if packet.src_host is not None}
    dst_hosts = {packet.dst_host for packet in packets if packet.dst_host is not None}
    src_ports = {packet.src_port for packet in packets if packet.src_port is not None}
    dst_ports = {packet.dst_port for packet in packets if packet.dst_port is not None}

    weighted_lengths = [
        (packet.length, packet.burst) for packet in packets if packet.length is not None
    ]
    if weighted_lengths:
        length_n = sum(weight for _, weight in weighted_lengths)
        len_mean = sum(value * weight for value, weight in weighted_lengths) / length_n
        len_var = sum(weight * (value - len_mean) ** 2 for value, weight in weighted_lengths) / length_n
        len_min = min(value for value, _ in weighted_lengths)
        len_max = max(value for value, _ in weighted_lengths)
        len_std = math.sqrt(len_var)
    else:
        len_min = len_mean = len_std = len_max = math.nan

    burst_lines = sum(packet.burst > 1 for packet in packets)
    burst_packets = sum(packet.burst for packet in packets if packet.burst > 1)
    denominator = max(visible_packet_n, 1)
    return {
        "has_coap_marker": float(bool(coap_packets)),
        "flow_truncated": _flow_truncated(body),
        "visible_packet_n": float(visible_packet_n),
        "visible_line_n": float(n_lines),
        "visible_burst_line_n": float(burst_lines),
        "visible_duration_s": float(duration),
        "visible_rate_pps": float(visible_packet_n) / max(duration, 0.05),
        "req_n": float(req_n),
        "resp_n": float(resp_n),
        "req_into_5683_n": float(req_into_5683_n),
        "resp_into_5683_n": float(resp_into_5683_n),
        "resp_from_5683_n": float(resp_from_5683_n),
        "direction_other_n": float(direction_other_n),
        "resp_minus_req": float(resp_n - req_n),
        "resp_to_req": float(resp_n + 1) / float(req_n + 1),
        "resp_into_5683_share": float(resp_into_5683_n) / denominator,
        "resp_from_5683_share": float(resp_from_5683_n) / denominator,
        "req_into_5683_share": float(req_into_5683_n) / denominator,
        "one_sided_resp": float(req_n == 0 and resp_n > 0),
        "request_client_n": float(len(request_clients)),
        "visible_src_host_n": float(len(src_hosts)),
        "visible_dst_host_n": float(len(dst_hosts)),
        "visible_src_port_n": float(len(src_ports)),
        "visible_dst_port_n": float(len(dst_ports)),
        "burst_max": float(max((packet.burst for packet in packets), default=0)),
        "burst_mean": float(visible_packet_n) / n_lines if n_lines else 0.0,
        "burst_packet_share": float(burst_packets) / denominator,
        "len_min": float(len_min),
        "len_mean": float(len_mean),
        "len_std": float(len_std),
        "len_max": float(len_max),
    }


def _missing_summary_values(proto: str, body: str) -> dict[str, float]:
    names = _FEATURES_BY_PROTO[proto]
    presence_name = f"{proto}_summary_present"
    values = {name: math.nan for name in names}
    values[presence_name] = 0.0
    values["flow_truncated"] = _flow_truncated(body)
    return values


def _extract_mqtt(summary: str | None, body: str) -> dict[str, float]:
    if summary is None:
        return _missing_summary_values("mqtt", body)
    _validate_summary_kind(summary, expected="mqtt")
    duration_s, packet_n, rate_pps = _parse_duration_line(summary)

    tcp_len_values = _parse_mqtt_tcp_len(_summary_line(summary, "tcp_len:"))
    signal_line = _summary_line(summary, "signals:")
    rate_token = _signal_token(signal_line, "rate", {"NORMAL", "ELEVATED", "HIGH"})
    payload_token = _signal_token(signal_line, "payload", {"SMALL", "NORMAL", "LARGE"})
    tiny_token = _signal_token(signal_line, "tiny", {"LOW", "HIGH"})
    msg_token = _signal_token(signal_line, "msg", {"MIXED", "CONNECT-HEAVY"})

    msg_shares = _parse_msg_shares(_summary_line(summary, "msg_types:"), packet_n)
    qos0_share, qos1_share = _parse_qos_shares(_summary_line(summary, "qos:"), packet_n)
    keepalive_values = _parse_keepalive(_summary_line(summary, "qos:"))
    qos_line = _summary_line(summary, "qos:")
    fin_pct = _percent_field(qos_line, "FIN_rate")
    dup_pct = _percent_field(qos_line, "dup_rate")

    return {
        "mqtt_summary_present": 1.0,
        "flow_truncated": _flow_truncated(body),
        "duration_s": duration_s,
        "packet_n": packet_n,
        "rate_pps": rate_pps,
        "tcp_len_min": tcp_len_values["tcp_len_min"],
        "tcp_len_mean": tcp_len_values["tcp_len_mean"],
        "tcp_len_max": tcp_len_values["tcp_len_max"],
        "tiny_pct": tcp_len_values["tiny_pct"],
        "large_pct": tcp_len_values["large_pct"],
        "fin_pct": fin_pct,
        "dup_pct": dup_pct,
        "rate_ELEVATED": _dummy(rate_token, "ELEVATED"),
        "rate_HIGH": _dummy(rate_token, "HIGH"),
        "payload_SMALL": _dummy(payload_token, "SMALL"),
        "payload_LARGE": _dummy(payload_token, "LARGE"),
        "tiny_HIGH": _dummy(tiny_token, "HIGH"),
        "msg_CONNECT_HEAVY": _dummy(msg_token, "CONNECT-HEAVY"),
        **msg_shares,
        "qos0_share": qos0_share,
        "qos1_share": qos1_share,
        "keepalive_present": keepalive_values["keepalive_present"],
        "keepalive_distinct_n": keepalive_values["keepalive_distinct_n"],
        "keepalive_min": keepalive_values["keepalive_min"],
        "keepalive_max": keepalive_values["keepalive_max"],
    }


def _extract_tcp(summary: str | None, body: str) -> dict[str, float]:
    if summary is None:
        return _missing_summary_values("tcp", body)
    _validate_summary_kind(summary, expected="tcp")
    duration_s, packet_n, rate_pps = _parse_duration_line(summary)

    signal_line = _summary_line(summary, "signals:")
    fanout_token, fanout_hosts = _tcp_signal(signal_line, "fanout", {"LOW", "HIGH"}, r"\d+\s+dst")
    probe_token, probe_pct = _tcp_signal(signal_line, "probe", {"LOW", "HIGH"}, rf"{_NUMBER}%\s+SYN")
    data_token, data_pct = _tcp_signal(signal_line, "data", {"LOW", "HIGH"}, rf"{_NUMBER}%")
    ports_token, targeted_port_n = _tcp_signal(
        signal_line, "ports", {"SINGLE", "FEW", "MANY"}, r"\d+"
    )
    flags_line = _summary_line(summary, "flags:")
    dst_line = _summary_line(summary, "dst:")
    dst_values = _parse_tcp_dst(dst_line)

    top_port = dst_values["top_port"]
    return {
        "tcp_summary_present": 1.0,
        "flow_truncated": _flow_truncated(body),
        "duration_s": duration_s,
        "packet_n": packet_n,
        "rate_pps": rate_pps,
        "fanout_hosts": fanout_hosts,
        "probe_pct": probe_pct,
        "data_pct": data_pct,
        "targeted_port_n": targeted_port_n,
        "syn_pct": _percent_field(flags_line, "SYN"),
        "synack_pct": _percent_field(flags_line, "SYN-ACK"),
        "ack_pct": _percent_field(flags_line, "ACK"),
        "psh_pct": _percent_field(flags_line, "PSH"),
        "rst_pct": _percent_field(flags_line, "RST"),
        "fin_pct": _percent_field(flags_line, "FIN"),
        "top_port": top_port,
        "top_port_pct": dst_values["top_port_pct"],
        "distinct_ports": dst_values["distinct_ports"],
        "distinct_hosts": dst_values["distinct_hosts"],
        "telnet_pct": dst_values["telnet_pct"],
        "fanout_HIGH": _dummy(fanout_token, "HIGH"),
        "probe_HIGH": _dummy(probe_token, "HIGH"),
        "data_HIGH": _dummy(data_token, "HIGH"),
        "ports_FEW": _dummy(ports_token, "FEW"),
        "ports_MANY": _dummy(ports_token, "MANY"),
        "top_port_is_23": _port_indicator(top_port, 23),
        "top_port_is_2323": _port_indicator(top_port, 2323),
    }


def _validate_summary_kind(summary: str, expected: str) -> None:
    """Reject an explicitly wrong formatter summary while allowing partial historical summaries."""

    has_mqtt_only = any(
        _summary_line(summary, prefix) is not None for prefix in ("msg_types:", "tcp_len:", "qos:")
    )
    has_tcp_only = any(_summary_line(summary, prefix) is not None for prefix in ("flags:", "dst:"))
    if expected == "mqtt" and has_tcp_only and not has_mqtt_only:
        raise FeatureParseError("attached summary is TCP-shaped, not MQTT-shaped")
    if expected == "tcp" and has_mqtt_only and not has_tcp_only:
        raise FeatureParseError("attached summary is MQTT-shaped, not TCP-shaped")


def _summary_line(summary: str, prefix: str) -> str | None:
    lines = [line.strip() for line in summary.splitlines() if line.strip().startswith(prefix)]
    if len(lines) > 1:
        raise FeatureParseError(f"summary has duplicate {prefix!r} lines")
    return lines[0] if lines else None


def _parse_duration_line(summary: str) -> tuple[float, float, float]:
    line = _summary_line(summary, "duration=")
    if line is None:
        raise FeatureParseError("attached summary is missing its duration= line")
    match = re.fullmatch(
        rf"duration=(?P<duration>{_NUMBER})s\s*\|\s*packets=(?P<packets>\d+)\s*\|\s*"
        rf"rate=(?P<rate>{_NUMBER})\s+pkts/s",
        line,
    )
    if match is None:
        raise FeatureParseError(f"malformed formatter duration line: {line!r}")
    return (
        float(match.group("duration")),
        float(match.group("packets")),
        float(match.group("rate")),
    )


def _parse_mqtt_tcp_len(line: str | None) -> dict[str, float]:
    names = ("tcp_len_min", "tcp_len_mean", "tcp_len_max", "tiny_pct", "large_pct")
    if line is None:
        return {name: math.nan for name in names}
    match = re.fullmatch(
        rf"tcp_len:\s*min=(?P<minimum>{_NUMBER})\s+mean=(?P<mean>{_NUMBER})\s+"
        rf"max=(?P<maximum>{_NUMBER})\s*\|\s*tiny\(<10\)=(?P<tiny>{_NUMBER})%\s+"
        rf"large\(>500\)=(?P<large>{_NUMBER})%",
        line,
    )
    if match is None:
        raise FeatureParseError(f"malformed MQTT tcp_len line: {line!r}")
    return {
        "tcp_len_min": float(match.group("minimum")),
        "tcp_len_mean": float(match.group("mean")),
        "tcp_len_max": float(match.group("maximum")),
        "tiny_pct": float(match.group("tiny")),
        "large_pct": float(match.group("large")),
    }


def _signal_token(line: str | None, field: str, allowed: set[str]) -> str | None:
    if line is None or f"{field}=" not in line:
        return None
    # rate/payload/tiny carry their rendered numeric evidence in parentheses, while the final
    # MQTT ``msg=`` token intentionally has no parenthetical value in formatter.go.
    match = re.search(
        rf"\b{re.escape(field)}=(?P<token>[A-Z-]+)(?=\(|\s*(?:\||$))", line
    )
    if match is None:
        raise FeatureParseError(f"malformed {field}= signal in {line!r}")
    token = match.group("token")
    if token not in allowed:
        raise FeatureParseError(f"unsupported {field}= signal {token!r} in {line!r}")
    return token


def _dummy(token: str | None, active: str) -> float:
    return math.nan if token is None else float(token == active)


def _parse_msg_shares(line: str | None, packet_n: float) -> dict[str, float]:
    names = [*(f"msg_{name}_share" for name in _MQTT_MESSAGE_TYPES), "msg_OTHER_share"]
    if line is None:
        return {name: math.nan for name in names}
    payload = line.removeprefix("msg_types:").strip()
    if not payload:
        return {name: math.nan for name in names}

    counts: dict[str, int] = {}
    for item in payload.split(","):
        match = re.fullmatch(r"\s*(?P<name>[A-Z0-9_-]+)=(?P<count>\d+)\(\d+%\)\s*", item)
        if match is None:
            raise FeatureParseError(f"malformed msg_types item: {item!r}")
        name = match.group("name")
        counts[name] = counts.get(name, 0) + int(match.group("count"))

    n = int(packet_n)
    if n < 0 or float(n) != packet_n:
        raise FeatureParseError(f"packet_n must be a non-negative integer, got {packet_n!r}")
    if sum(counts.values()) > n:
        raise FeatureParseError("msg_types counts exceed rendered packet_n")
    if n == 0:
        return {name: 0.0 for name in names}

    values = {f"msg_{name}_share": counts.get(name, 0) / n for name in _MQTT_MESSAGE_TYPES}
    # The formatter may introduce a valid MQTT type absent from parity_v1's frozen vocabulary.
    # Preserve it as the explicit, non-negative residual rather than adding a schema-changing column.
    values["msg_OTHER_share"] = max(0.0, 1.0 - sum(values.values()))
    return {name: float(values[name]) for name in names}


def _parse_qos_shares(line: str | None, packet_n: float) -> tuple[float, float]:
    if line is None:
        return math.nan, math.nan
    match = re.search(r"\bqos:\s*\{(?P<body>[^}]*)\}", line)
    if match is None:
        raise FeatureParseError(f"malformed qos distribution in {line!r}")
    payload = match.group("body").strip()
    counts: dict[int, int] = {}
    if payload:
        for item in payload.split(","):
            entry = re.fullmatch(r"\s*(?P<qos>\d+)\s*:\s*(?P<count>\d+)\s*", item)
            if entry is None:
                raise FeatureParseError(f"malformed qos item: {item!r}")
            qos = int(entry.group("qos"))
            counts[qos] = counts.get(qos, 0) + int(entry.group("count"))

    n = int(packet_n)
    if n < 0 or float(n) != packet_n:
        raise FeatureParseError(f"packet_n must be a non-negative integer, got {packet_n!r}")
    if sum(counts.values()) > n:
        raise FeatureParseError("qos counts exceed rendered packet_n")
    if n == 0:
        return 0.0, 0.0
    return counts.get(0, 0) / n, counts.get(1, 0) / n


def _parse_keepalive(line: str | None) -> dict[str, float]:
    names = ("keepalive_present", "keepalive_distinct_n", "keepalive_min", "keepalive_max")
    if line is None:
        return {name: math.nan for name in names}
    match = re.search(r"\bkeepalive=(?P<value>none|\[[^\]]*\])(?=\s*\||\s*$)", line)
    if match is None:
        if "keepalive=" in line:
            raise FeatureParseError(f"malformed keepalive value in {line!r}")
        return {name: math.nan for name in names}
    value = match.group("value")
    if value == "none":
        return {
            "keepalive_present": 0.0,
            "keepalive_distinct_n": 0.0,
            "keepalive_min": math.nan,
            "keepalive_max": math.nan,
        }

    inside = value[1:-1].strip()
    if not inside:
        values: list[int] = []
    else:
        values = []
        for item in inside.split(","):
            if re.fullmatch(r"\s*\d+\s*", item) is None:
                raise FeatureParseError(f"malformed keepalive item: {item!r}")
            parsed = int(item)
            if parsed <= 0:
                raise FeatureParseError("keepalive values must be nonzero")
            values.append(parsed)
    values = sorted(set(values))
    if not values:
        return {
            "keepalive_present": 0.0,
            "keepalive_distinct_n": 0.0,
            "keepalive_min": math.nan,
            "keepalive_max": math.nan,
        }
    return {
        "keepalive_present": 1.0,
        "keepalive_distinct_n": float(len(values)),
        "keepalive_min": float(values[0]),
        "keepalive_max": float(values[-1]),
    }


def _percent_field(line: str | None, field: str) -> float:
    if line is None or f"{field}=" not in line:
        return math.nan
    match = re.search(rf"(?:^|[\s:]){re.escape(field)}=(?P<value>{_NUMBER})%", line)
    if match is None:
        raise FeatureParseError(f"malformed {field}= percentage in {line!r}")
    return float(match.group("value"))


def _tcp_signal(
    line: str | None,
    field: str,
    allowed: set[str],
    value_pattern: str,
) -> tuple[str | None, float]:
    if line is None or f"{field}=" not in line:
        return None, math.nan
    match = re.search(
        rf"\b{re.escape(field)}=(?P<token>[A-Z-]+)\((?P<value>{value_pattern})\)", line
    )
    if match is None:
        raise FeatureParseError(f"malformed {field}= TCP signal in {line!r}")
    token = match.group("token")
    if token not in allowed:
        raise FeatureParseError(f"unsupported {field}= TCP signal {token!r} in {line!r}")
    # Each value pattern has one leading numeric component; use that rather than recomputing it.
    number = re.match(_NUMBER, match.group("value"))
    if number is None:  # defensive: all supplied value patterns begin with a number
        raise RuntimeError(f"internal value pattern does not begin with a number: {value_pattern!r}")
    return token, float(number.group(0))


def _parse_tcp_dst(line: str | None) -> dict[str, float]:
    names = ("top_port", "top_port_pct", "distinct_ports", "distinct_hosts", "telnet_pct")
    if line is None:
        return {name: math.nan for name in names}
    match = re.fullmatch(
        rf"dst:\s*top_port=(?P<top_port>\d+)\((?P<top_port_pct>{_NUMBER})%\)\s+"
        rf"distinct_ports=(?P<distinct_ports>\d+)\s+distinct_hosts=(?P<distinct_hosts>\d+)\s+"
        rf"telnet=(?P<telnet_pct>{_NUMBER})%",
        line,
    )
    if match is None:
        raise FeatureParseError(f"malformed TCP dst line: {line!r}")
    return {name: float(match.group(name)) for name in names}


def _port_indicator(top_port: float, expected: int) -> float:
    return math.nan if math.isnan(top_port) else float(top_port == expected)


__all__ = [
    "FEATURE_SCHEMA_VERSION",
    "FeatureParseError",
    "candidate_feature_names",
    "extract_features",
]
