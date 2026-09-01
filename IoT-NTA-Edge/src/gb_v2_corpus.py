"""Strict campaign-corpus contract for the deployment-robust GB-v2 arm.

The robust arm must learn from *independent traffic campaigns*, not from shuffled neighbouring
windows.  This module is the only supported ingress for newly collected MQTT/TCP campaign rows.  It
does not generate traffic and it never reads or rewrites the frozen ``data/*_{train,val,test}.jsonl``
splits.

JSONL schema (``gb_robust_v2_campaign_v1``)
------------------------------------------------
Every non-blank line is exactly one object with these keys::

    {
      "schema_version": "gb_robust_v2_campaign_v1",
      "campaign_id": "mqtt-dos-r4000-rep01",
      "window_id": "mqtt-dos-r4000-rep01-w0001",
      "split": "train",                 # train | val | confirm
      "proto": "mqtt",                  # mqtt | tcp
      "intended_label": "MQTT DoS",
      "messages": [{"role": "user", "content": "...<FLOW_SUMMARY>..."}],
      "generator": {"name": "mqtt-flood", "version": "...", "seed": 101},
      "config": {
        "cell_id": "mqtt-dos-r4000",
        "partition_policy": "shared",   # shared | confirm_only
        "parameters": {"requested_rate": 4000, "clients": 7}
      },
      "hashes": {
        "content_sha256": "...",
        "flow_sha256": "...",
        "config_sha256": "...",
        "source_component_sha256s": ["..."]
      }
    }

``config_sha256`` covers canonical JSON for the whole ``config`` object, but deliberately not the
campaign seed.  Therefore independent replicate campaigns may use the same configuration cell in
different partitions.  Conversely, campaign/window identity, exact prompt content, canonical bare
flow, and every raw-source component are forbidden from crossing partitions.  ``confirm_only``
configuration cells may occur only in ``confirm`` and are never development data.

The loader returns baseline-compatible dictionaries with ``proto``, ``content``, and ``gt`` plus
``campaign_id`` and ``partition`` for grouped fitting.  All validation is fail-closed: malformed or
ambiguous provenance raises :class:`CorpusValidationError` before any row is returned.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Iterable, Sequence

from gb_features import FeatureParseError, extract_features


SCHEMA_VERSION = "gb_robust_v2_campaign_v1"
PARTITIONS = ("train", "val", "confirm")
PROTOCOLS = ("mqtt", "tcp")
PARTITION_POLICIES = ("shared", "confirm_only")

LABELS_BY_PROTO: dict[str, tuple[str, ...]] = {
    "mqtt": ("Benign", "MQTT DoS", "MQTT Malformed Data"),
    "tcp": ("TCP Scan", "Telnet Brute Force"),
}

_TOP_LEVEL_KEYS = {
    "schema_version",
    "campaign_id",
    "window_id",
    "split",
    "proto",
    "intended_label",
    "messages",
    "generator",
    "config",
    "hashes",
}
_GENERATOR_KEYS = {"name", "version", "seed"}
_CONFIG_KEYS = {"cell_id", "partition_policy", "parameters"}
_HASH_KEYS = {
    "content_sha256",
    "flow_sha256",
    "config_sha256",
    "source_component_sha256s",
}
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FLOW_BLOCK_RE = re.compile(
    r"(?ms)^<FLOW_START>[ \t]*\n.*?^<FLOW_END>[ \t]*(?=\n|\Z)"
)


class CorpusValidationError(RuntimeError):
    """A fail-closed schema, semantics, provenance, or leakage violation."""


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as exc:
        raise CorpusValidationError(f"value is not finite canonical JSON: {exc}") from exc


def config_sha256(config: dict[str, Any]) -> str:
    """Return the declared canonical hash for a strict v2 configuration cell."""

    return _sha256_text(_canonical_json(config))


def content_sha256(content: str) -> str:
    """Hash the exact UTF-8 prompt/window content (no whitespace normalisation)."""

    if not isinstance(content, str):
        raise CorpusValidationError("content must be a string")
    return _sha256_text(content)


def _normalise_newlines(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n")


def canonical_flow_block(content: str) -> str:
    """Isolate exactly one line-anchored rendered flow block for leakage hashing."""

    normalised = _normalise_newlines(content)
    matches = list(_FLOW_BLOCK_RE.finditer(normalised))
    if len(matches) != 1:
        raise CorpusValidationError(
            f"content must contain exactly one line-anchored FLOW block, found {len(matches)}"
        )
    return matches[0].group(0)


def flow_sha256(content: str) -> str:
    """Hash the newline-normalised bare ``<FLOW_START>``/``<FLOW_END>`` component."""

    return _sha256_text(canonical_flow_block(content))


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CorpusValidationError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise CorpusValidationError(f"non-finite JSON number {value!r} is forbidden")


def _exact_keys(value: Any, expected: set[str], field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CorpusValidationError(f"{field} must be an object")
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise CorpusValidationError(f"{field} keys mismatch: missing={missing}, extra={extra}")
    return value


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise CorpusValidationError(
            f"{field} must match {_ID_RE.pattern!r} (lower-case stable identifier)"
        )
    return value


def _nonempty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise CorpusValidationError(f"{field} must be a non-empty, trimmed string")
    return value


def _sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise CorpusValidationError(f"{field} must be a lower-case SHA-256 hex digest")
    return value


def _validate_json_tree(value: Any, field: str) -> None:
    """Reject exotic/non-finite parameter values even for programmatically constructed rows."""

    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CorpusValidationError(f"{field} contains a non-finite number")
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _validate_json_tree(item, f"{field}[{idx}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise CorpusValidationError(f"{field} has a non-string or empty key")
            _validate_json_tree(item, f"{field}.{key}")
        return
    raise CorpusValidationError(f"{field} contains unsupported value type {type(value).__name__}")


def _bit(features: dict[str, float], name: str) -> int:
    value = features[name]
    if value not in (0.0, 1.0):
        raise CorpusValidationError(f"semantic feature {name} is not binary: {value!r}")
    return int(value)


def _validate_mqtt_semantics(features: dict[str, float]) -> str:
    if _bit(features, "mqtt_summary_present") != 1:
        raise CorpusValidationError("MQTT campaign row is missing its attached FLOW_SUMMARY")

    rate_elevated = _bit(features, "rate_ELEVATED")
    rate_high = _bit(features, "rate_HIGH")
    payload_small = _bit(features, "payload_SMALL")
    payload_large = _bit(features, "payload_LARGE")
    tiny_high = _bit(features, "tiny_HIGH")
    if rate_elevated + rate_high > 1 or payload_small + payload_large > 1:
        raise CorpusValidationError("MQTT summary contains mutually incompatible signal tokens")

    # Enforce byte-identical formatter cut points, rather than trusting a hand-authored token.
    rate = features["rate_pps"]
    expected_rate = "HIGH" if rate >= 150 else "ELEVATED" if rate >= 53 else "NORMAL"
    observed_rate = "HIGH" if rate_high else "ELEVATED" if rate_elevated else "NORMAL"
    payload_mean = features["tcp_len_mean"]
    expected_payload = "SMALL" if payload_mean < 90 else "LARGE" if payload_mean >= 500 else "NORMAL"
    observed_payload = "SMALL" if payload_small else "LARGE" if payload_large else "NORMAL"
    expected_tiny = int(features["tiny_pct"] >= 7)
    if observed_rate != expected_rate:
        raise CorpusValidationError(
            f"MQTT rate token {observed_rate} disagrees with {rate:g} pkt/s ({expected_rate})"
        )
    if observed_payload != expected_payload:
        raise CorpusValidationError(
            f"MQTT payload token {observed_payload} disagrees with mean {payload_mean:g}B "
            f"({expected_payload})"
        )
    if tiny_high != expected_tiny:
        raise CorpusValidationError(
            f"MQTT tiny token disagrees with tiny={features['tiny_pct']:g}% at the 7% cut"
        )

    return (
        f"rate={observed_rate}|payload={observed_payload}|"
        f"tiny={'HIGH' if tiny_high else 'LOW'}"
    )


def _validate_tcp_semantics(features: dict[str, float]) -> str:
    if _bit(features, "tcp_summary_present") != 1:
        raise CorpusValidationError("TCP campaign row is missing its attached FLOW_SUMMARY")

    fanout_high = _bit(features, "fanout_HIGH")
    probe_high = _bit(features, "probe_HIGH")
    data_high = _bit(features, "data_HIGH")
    ports_few = _bit(features, "ports_FEW")
    ports_many = _bit(features, "ports_MANY")
    if ports_few + ports_many > 1:
        raise CorpusValidationError("TCP summary contains mutually incompatible ports tokens")

    # These are the deployed Go formatter's exact thresholds.
    expected_fanout = int(features["fanout_hosts"] >= 4)
    expected_probe = int(features["probe_pct"] >= 40)
    expected_data = int(features["data_pct"] >= 20)
    port_n = features["targeted_port_n"]
    expected_ports = "MANY" if port_n > 5 else "FEW" if port_n > 1 else "SINGLE"
    observed_ports = "MANY" if ports_many else "FEW" if ports_few else "SINGLE"
    checks = (
        (fanout_high, expected_fanout, "fanout", features["fanout_hosts"], "4 hosts"),
        (probe_high, expected_probe, "probe", features["probe_pct"], "40%"),
        (data_high, expected_data, "data", features["data_pct"], "20%"),
    )
    for observed, expected, name, number, cut in checks:
        if observed != expected:
            raise CorpusValidationError(
                f"TCP {name} token disagrees with {number:g} at deployed cut {cut}"
            )
    if observed_ports != expected_ports:
        raise CorpusValidationError(
            f"TCP ports token {observed_ports} disagrees with {port_n:g} targeted ports "
            f"({expected_ports})"
        )
    if features["distinct_hosts"] != features["fanout_hosts"]:
        raise CorpusValidationError("TCP summary disagrees between fanout and distinct_hosts")
    if features["distinct_ports"] != features["targeted_port_n"]:
        raise CorpusValidationError("TCP summary disagrees between ports and distinct_ports")

    top_port = (
        "23"
        if _bit(features, "top_port_is_23")
        else "2323"
        if _bit(features, "top_port_is_2323")
        else "OTHER"
    )
    return (
        f"fanout={'HIGH' if fanout_high else 'LOW'}|"
        f"probe={'HIGH' if probe_high else 'LOW'}|"
        f"data={'HIGH' if data_high else 'LOW'}|ports={observed_ports}|top_port={top_port}"
    )


def _validate_semantics(proto: str, content: str) -> str:
    """Validate the rendered representation and return a descriptive signal profile.

    Ground truth deliberately does not participate here.  A campaign's label comes from its
    capture provenance, so a valid hard negative (or a representation-confounded attack) may have
    any signal profile.  The checks below only prove that the text tokens agree with the deployed
    numeric cut points.
    """

    try:
        features = extract_features(content, proto)
    except FeatureParseError as exc:
        raise CorpusValidationError(f"parity_v1 feature extraction failed: {exc}") from exc
    if proto == "mqtt":
        return _validate_mqtt_semantics(features)
    return _validate_tcp_semantics(features)


def _validate_record(row: Any, source: str, line: int) -> dict[str, Any]:
    prefix = f"{source}:{line}"
    try:
        record = _exact_keys(row, _TOP_LEVEL_KEYS, "record")
        if record["schema_version"] != SCHEMA_VERSION:
            raise CorpusValidationError(
                f"schema_version must be {SCHEMA_VERSION!r}, got {record['schema_version']!r}"
            )
        campaign_id = _identifier(record["campaign_id"], "campaign_id")
        window_id = _identifier(record["window_id"], "window_id")
        partition = record["split"]
        if partition not in PARTITIONS:
            raise CorpusValidationError(f"split must be one of {PARTITIONS}, got {partition!r}")
        proto = record["proto"]
        if proto not in PROTOCOLS:
            raise CorpusValidationError(f"proto must be one of {PROTOCOLS}, got {proto!r}")
        label = record["intended_label"]
        if label not in LABELS_BY_PROTO[proto]:
            raise CorpusValidationError(
                f"intended_label {label!r} is invalid for {proto}; expected {LABELS_BY_PROTO[proto]}"
            )

        messages = record["messages"]
        if not isinstance(messages, list) or len(messages) != 1:
            raise CorpusValidationError("messages must contain exactly one user message")
        message = _exact_keys(messages[0], {"role", "content"}, "messages[0]")
        if message["role"] != "user":
            raise CorpusValidationError("messages[0].role must be 'user'")
        content = _nonempty_string(message["content"], "messages[0].content")

        generator = _exact_keys(record["generator"], _GENERATOR_KEYS, "generator")
        _nonempty_string(generator["name"], "generator.name")
        _nonempty_string(generator["version"], "generator.version")
        seed = generator["seed"]
        if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
            raise CorpusValidationError("generator.seed must be a non-negative integer")

        config = _exact_keys(record["config"], _CONFIG_KEYS, "config")
        _identifier(config["cell_id"], "config.cell_id")
        policy = config["partition_policy"]
        if policy not in PARTITION_POLICIES:
            raise CorpusValidationError(
                f"config.partition_policy must be one of {PARTITION_POLICIES}, got {policy!r}"
            )
        if not isinstance(config["parameters"], dict) or not config["parameters"]:
            raise CorpusValidationError("config.parameters must be a non-empty object")
        _validate_json_tree(config["parameters"], "config.parameters")
        if policy == "confirm_only" and partition != "confirm":
            raise CorpusValidationError("confirm_only configuration cells may occur only in confirm")

        hashes = _exact_keys(record["hashes"], _HASH_KEYS, "hashes")
        declared_content = _sha256(hashes["content_sha256"], "hashes.content_sha256")
        declared_flow = _sha256(hashes["flow_sha256"], "hashes.flow_sha256")
        declared_config = _sha256(hashes["config_sha256"], "hashes.config_sha256")
        sources = hashes["source_component_sha256s"]
        if not isinstance(sources, list) or not sources:
            raise CorpusValidationError("hashes.source_component_sha256s must be a non-empty list")
        source_hashes = [
            _sha256(value, f"hashes.source_component_sha256s[{idx}]")
            for idx, value in enumerate(sources)
        ]
        if len(set(source_hashes)) != len(source_hashes):
            raise CorpusValidationError("hashes.source_component_sha256s contains duplicates")
        if source_hashes != sorted(source_hashes):
            raise CorpusValidationError("hashes.source_component_sha256s must be sorted")

        actual_content = content_sha256(content)
        actual_flow = flow_sha256(content)
        actual_config = config_sha256(config)
        if declared_content != actual_content:
            raise CorpusValidationError("declared content_sha256 does not match messages[0].content")
        if declared_flow != actual_flow:
            raise CorpusValidationError("declared flow_sha256 does not match the canonical FLOW block")
        if declared_config != actual_config:
            raise CorpusValidationError("declared config_sha256 does not match canonical config JSON")

        representation_profile = _validate_semantics(proto, content)
        return {
            "proto": proto,
            "content": content,
            "gt": label,
            "campaign_id": campaign_id,
            "partition": partition,
            "window_id": window_id,
            "generator": deepcopy(generator),
            "config": deepcopy(config),
            "config_hash": actual_config,
            "content_hash": actual_content,
            "flow_hash": actual_flow,
            "source_component_hashes": tuple(source_hashes),
            # Audit-only description of the rendered tokens.  It is never used as ground truth.
            "representation_profile": representation_profile,
            "source": source,
            "line": line,
        }
    except CorpusValidationError as exc:
        if str(exc).startswith(f"{prefix}:"):
            raise
        raise CorpusValidationError(f"{prefix}: {exc}") from exc


def _coerce_paths(paths: str | Path | Iterable[str | Path]) -> list[Path]:
    if isinstance(paths, (str, Path)):
        result = [Path(paths)]
    else:
        result = [Path(path) for path in paths]
    if not result:
        raise CorpusValidationError("at least one campaign JSONL path is required")
    resolved = [path.resolve() for path in result]
    if len(set(resolved)) != len(resolved):
        raise CorpusValidationError("the same campaign JSONL path was supplied more than once")
    return result


def _read_rows(paths: str | Path | Iterable[str | Path]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in _coerce_paths(paths):
        if not path.is_file():
            raise CorpusValidationError(f"missing campaign JSONL file: {path}")
        try:
            with path.open("r", encoding="utf-8", newline="") as handle:
                for lineno, line in enumerate(handle, 1):
                    if not line.strip():
                        raise CorpusValidationError(f"{path}:{lineno}: blank JSONL lines are forbidden")
                    try:
                        raw = json.loads(
                            line,
                            object_pairs_hook=_strict_object,
                            parse_constant=_reject_json_constant,
                        )
                    except json.JSONDecodeError as exc:
                        raise CorpusValidationError(
                            f"{path}:{lineno}: invalid JSON: {exc.msg} at column {exc.colno}"
                        ) from exc
                    rows.append(_validate_record(raw, str(path), lineno))
        except UnicodeDecodeError as exc:
            raise CorpusValidationError(f"{path}: campaign JSONL must be valid UTF-8") from exc
    if not rows:
        raise CorpusValidationError("campaign corpus contains no rows")
    return rows


def _locations(rows: Sequence[dict[str, Any]]) -> str:
    return ", ".join(f"{row['source']}:{row['line']}" for row in rows[:4])


def _reject_cross_partition(
    rows: Sequence[dict[str, Any]], field: str, display: str
) -> None:
    grouped: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[row[field]].append(row)
    for identity, group in grouped.items():
        partitions = {row["partition"] for row in group}
        if len(partitions) > 1:
            short = str(identity)[:16]
            raise CorpusValidationError(
                f"{display} {short!r} crosses partitions {sorted(partitions)}: {_locations(group)}"
            )


def _audit_rows(
    rows: list[dict[str, Any]], required_partitions: Iterable[str] | None
) -> dict[str, Any]:
    required = set(required_partitions or ())
    unknown_required = required.difference(PARTITIONS)
    if unknown_required:
        raise CorpusValidationError(f"unknown required partitions: {sorted(unknown_required)}")
    present = {row["partition"] for row in rows}
    missing = required - present
    if missing:
        raise CorpusValidationError(f"campaign corpus is missing required partitions: {sorted(missing)}")

    campaigns: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        campaigns[row["campaign_id"]].append(row)
    for campaign_id, group in campaigns.items():
        invariant_fields = (
            "partition",
            "proto",
            "gt",
            "generator",
            "config_hash",
            "source_component_hashes",
        )
        for field in invariant_fields:
            values = {_canonical_json(row[field]) for row in group}
            if len(values) != 1:
                raise CorpusValidationError(
                    f"campaign_id {campaign_id!r} mixes {field} values: {_locations(group)}"
                )

    # Window IDs are immutable corpus identities, not merely per-campaign counters.
    by_window: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_window[row["window_id"]].append(row)
    duplicate_windows = {key: value for key, value in by_window.items() if len(value) > 1}
    if duplicate_windows:
        key, group = next(iter(duplicate_windows.items()))
        raise CorpusValidationError(f"duplicate window_id {key!r}: {_locations(group)}")

    _reject_cross_partition(rows, "campaign_id", "campaign_id")
    _reject_cross_partition(rows, "content_hash", "exact content hash")
    _reject_cross_partition(rows, "flow_hash", "bare-flow hash")

    source_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        for component in row["source_component_hashes"]:
            source_rows[component].append(row)
    for component, group in source_rows.items():
        partitions = {row["partition"] for row in group}
        campaign_ids = {row["campaign_id"] for row in group}
        if len(partitions) > 1:
            raise CorpusValidationError(
                f"raw-source component {component[:16]!r} crosses partitions "
                f"{sorted(partitions)}: {_locations(group)}"
            )
        if len(campaign_ids) > 1:
            raise CorpusValidationError(
                f"raw-source component {component[:16]!r} is assigned to multiple campaign_ids "
                f"{sorted(campaign_ids)}"
            )

    for identity_field, display in (("content_hash", "content"), ("flow_hash", "bare flow")):
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            grouped[row[identity_field]].append(row)
        for digest, group in grouped.items():
            labels = {row["gt"] for row in group}
            protos = {row["proto"] for row in group}
            if len(labels) > 1 or len(protos) > 1:
                raise CorpusValidationError(
                    f"duplicate {display} {digest[:16]!r} has conflicting proto/labels: "
                    f"{_locations(group)}"
                )

    configs: dict[str, list[dict[str, Any]]] = defaultdict(list)
    cells: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        configs[row["config_hash"]].append(row)
        cells[row["config"]["cell_id"]].append(row)
    for cell_id, group in cells.items():
        hashes = {row["config_hash"] for row in group}
        policies = {row["config"]["partition_policy"] for row in group}
        if len(hashes) != 1 or len(policies) != 1:
            raise CorpusValidationError(
                f"configuration cell_id {cell_id!r} maps to mixed configs/policies: {_locations(group)}"
            )
        if "confirm_only" in policies and {row["partition"] for row in group} != {"confirm"}:
            raise CorpusValidationError(
                f"confirm_only cell_id {cell_id!r} leaked into a development partition"
            )

    partition_counts = Counter(row["partition"] for row in rows)
    protocol_counts = Counter(row["proto"] for row in rows)
    label_counts = Counter(row["gt"] for row in rows)
    representation_profiles: dict[str, dict[str, dict[str, int]]] = {}
    for proto in PROTOCOLS:
        by_label: dict[str, dict[str, int]] = {}
        for label in LABELS_BY_PROTO[proto]:
            counts = Counter(
                row["representation_profile"]
                for row in rows
                if row["proto"] == proto and row["gt"] == label
            )
            if counts:
                by_label[label] = dict(sorted(counts.items()))
        if by_label:
            representation_profiles[proto] = by_label
    config_overlap = {
        digest: sorted({row["partition"] for row in group})
        for digest, group in configs.items()
        if len({row["partition"] for row in group}) > 1
    }
    duplicate_content_within_partition = sum(
        1
        for group in (
            [row for row in rows if row["content_hash"] == digest]
            for digest in {row["content_hash"] for row in rows}
        )
        if len(group) > 1
    )
    fingerprint_rows = sorted(
        f"{row['campaign_id']}\0{row['window_id']}\0{row['partition']}\0"
        f"{row['content_hash']}\0{row['config_hash']}"
        for row in rows
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "pass": True,
        "rows": len(rows),
        "campaigns": len(campaigns),
        "partitions": dict(sorted(partition_counts.items())),
        "protocols": dict(sorted(protocol_counts.items())),
        "labels": dict(sorted(label_counts.items())),
        # Descriptive disclosure only: profiles are never accepted as a source of labels.
        "representation_profiles_by_ground_truth": representation_profiles,
        "configuration_cells": len(cells),
        "configuration_hashes": len(configs),
        "configuration_overlap_across_partitions": config_overlap,
        "confirm_only_cells": sorted(
            cell_id
            for cell_id, group in cells.items()
            if group[0]["config"]["partition_policy"] == "confirm_only"
        ),
        "duplicate_content_within_partition": duplicate_content_within_partition,
        "corpus_fingerprint": _sha256_text("\n".join(fingerprint_rows)),
    }


def audit_campaign_corpus(
    paths: str | Path | Iterable[str | Path],
    *,
    required_partitions: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Validate campaign JSONL files and return a deterministic leakage/provenance report."""

    return _audit_rows(_read_rows(paths), required_partitions)


def load_campaign_corpus(
    paths: str | Path | Iterable[str | Path],
    *,
    required_partitions: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """Validate then return grouped-training rows; no partial data escape on failure.

    The primary row contract is ``proto/content/gt/campaign_id/partition``.  ``confirm`` rows may be
    loaded for provenance accounting, but a trainer must withhold them from all selection/fitting.
    """

    rows = _read_rows(paths)
    _audit_rows(rows, required_partitions)
    return rows


def build_campaign_record(
    *,
    campaign_id: str,
    window_id: str,
    split: str,
    proto: str,
    intended_label: str,
    content: str,
    generator_name: str,
    generator_version: str,
    generator_seed: int,
    cell_id: str,
    partition_policy: str,
    parameters: dict[str, Any],
    source_component_sha256s: Sequence[str],
) -> dict[str, Any]:
    """Build and self-validate one record after an external capture has already been hashed.

    This helper only materialises metadata; it does not generate, split, or relabel traffic.
    """

    source_hashes = list(source_component_sha256s)
    if len(source_hashes) != len(set(source_hashes)):
        raise CorpusValidationError("source_component_sha256s contains duplicates")
    config = {
        "cell_id": cell_id,
        "partition_policy": partition_policy,
        "parameters": deepcopy(parameters),
    }
    record = {
        "schema_version": SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "window_id": window_id,
        "split": split,
        "proto": proto,
        "intended_label": intended_label,
        "messages": [{"role": "user", "content": content}],
        "generator": {
            "name": generator_name,
            "version": generator_version,
            "seed": generator_seed,
        },
        "config": config,
        "hashes": {
            "content_sha256": content_sha256(content),
            "flow_sha256": flow_sha256(content),
            "config_sha256": config_sha256(config),
            "source_component_sha256s": sorted(source_hashes),
        },
    }
    _validate_record(record, "<memory>", 1)
    return record


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit a robust GB-v2 campaign JSONL corpus")
    parser.add_argument("paths", nargs="+", type=Path, help="campaign JSONL path(s)")
    parser.add_argument(
        "--require-partition",
        action="append",
        choices=PARTITIONS,
        default=[],
        help="require a partition to be present (repeatable)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        report = audit_campaign_corpus(
            args.paths,
            required_partitions=args.require_partition,
        )
    except CorpusValidationError as exc:
        print(f"GB-v2 corpus audit failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
