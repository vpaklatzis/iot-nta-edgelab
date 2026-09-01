"""Leakage and provenance gates for the robust-v2 campaign corpus."""

from __future__ import annotations

import hashlib
import json

import pytest

pytestmark = pytest.mark.offline

import gb_v2_corpus as C


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _mqtt_content(
    nonce: str,
    *,
    rate_token: str = "HIGH",
    payload_token: str = "NORMAL",
    tiny_token: str = "LOW",
) -> str:
    rates = {"NORMAL": (80, 40), "ELEVATED": (180, 90), "HIGH": (800, 400)}
    means = {"SMALL": 40, "NORMAL": 120, "LARGE": 600}
    packet_n, rate = rates[rate_token]
    mean = means[payload_token]
    tiny_pct = 12 if tiny_token == "HIGH" else 0
    return (
        f"robust fixture {nonce}\n\n"
        "<FLOW_SUMMARY>\n"
        f"duration=2.00s | packets={packet_n} | rate={rate} pkts/s\n"
        f"signals: rate={rate_token}({rate}/s) | payload={payload_token}(mean {mean}B) | "
        f"tiny={tiny_token}({tiny_pct}%) | msg=CONNECT-HEAVY\n"
        f"msg_types: CONNECT={packet_n}(100%)\n"
        f"tcp_len: min=10 mean={mean} max={mean} | tiny(<10)={tiny_pct}% large(>500)=0%\n"
        f"qos: {{0:{packet_n}}} | keepalive=[60] | FIN_rate=0% | dup_rate=0%\n"
        "<FLOW_SUMMARY_END>\n"
        "<FLOW_START>\n"
        f"[0.01s] | <TCP:MQTT> | CONNECT | fixture={nonce} | Len: {mean} "
        f"<BURST: {packet_n} pkts>\n"
        "<FLOW_END>"
    )


def _tcp_content(nonce: str, label: str) -> str:
    if label == "TCP Scan":
        fanout, probe, data, ports = (10, 50, 0, 2)
        fanout_token, probe_token, data_token, ports_token = ("HIGH", "HIGH", "LOW", "FEW")
        telnet, psh = 0, 0
    else:
        fanout, probe, data, ports = (1, 10, 44, 1)
        fanout_token, probe_token, data_token, ports_token = ("LOW", "LOW", "HIGH", "SINGLE")
        telnet, psh = 44, 44
    return (
        f"robust fixture {nonce}\n\n"
        "<FLOW_SUMMARY>\n"
        "duration=2.00s | packets=200 | rate=100 pkts/s\n"
        f"signals: fanout={fanout_token}({fanout} dst) | probe={probe_token}({probe}% SYN) | "
        f"data={data_token}({data}%) | ports={ports_token}({ports})\n"
        f"flags: SYN={probe}% SYN-ACK=5% ACK=50% PSH={psh}% RST=0% FIN=0%\n"
        f"dst: top_port=23(90%) distinct_ports={ports} distinct_hosts={fanout} telnet={telnet}%\n"
        "<FLOW_SUMMARY_END>\n"
        "<FLOW_START>\n"
        f"[0.01s] | <TCP:Telnet> | HOST_{nonce}:40000.0 -> HOST_B:23.0 | Len: 80 | <PSH><ACK>\n"
        "<FLOW_END>"
    )


def _record(
    campaign: str,
    partition: str,
    content: str,
    *,
    proto: str = "mqtt",
    label: str = "MQTT DoS",
    window: str | None = None,
    source_hash: str | None = None,
    seed: int = 1,
    cell_id: str = "mqtt-dos-r400",
    policy: str = "shared",
) -> dict:
    return C.build_campaign_record(
        campaign_id=campaign,
        window_id=window or f"{campaign}-w001",
        split=partition,
        proto=proto,
        intended_label=label,
        content=content,
        generator_name="fixture-generator",
        generator_version="1.0.0",
        generator_seed=seed,
        cell_id=cell_id,
        partition_policy=policy,
        parameters={"requested_rate": 400, "clients": 7},
        source_component_sha256s=[source_hash or _digest(f"raw-{campaign}")],
    )


def _write(path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))


def test_valid_corpus_loads_group_rows_and_discloses_shared_config(tmp_path):
    rows = [
        _record("mqtt-r400-train01", "train", _mqtt_content("train"), seed=11),
        _record("mqtt-r400-val01", "val", _mqtt_content("val"), seed=12),
        _record("mqtt-r400-confirm01", "confirm", _mqtt_content("confirm"), seed=13),
    ]
    path = tmp_path / "campaigns.jsonl"
    _write(path, rows)

    loaded = C.load_campaign_corpus(
        path, required_partitions=("train", "val", "confirm")
    )
    assert [row["partition"] for row in loaded] == ["train", "val", "confirm"]
    assert loaded[0]["proto"] == "mqtt"
    assert loaded[0]["gt"] == "MQTT DoS"
    assert loaded[0]["campaign_id"] == "mqtt-r400-train01"
    assert len({row["config_hash"] for row in loaded}) == 1

    audit = C.audit_campaign_corpus(path)
    assert audit["pass"] is True
    assert audit["rows"] == 3
    assert audit["campaigns"] == 3
    assert audit["partitions"] == {"confirm": 1, "train": 1, "val": 1}
    overlap = next(iter(audit["configuration_overlap_across_partitions"].values()))
    assert overlap == ["confirm", "train", "val"]
    assert audit["representation_profiles_by_ground_truth"] == {
        "mqtt": {
            "MQTT DoS": {"rate=HIGH|payload=NORMAL|tiny=LOW": 3},
        }
    }
    assert len(audit["corpus_fingerprint"]) == 64


@pytest.mark.parametrize(
    ("proto", "label", "content"),
    [
        ("mqtt", "Benign", _mqtt_content("benign", rate_token="NORMAL")),
        (
            "mqtt",
            "MQTT Malformed Data",
            _mqtt_content("malformed", rate_token="NORMAL", tiny_token="HIGH"),
        ),
        ("tcp", "TCP Scan", _tcp_content("scan", "TCP Scan")),
        ("tcp", "Telnet Brute Force", _tcp_content("telnet", "Telnet Brute Force")),
    ],
)
def test_supported_mqtt_and_tcp_semantics_build(proto, label, content):
    campaign = f"{proto}-semantic-ok"
    row = _record(
        campaign,
        "train",
        content,
        proto=proto,
        label=label,
        cell_id=f"{proto}-semantic-cell",
    )
    assert row["intended_label"] == label


@pytest.mark.parametrize(
    ("proto", "label", "content"),
    [
        ("mqtt", "MQTT DoS", _mqtt_content("normal", rate_token="NORMAL")),
        (
            "mqtt",
            "MQTT Malformed Data",
            _mqtt_content("fast-tiny", rate_token="HIGH", tiny_token="HIGH"),
        ),
        (
            "mqtt",
            "Benign",
            _mqtt_content("tiny-benign", rate_token="NORMAL", tiny_token="HIGH"),
        ),
        (
            "tcp",
            "TCP Scan",
            _tcp_content("telnet-shape", "Telnet Brute Force"),
        ),
        (
            "tcp",
            "Telnet Brute Force",
            _tcp_content("scan-shape", "TCP Scan"),
        ),
    ],
)
def test_ground_truth_can_disagree_with_signature_shape(proto, label, content):
    row = _record(
        f"{proto}-hard-case",
        "train",
        content,
        proto=proto,
        label=label,
        cell_id=f"{proto}-hard-cell",
    )
    assert row["intended_label"] == label


def test_near_boundary_ground_truth_is_accepted_when_tokens_are_truthful():
    mqtt_at_rate_cut = _mqtt_content(
        "mqtt-rate-cut", rate_token="ELEVATED"
    ).replace("rate=90 pkts/s", "rate=53 pkts/s").replace(
        "rate=ELEVATED(90/s)", "rate=ELEVATED(53/s)"
    )
    mqtt = _record(
        "mqtt-benign-at-rate-cut",
        "train",
        mqtt_at_rate_cut,
        label="Benign",
        cell_id="mqtt-benign-at-rate-cut-cell",
    )
    assert mqtt["intended_label"] == "Benign"

    tcp_at_cuts = _tcp_content("tcp-cuts", "TCP Scan").replace(
        "fanout=HIGH(10 dst)", "fanout=HIGH(4 dst)"
    ).replace("probe=HIGH(50% SYN)", "probe=HIGH(40% SYN)").replace(
        "data=LOW(0%)", "data=HIGH(20%)"
    ).replace("distinct_hosts=10", "distinct_hosts=4")
    tcp = _record(
        "tcp-telnet-at-cuts",
        "train",
        tcp_at_cuts,
        proto="tcp",
        label="Telnet Brute Force",
        cell_id="tcp-telnet-at-cuts-cell",
    )
    assert tcp["intended_label"] == "Telnet Brute Force"


def test_hard_case_profiles_are_disclosed_without_relabelling(tmp_path):
    rows = [
        _record(
            "mqtt-benign-high-rate",
            "train",
            _mqtt_content("benign-high-rate", rate_token="HIGH"),
            label="Benign",
            cell_id="mqtt-benign-high-rate-cell",
        ),
        _record(
            "mqtt-dos-high-rate",
            "train",
            _mqtt_content("dos-high-rate", rate_token="HIGH"),
            label="MQTT DoS",
            cell_id="mqtt-dos-high-rate-cell",
        ),
    ]
    path = tmp_path / "hard-cases.jsonl"
    _write(path, rows)

    profiles = C.audit_campaign_corpus(path)["representation_profiles_by_ground_truth"]
    assert profiles["mqtt"]["Benign"] == {"rate=HIGH|payload=NORMAL|tiny=LOW": 1}
    assert profiles["mqtt"]["MQTT DoS"] == {"rate=HIGH|payload=NORMAL|tiny=LOW": 1}


@pytest.mark.parametrize(
    ("proto", "label"),
    [
        ("mqtt", "TCP Scan"),
        ("tcp", "MQTT DoS"),
        ("tcp", "Benign"),
    ],
)
def test_ground_truth_must_belong_to_protocol_label_space(proto, label):
    content = _mqtt_content("wrong-label") if proto == "mqtt" else _tcp_content(
        "wrong-label", "TCP Scan"
    )
    with pytest.raises(C.CorpusValidationError, match="intended_label .* is invalid"):
        _record(
            f"{proto}-wrong-label",
            "train",
            content,
            proto=proto,
            label=label,
            cell_id=f"{proto}-wrong-label-cell",
        )


def test_discrete_token_must_match_deployed_numeric_threshold():
    content = _mqtt_content("lying-rate", rate_token="HIGH").replace(
        "duration=2.00s | packets=800 | rate=400",
        "duration=20.00s | packets=800 | rate=40",
    ).replace("rate=HIGH(400/s)", "rate=HIGH(40/s)")
    with pytest.raises(C.CorpusValidationError, match="rate token HIGH disagrees"):
        _record("mqtt-token-mismatch", "train", content)


def test_tcp_discrete_token_must_match_deployed_numeric_threshold():
    content = _tcp_content("lying-fanout", "TCP Scan").replace(
        "fanout=HIGH(10 dst)", "fanout=HIGH(3 dst)"
    ).replace("distinct_hosts=10", "distinct_hosts=3")
    with pytest.raises(C.CorpusValidationError, match="fanout token disagrees"):
        _record(
            "tcp-token-mismatch",
            "train",
            content,
            proto="tcp",
            label="TCP Scan",
            cell_id="tcp-token-mismatch-cell",
        )


def test_campaign_id_cannot_mix_partitions(tmp_path):
    rows = [
        _record("same-campaign", "train", _mqtt_content("a")),
        _record(
            "same-campaign",
            "val",
            _mqtt_content("b"),
            window="same-campaign-w002",
            source_hash=_digest("raw-same-campaign"),
        ),
    ]
    # A campaign is expected to share its raw source, so make the first declaration agree too.
    rows[0]["hashes"]["source_component_sha256s"] = [_digest("raw-same-campaign")]
    path = tmp_path / "mixed.jsonl"
    _write(path, rows)
    with pytest.raises(C.CorpusValidationError, match="mixes partition"):
        C.load_campaign_corpus(path)


def test_missing_campaign_id_fails_before_loading_any_rows(tmp_path):
    row = _record("missing-id-campaign", "train", _mqtt_content("missing"))
    del row["campaign_id"]
    path = tmp_path / "missing.jsonl"
    _write(path, [row])
    with pytest.raises(C.CorpusValidationError, match="record keys mismatch.*campaign_id"):
        C.load_campaign_corpus(path)


def test_duplicate_json_keys_are_rejected(tmp_path):
    row = _record("duplicate-key-campaign", "train", _mqtt_content("duplicate"))
    encoded = json.dumps(row)
    encoded = encoded.replace(
        '"campaign_id": "duplicate-key-campaign",',
        '"campaign_id": "duplicate-key-campaign", "campaign_id": "shadow",',
        1,
    )
    path = tmp_path / "duplicate-key.jsonl"
    path.write_text(encoded + "\n")
    with pytest.raises(C.CorpusValidationError, match="duplicate JSON key 'campaign_id'"):
        C.load_campaign_corpus(path)


@pytest.mark.parametrize("field", ["content", "config"])
def test_tampered_hashed_material_is_rejected(tmp_path, field):
    row = _record("tamper-campaign", "train", _mqtt_content("before"))
    if field == "content":
        row["messages"][0]["content"] = row["messages"][0]["content"].replace(
            "robust fixture before", "robust fixture after"
        )
        expected = "content_sha256"
    else:
        row["config"]["parameters"]["clients"] = 99
        expected = "config_sha256"
    path = tmp_path / f"tampered-{field}.jsonl"
    _write(path, [row])
    with pytest.raises(C.CorpusValidationError, match=expected):
        C.load_campaign_corpus(path)


def test_exact_content_cannot_cross_partitions(tmp_path):
    content = _mqtt_content("same-content")
    rows = [
        _record("content-train", "train", content),
        _record("content-val", "val", content),
    ]
    path = tmp_path / "content-overlap.jsonl"
    _write(path, rows)
    with pytest.raises(C.CorpusValidationError, match="exact content hash.*crosses partitions"):
        C.audit_campaign_corpus(path)


def test_bare_flow_cannot_cross_partitions_even_when_prompt_differs(tmp_path):
    content = _mqtt_content("same-flow")
    changed_prompt = content.replace("robust fixture same-flow", "different prompt only", 1)
    rows = [
        _record("flow-train", "train", content),
        _record("flow-val", "val", changed_prompt),
    ]
    path = tmp_path / "flow-overlap.jsonl"
    _write(path, rows)
    with pytest.raises(C.CorpusValidationError, match="bare-flow hash.*crosses partitions"):
        C.audit_campaign_corpus(path)


def test_raw_source_component_cannot_cross_partitions(tmp_path):
    source = _digest("one-raw-capture")
    rows = [
        _record("source-train", "train", _mqtt_content("src-a"), source_hash=source),
        _record("source-val", "val", _mqtt_content("src-b"), source_hash=source),
    ]
    path = tmp_path / "source-overlap.jsonl"
    _write(path, rows)
    with pytest.raises(C.CorpusValidationError, match="raw-source component.*crosses partitions"):
        C.audit_campaign_corpus(path)


def test_one_raw_source_cannot_claim_two_campaign_ids_in_one_partition(tmp_path):
    source = _digest("reused-source")
    rows = [
        _record("source-a", "train", _mqtt_content("one"), source_hash=source),
        _record("source-b", "train", _mqtt_content("two"), source_hash=source),
    ]
    path = tmp_path / "source-two-campaigns.jsonl"
    _write(path, rows)
    with pytest.raises(C.CorpusValidationError, match="assigned to multiple campaign_ids"):
        C.audit_campaign_corpus(path)


def test_duplicate_window_id_is_rejected_even_within_one_partition(tmp_path):
    rows = [
        _record("window-a", "train", _mqtt_content("wa"), window="globally-same-window"),
        _record("window-b", "train", _mqtt_content("wb"), window="globally-same-window"),
    ]
    path = tmp_path / "window-duplicate.jsonl"
    _write(path, rows)
    with pytest.raises(C.CorpusValidationError, match="duplicate window_id"):
        C.audit_campaign_corpus(path)


def test_confirm_only_configuration_is_accepted_only_in_confirm(tmp_path):
    confirm = _record(
        "heldout-confirm",
        "confirm",
        _mqtt_content("heldout"),
        cell_id="mqtt-unseen-r4500",
        policy="confirm_only",
    )
    path = tmp_path / "heldout.jsonl"
    _write(path, [confirm])
    audit = C.audit_campaign_corpus(path)
    assert audit["confirm_only_cells"] == ["mqtt-unseen-r4500"]

    with pytest.raises(C.CorpusValidationError, match="only in confirm"):
        _record(
            "heldout-train",
            "train",
            _mqtt_content("heldout-train"),
            cell_id="mqtt-unseen-r4500",
            policy="confirm_only",
        )


def test_required_partition_gate_is_explicit(tmp_path):
    path = tmp_path / "train-only.jsonl"
    _write(path, [_record("only-train", "train", _mqtt_content("train-only"))])
    with pytest.raises(C.CorpusValidationError, match="missing required partitions.*val"):
        C.load_campaign_corpus(path, required_partitions=("train", "val"))


def test_blank_jsonl_lines_fail_closed(tmp_path):
    path = tmp_path / "blank.jsonl"
    row = _record("blank-line", "train", _mqtt_content("blank"))
    path.write_text(json.dumps(row) + "\n\n")
    with pytest.raises(C.CorpusValidationError, match="blank JSONL lines are forbidden"):
        C.load_campaign_corpus(path)
