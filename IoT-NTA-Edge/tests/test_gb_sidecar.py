"""Focused contract tests for the optional stdlib GB HTTP inference sidecar."""
from __future__ import annotations

import http.client
import json
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

import gb_sidecar as GS
from prompts import build_prompt

pytestmark = pytest.mark.offline


FLOW = ("<FLOW_START>\n"
        "[0.01s] | <UDP:CoAP> | A:12345 -> B:5683 | Len: 20 | <REQ>\n"
        "<FLOW_END>")
FULL_COAP_PROMPT = build_prompt(FLOW, "coap")


class FakePredictor:
    def __init__(self, *, error=None):
        self.calls = []
        self.error = error

    def predict_proba_window(self, content, proto):
        self.calls.append((content, proto))
        if self.error:
            raise self.error
        return [0.1, 0.9], ["Benign", "CoAP Amplification"]


def _state(predictor=None):
    return GS.SidecarState(
        predictor or FakePredictor(),
        {
            "model_name": "gb-parity-v1",
            "algorithm": "sklearn.GradientBoostingClassifier",
            "feature_schema_version": "parity_v1",
            "bundle_sha256": "a" * 64,
            "protocols": ["coap", "mqtt", "tcp"],
        },
    )


_MISSING = object()


def _write_bundle_manifest(tmp_path, *, arm="gb", model_name=_MISSING, algorithm="gb",
                           algorithms=None, declared_algorithm=_MISSING,
                           feature_schema_version="parity_v1"):
    """Create the smallest hashable bundle accepted by ``_bundle_metadata`` tests."""
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    manifest = {
        "kind": "classical_tabular",
        "arm": arm,
        "feature_schema_version": feature_schema_version,
        "feature_schema_hash": "f" * 64,
        "algorithms": list(algorithms if algorithms is not None else [algorithm]),
    }
    if model_name is not _MISSING:
        manifest["model_name"] = model_name
    if declared_algorithm is not _MISSING:
        manifest["algorithm"] = declared_algorithm
    (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for proto in GS.PROTOS:
        (bundle / f"{proto}_{algorithm}.joblib").write_bytes(f"fake-{proto}".encode("ascii"))
    return bundle


@contextmanager
def _running_server(state):
    server = GS.create_server("127.0.0.1", 0, state, max_request_bytes=16_384)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server.server_address
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def _request(address, method, path, payload=None, *, content_type="application/json"):
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {}
    if body is not None:
        headers = {"Content-Type": content_type, "Content-Length": str(len(body))}
    connection = http.client.HTTPConnection(*address, timeout=3)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        return response.status, json.loads(raw.decode("utf-8"))
    finally:
        connection.close()


def test_health_and_predict_return_sidecar_contract_fields():
    predictor = FakePredictor()
    with _running_server(_state(predictor)) as address:
        status, health = _request(address, "GET", "/health")
        assert status == 200
        assert health["status"] == "ok"
        assert health["model_name"] == "gb-parity-v1"
        assert health["algorithm"] == "gb"
        assert health["model"]["feature_schema_version"] == "parity_v1"

        status, prediction = _request(address, "POST", "/predict", {
            "proto": "coap", "content": FULL_COAP_PROMPT,
        })

    assert status == 200
    assert prediction["label"] == "CoAP Amplification"
    assert prediction["confidence"] == 0.9
    assert prediction["model_name"] == "gb-parity-v1"
    assert prediction["algorithm"] == "gb"
    assert isinstance(prediction["inference_ms"], float)
    assert prediction["feature_schema_version"] == "parity_v1"
    assert predictor.calls == [(FULL_COAP_PROMPT, "coap")]


def test_predict_rejects_bare_or_wrong_proto_content_without_calling_model():
    predictor = FakePredictor()
    with _running_server(_state(predictor)) as address:
        status, body = _request(address, "POST", "/predict", {
            "proto": "coap", "content": FLOW,
        })
        assert status == 400
        assert body["error"]["code"] == "invalid_request"

        status, body = _request(address, "POST", "/predict", {
            "proto": "mqtt", "content": FULL_COAP_PROMPT,
        })
        assert status == 400
        assert body["error"]["code"] == "invalid_request"

        status, body = _request(address, "POST", "/predict", {
            "proto": "coap", "content": FULL_COAP_PROMPT,
        }, content_type="text/plain")
        assert status == 400
        assert body["error"]["code"] == "invalid_request"

    assert predictor.calls == []


def test_unparseable_window_is_422_but_unexpected_model_failure_turns_health_unavailable():
    parse_failure = FakePredictor(error=GS.FeatureParseError("synthetic malformed packet"))
    with _running_server(_state(parse_failure)) as address:
        status, body = _request(address, "POST", "/predict", {
            "proto": "coap", "content": FULL_COAP_PROMPT,
        })
        assert status == 422
        assert body["error"]["code"] == "invalid_window"
        status, health = _request(address, "GET", "/health")
        assert status == 200
        assert health["status"] == "ok"

    integrity_failure = FakePredictor(error=GS.GBBaselineError("synthetic bundle failure"))
    with _running_server(_state(integrity_failure)) as address:
        status, body = _request(address, "POST", "/predict", {
            "proto": "coap", "content": FULL_COAP_PROMPT,
        })
        assert status == 503
        assert body["error"]["code"] == "model_unavailable"
        status, health = _request(address, "GET", "/health")
        assert status == 503
        assert health["status"] == "unavailable"


@pytest.mark.parametrize(("arm", "model_name", "algorithm"), [
    ("gb", "gb-parity-v1", "gb"),
    ("gb_robust_v2_dev", "gb-robust-v2-dev", "gb"),
    ("gb_robust_v2", "gb-robust-v2", "gb"),
    ("rf_robust_v2_dev", "rf-robust-v2-dev", "rf"),
    ("nb_robust_v2_dev", "gaussian-nb-robust-v2-dev", "nb"),
])
def test_bundle_metadata_accepts_only_supported_versioned_identities(
        tmp_path, arm, model_name, algorithm):
    bundle = _write_bundle_manifest(
        tmp_path, arm=arm, model_name=model_name, algorithm=algorithm,
        declared_algorithm=algorithm)

    metadata = GS._bundle_metadata(bundle, algorithm)

    assert metadata["arm"] == arm
    assert metadata["model_name"] == model_name
    assert metadata["algorithm_key"] == algorithm
    assert metadata["algorithm"] == GS.ALGORITHM_CLASS_NAMES[algorithm]
    assert metadata["feature_schema_version"] == "parity_v1"
    assert metadata["bundle_id"] == "bundle"
    assert len(metadata["bundle_sha256"]) == 64


def test_bundle_metadata_preserves_only_the_current_legacy_missing_name(tmp_path):
    bundle = _write_bundle_manifest(tmp_path, arm="gb", algorithms=["gb", "nb", "rf"])

    metadata = GS._bundle_metadata(bundle)

    assert metadata["arm"] == "gb"
    assert metadata["model_name"] == "gb-parity-v1"


@pytest.mark.parametrize(("arm", "model_name"), [
    ("gb_robust_v2_dev", _MISSING),
    ("gb_robust_v2", _MISSING),
    ("rf_robust_v2_dev", _MISSING),
    ("nb_robust_v2_dev", _MISSING),
    ("gb", None),
    ("gb", "gb-robust-v2"),
    ("gb_robust_v2_dev", "gb-robust-v2"),
    ("gb_robust_v2", "gb-robust-v2-dev"),
    ("rf_robust_v2_dev", "gaussian-nb-robust-v2-dev"),
    ("nb_robust_v2_dev", "rf-robust-v2-dev"),
    ("gb_robust_v3", "gb-robust-v3"),
])
def test_bundle_metadata_rejects_missing_unknown_or_cross_paired_identity(
        tmp_path, arm, model_name):
    bundle = _write_bundle_manifest(tmp_path, arm=arm, model_name=model_name)

    with pytest.raises(GS.SidecarStartupError, match="arm|model_name"):
        GS._bundle_metadata(bundle)


@pytest.mark.parametrize("arm,model_name,algorithm", [
    ("gb", "gb-parity-v1", "gb"),
    ("gb_robust_v2_dev", "gb-robust-v2-dev", "gb"),
    ("gb_robust_v2", "gb-robust-v2", "gb"),
    ("rf_robust_v2_dev", "rf-robust-v2-dev", "rf"),
    ("nb_robust_v2_dev", "gaussian-nb-robust-v2-dev", "nb"),
])
def test_bundle_metadata_rejects_schema_drift_for_every_supported_model(
        tmp_path, arm, model_name, algorithm):
    bundle = _write_bundle_manifest(
        tmp_path,
        arm=arm,
        model_name=model_name,
        algorithm=algorithm,
        feature_schema_version="parity_v2",
    )

    with pytest.raises(GS.SidecarStartupError, match="feature schema"):
        GS._bundle_metadata(bundle, algorithm)


@pytest.mark.parametrize(("arm", "model_name", "algorithm"), [
    ("gb_robust_v2_dev", "gb-robust-v2-dev", "gb"),
    ("gb_robust_v2", "gb-robust-v2", "gb"),
    ("rf_robust_v2_dev", "rf-robust-v2-dev", "rf"),
    ("nb_robust_v2_dev", "gaussian-nb-robust-v2-dev", "nb"),
])
def test_bootstrap_and_prediction_propagate_robust_manifest_identity(
        tmp_path, arm, model_name, algorithm):
    bundle = _write_bundle_manifest(
        tmp_path, arm=arm, model_name=model_name, algorithm=algorithm,
        declared_algorithm=algorithm)
    predictor = FakePredictor()
    loader_calls = []

    def fake_loader(*, model_dir, algorithm):
        loader_calls.append((model_dir, algorithm))
        return predictor

    state = GS.bootstrap_state(bundle, algorithm=algorithm, predictor_loader=fake_loader)
    prediction = state.predict("coap", FULL_COAP_PROMPT)

    assert state.ready
    assert state.metadata["arm"] == arm
    assert state.metadata["model_name"] == model_name
    assert prediction["model_name"] == model_name
    assert prediction["algorithm"] == algorithm
    assert prediction["model"]["arm"] == arm
    assert state.metadata["algorithm_key"] == algorithm
    assert prediction["model"]["algorithm_key"] == algorithm
    assert loader_calls == [(bundle, algorithm)]


@pytest.mark.parametrize(("arm", "model_name", "bundle_algorithm", "requested_algorithm"), [
    ("gb_robust_v2_dev", "gb-robust-v2-dev", "gb", "rf"),
    ("rf_robust_v2_dev", "rf-robust-v2-dev", "rf", "gb"),
    ("nb_robust_v2_dev", "gaussian-nb-robust-v2-dev", "nb", "rf"),
])
def test_bundle_metadata_rejects_requested_algorithm_identity_mismatch(
        tmp_path, arm, model_name, bundle_algorithm, requested_algorithm):
    bundle = _write_bundle_manifest(
        tmp_path, arm=arm, model_name=model_name, algorithm=bundle_algorithm,
        declared_algorithm=bundle_algorithm)

    with pytest.raises(GS.SidecarStartupError, match="requires algorithm"):
        GS._bundle_metadata(bundle, requested_algorithm)


@pytest.mark.parametrize(("arm", "model_name", "algorithm", "algorithms", "declared"), [
    ("rf_robust_v2_dev", "rf-robust-v2-dev", "rf", ["rf", "gb"], "rf"),
    ("nb_robust_v2_dev", "gaussian-nb-robust-v2-dev", "nb", ["nb", "nb"], "nb"),
    ("rf_robust_v2_dev", "rf-robust-v2-dev", "rf", ["rf"], "nb"),
    ("nb_robust_v2_dev", "gaussian-nb-robust-v2-dev", "nb", ["x"], "nb"),
])
def test_bundle_metadata_rejects_manifest_algorithm_drift(
        tmp_path, arm, model_name, algorithm, algorithms, declared):
    bundle = _write_bundle_manifest(
        tmp_path, arm=arm, model_name=model_name, algorithm=algorithm,
        algorithms=algorithms, declared_algorithm=declared)

    with pytest.raises(GS.SidecarStartupError, match="algorithm"):
        GS._bundle_metadata(bundle, algorithm)


def test_bundle_metadata_rejects_declared_artifact_hash_drift(tmp_path):
    bundle = _write_bundle_manifest(
        tmp_path, arm="rf_robust_v2_dev", model_name="rf-robust-v2-dev",
        algorithm="rf", declared_algorithm="rf")
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifact_sha256"] = {
        f"{proto}_rf": "0" * 64 for proto in GS.PROTOS
    }
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(GS.SidecarStartupError, match="SHA-256 mismatch"):
        GS._bundle_metadata(bundle, "rf")


def test_bootstrap_loads_the_persisted_parity_v1_gb_bundle():
    root = Path(__file__).resolve().parent.parent
    state = GS.bootstrap_state(root / "artifacts" / "gb" / "parity_v1")

    assert state.ready
    assert state.metadata["arm"] == "gb"
    assert state.metadata["model_name"] == "gb-parity-v1"
    assert state.metadata["feature_schema_version"] == "parity_v1"
    assert len(state.metadata["bundle_sha256"]) == 64

    # One real artifact-backed HTTP inference protects the image/sidecar contract from drifting away
    # from the fake-predictor request tests above.  The exact label is data-dependent; the contract is
    # that it is a known class and that its selected-class probability is well formed.
    with _running_server(state) as address:
        status, prediction = _request(address, "POST", "/predict", {
            "proto": "coap", "content": FULL_COAP_PROMPT,
        })
    assert status == 200
    assert prediction["label"] in {"Benign", "CoAP Amplification", "Other"}
    assert 0.0 <= prediction["confidence"] <= 1.0
