"""Fail-closed HTTP inference sidecar for reviewed parity-safe classical models.

The sidecar accepts the *full* routed LLM prompt, never raw packet metadata.  It loads exactly the
requested, supported GB/RF/Gaussian-NB bundle through ``gb_baseline.load_predictor`` and uses the
same rendered-window feature extractor embedded in that predictor.  It is deliberately a small
stdlib HTTP service so the optional live deployment has no Flask/FastAPI runtime surface.  Bundle
identity is declared by the manifest and validated against a narrow arm/model-name allowlist before
any joblib artifact is loaded.

Contract:

    GET  /health
    POST /predict  {"proto": "coap"|"mqtt"|"tcp", "content": "<full prompt>"}

``/health`` is 200 only after all three protocol artifacts have loaded and passed the manifest
checks.  All supported model versions continue to require the byte-identical ``parity_v1`` feature
schema.  Invalid requests and unparseable windows return JSON errors; unexpected predictor failures
mark the service unavailable rather than returning a fallback label.

Usage (host):

    venv/bin/python src/gb_sidecar.py --host 127.0.0.1 --port 8090

The dedicated ``Dockerfile.gb`` keeps Gradient Boosting parity-v1 as its default bundle and
algorithm.  RF/NB serving is opt-in through a reviewed bundle plus ``CLASSICAL_ALGORITHM``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import socket
import sys
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from gb_baseline import ALGORITHMS, DEFAULT_MODEL_DIR, PROTOS, GBBaselineError, load_predictor
from gb_features import FEATURE_SCHEMA_VERSION, FeatureParseError
from prompts import COAP_PROMPT, MQTT_PROMPT, TCP_PROMPT


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8090
DEFAULT_MAX_REQUEST_BYTES = 1_048_576
# Exact arm/model-name/algorithm triples are part of the deployment trust boundary.  Do not accept
# prefixes, aliases, or independently valid values in a mismatched combination.
SUPPORTED_MODEL_IDENTITIES = {
    "gb": ("gb-parity-v1", "gb"),
    "gb_robust_v2_dev": ("gb-robust-v2-dev", "gb"),
    "gb_robust_v2": ("gb-robust-v2", "gb"),
    "rf_robust_v2_dev": ("rf-robust-v2-dev", "rf"),
    "nb_robust_v2_dev": ("gaussian-nb-robust-v2-dev", "nb"),
}
ALGORITHM_CLASS_NAMES = {
    "gb": "sklearn.GradientBoostingClassifier",
    "rf": "sklearn.RandomForestClassifier",
    "nb": "sklearn.naive_bayes.GaussianNB",
}
DEFAULT_ALGORITHM = "gb"
DEFAULT_MODEL_NAME = SUPPORTED_MODEL_IDENTITIES["gb"][0]
JSON_CONTENT_TYPE = "application/json"
LOG = logging.getLogger("gb_sidecar")
DEFAULT_SIDECAR_MODEL_DIR = Path(os.environ.get(
    "CLASSICAL_MODEL_DIR", os.environ.get("GB_MODEL_DIR", str(DEFAULT_MODEL_DIR))))
DEFAULT_SIDECAR_ALGORITHM = os.environ.get("CLASSICAL_ALGORITHM", DEFAULT_ALGORITHM)

_PROMPT_PREFIX = {
    "coap": f"{COAP_PROMPT}\n\n",
    "mqtt": f"{MQTT_PROMPT}\n\n",
    "tcp": f"{TCP_PROMPT}\n\n",
}


class SidecarStartupError(RuntimeError):
    """The model bundle cannot safely serve predictions."""


class RequestValidationError(ValueError):
    """A client did not supply the exact deployed representation."""


class ServiceUnavailableError(RuntimeError):
    """Inference is disabled until a known-good bundle is loaded."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _manifest_identity(manifest: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return a supported ``(arm, model_name, algorithm)`` triple or fail closed.

    The original parity-v1 manifest predates the ``model_name`` field.  Its exact ``arm=gb`` form
    remains supported and maps to its historical API name.  Every versioned robust bundle must
    explicitly declare its model name, and no other omitted, null, aliased, or cross-paired value is
    accepted.
    """
    arm = manifest.get("arm")
    if not isinstance(arm, str) or arm not in SUPPORTED_MODEL_IDENTITIES:
        raise SidecarStartupError(f"unsupported GB bundle arm: {arm!r}")

    expected_model_name, expected_algorithm = SUPPORTED_MODEL_IDENTITIES[arm]
    if "model_name" not in manifest:
        if arm == "gb":
            return arm, expected_model_name, expected_algorithm
        raise SidecarStartupError(f"classical bundle arm {arm!r} must declare model_name")

    model_name = manifest.get("model_name")
    if not isinstance(model_name, str) or model_name != expected_model_name:
        raise SidecarStartupError(
            f"classical bundle arm/model_name mismatch: {arm!r} requires {expected_model_name!r}, "
            f"got {model_name!r}")
    return arm, model_name, expected_algorithm


def _bundle_metadata(model_dir: Path, algorithm: str = DEFAULT_ALGORITHM) -> dict[str, Any]:
    """Validate one deployable classical subset and return non-secret response metadata."""
    model_dir = Path(model_dir).resolve()
    if algorithm not in ALGORITHMS:
        raise SidecarStartupError(f"unsupported classical algorithm: {algorithm!r}")
    manifest_path = model_dir / "manifest.json"
    if not manifest_path.is_file():
        raise SidecarStartupError(f"missing classical bundle manifest: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SidecarStartupError(f"invalid classical bundle manifest: {manifest_path}") from exc
    if not isinstance(manifest, Mapping):
        raise SidecarStartupError("classical bundle manifest must be a JSON object")
    if manifest.get("kind") != "classical_tabular":
        raise SidecarStartupError("classical bundle manifest kind must be 'classical_tabular'")
    arm, model_name, identity_algorithm = _manifest_identity(manifest)
    if algorithm != identity_algorithm:
        raise SidecarStartupError(
            f"classical bundle arm {arm!r} requires algorithm {identity_algorithm!r}, "
            f"got requested algorithm {algorithm!r}")
    if manifest.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
        raise SidecarStartupError(
            "classical bundle feature schema does not match this sidecar runtime "
            f"({manifest.get('feature_schema_version')!r} != {FEATURE_SCHEMA_VERSION!r})")
    algorithms = manifest.get("algorithms")
    if (not isinstance(algorithms, list) or not algorithms
            or any(item not in ALGORITHMS for item in algorithms)
            or len(set(algorithms)) != len(algorithms)):
        raise SidecarStartupError("classical bundle manifest algorithms must be unique supported IDs")
    if arm == "gb":
        # The historical parity-v1 manifest legitimately contains the three paper controls.
        if algorithm not in algorithms:
            raise SidecarStartupError("legacy GB bundle manifest does not declare algorithm 'gb'")
    elif algorithms != [algorithm]:
        raise SidecarStartupError(
            f"versioned classical bundle must declare exactly algorithms=[{algorithm!r}]")
    declared_algorithm = manifest.get("algorithm")
    if declared_algorithm is not None and declared_algorithm != algorithm:
        raise SidecarStartupError(
            f"classical bundle algorithm mismatch: {declared_algorithm!r} != {algorithm!r}")

    artifact_paths = [manifest_path]
    for proto in PROTOS:
        artifact = model_dir / f"{proto}_{algorithm}.joblib"
        if not artifact.is_file():
            raise SidecarStartupError(f"missing classical protocol artifact: {artifact}")
        artifact_paths.append(artifact)

    tree = hashlib.sha256()
    artifact_hashes = {}
    for artifact in artifact_paths:
        rel = artifact.relative_to(model_dir).as_posix()
        digest = _sha256_file(artifact)
        tree.update(rel.encode("utf-8"))
        tree.update(b"\0")
        tree.update(digest.encode("ascii"))
        tree.update(b"\n")
        artifact_hashes[rel] = digest

    declared_hashes = manifest.get("artifact_sha256")
    if declared_hashes is not None:
        expected_keys = {f"{proto}_{algorithm}" for proto in PROTOS}
        if not isinstance(declared_hashes, Mapping) or set(declared_hashes) != expected_keys:
            raise SidecarStartupError(
                f"classical bundle artifact_sha256 must contain exactly {sorted(expected_keys)!r}")
        mismatches = {
            key: {"declared": declared_hashes.get(key), "actual": artifact_hashes[f"{key}.joblib"]}
            for key in sorted(expected_keys)
            if declared_hashes.get(key) != artifact_hashes[f"{key}.joblib"]
        }
        if mismatches:
            raise SidecarStartupError(f"classical bundle artifact SHA-256 mismatch: {mismatches!r}")

    # Do not expose the host/container's absolute artifact path in the API response.
    return {
        "arm": arm,
        "model_name": model_name,
        # Preserve the original descriptive field for existing GB consumers while exposing the
        # unambiguous loader/build key separately.
        "algorithm": ALGORITHM_CLASS_NAMES[algorithm],
        "algorithm_key": algorithm,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_hash": manifest.get("feature_schema_hash"),
        "bundle_id": model_dir.name,
        "bundle_sha256": tree.hexdigest(),
        "manifest_sha256": artifact_hashes["manifest.json"],
        "protocols": list(PROTOS),
    }


@dataclass
class SidecarState:
    """Loaded model plus a small readiness state shared by HTTP handler threads."""

    predictor: Any | None
    metadata: dict[str, Any]
    startup_error: str | None = None

    def __post_init__(self) -> None:
        self._lock = threading.Lock()

    @property
    def ready(self) -> bool:
        return self.predictor is not None and self.startup_error is None

    @classmethod
    def unavailable(cls, message: str, metadata: dict[str, Any] | None = None) -> "SidecarState":
        return cls(None, dict(metadata or {}), startup_error=str(message))

    def mark_unavailable(self, message: str) -> None:
        with self._lock:
            self.startup_error = str(message)
            self.predictor = None

    def health_payload(self) -> dict[str, Any]:
        payload = {
            "status": "ok" if self.ready else "unavailable",
            "model_name": self.metadata.get("model_name", DEFAULT_MODEL_NAME),
            "algorithm": self.metadata.get("algorithm_key", DEFAULT_ALGORITHM),
            "feature_schema_version": self.metadata.get("feature_schema_version"),
        }
        if self.ready:
            payload["model"] = dict(self.metadata)
        return payload

    def predict(self, proto: str, content: str) -> dict[str, Any]:
        """Run one model prediction and return a JSON-safe response body.

        ``predict_proba_window`` transforms the full prompt with the persisted per-protocol parser,
        imputer, scaler, selected features, and GB estimator in one pass.  Argmax is the sklearn
        classifier's label decision rule, so confidence is the probability of the returned label.
        """
        with self._lock:
            if not self.ready or self.predictor is None:
                raise ServiceUnavailableError("GB model is unavailable")
            start = time.perf_counter()
            probabilities, classes = self.predictor.predict_proba_window(content, proto)
            try:
                values = [float(value) for value in probabilities]
                labels = [str(label) for label in classes]
            except (TypeError, ValueError) as exc:
                raise GBBaselineError("GB predictor returned an invalid probability vector") from exc
            if not values or len(values) != len(labels) or any(not math.isfinite(value) for value in values):
                raise GBBaselineError("GB predictor returned an invalid probability vector")
            winner = max(range(len(values)), key=values.__getitem__)
            confidence = values[winner]
            if confidence < 0.0 or confidence > 1.0:
                raise GBBaselineError("GB predictor returned a probability outside [0, 1]")
            inference_ms = (time.perf_counter() - start) * 1000.0

        return {
            "label": labels[winner],
            "confidence": round(confidence, 6),
            "model_name": self.metadata.get("model_name", DEFAULT_MODEL_NAME),
            "algorithm": self.metadata.get("algorithm_key", DEFAULT_ALGORITHM),
            "inference_ms": round(inference_ms, 6),
            "feature_schema_version": self.metadata.get("feature_schema_version", FEATURE_SCHEMA_VERSION),
            "proto": proto,
            "model": dict(self.metadata),
        }


def bootstrap_state(model_dir: Path | str = DEFAULT_MODEL_DIR,
                    *, algorithm: str = DEFAULT_ALGORITHM,
                    predictor_loader: Callable[..., Any] = load_predictor) -> SidecarState:
    """Load the exact persisted arm or raise without ever creating a ready-looking fallback."""
    path = Path(model_dir)
    metadata = _bundle_metadata(path, algorithm)
    try:
        predictor = predictor_loader(model_dir=path, algorithm=algorithm)
    except Exception as exc:
        raise SidecarStartupError(
            f"could not load the persisted {algorithm!r} predictor: {type(exc).__name__}") from exc
    if predictor is None or not callable(getattr(predictor, "predict_proba_window", None)):
        raise SidecarStartupError(
            "classical predictor does not implement predict_proba_window(content, proto)")
    return SidecarState(predictor, metadata)


def _validate_prediction_payload(payload: Any) -> tuple[str, str]:
    if not isinstance(payload, Mapping):
        raise RequestValidationError("JSON request body must be an object")
    proto = payload.get("proto")
    content = payload.get("content")
    if not isinstance(proto, str) or proto not in PROTOS:
        raise RequestValidationError(f"proto must be exactly one of: {', '.join(PROTOS)}")
    if not isinstance(content, str) or not content:
        raise RequestValidationError("content must be a non-empty full routed prompt string")

    # A bare <FLOW_...> is intentionally rejected: serving must consume the exact user content
    # represented in frozen evaluation and live replay, including the protocol-specific prompt.
    prefix = _PROMPT_PREFIX[proto]
    if not content.startswith(prefix):
        raise RequestValidationError("content must begin with the deployed full prompt for proto")
    rendered_flow = content[len(prefix):]
    if "<FLOW_START>" not in rendered_flow or "<FLOW_END>" not in rendered_flow:
        raise RequestValidationError("content must contain one full rendered <FLOW_START>...<FLOW_END> window")
    return proto, content


class GBInferenceHTTPServer(ThreadingHTTPServer):
    """Threading HTTP server carrying immutable model state for its handlers."""

    daemon_threads = True

    def __init__(self, server_address, request_handler_class, state: SidecarState,
                 max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES):
        super().__init__(server_address, request_handler_class)
        self.state = state
        self.max_request_bytes = int(max_request_bytes)

    def get_request(self):
        """Disable Nagle on accepted sockets so tiny JSON replies do not incur delayed-ACK stalls.

        The Go classifier reuses HTTP/1.1 connections.  On the Docker bridge, the stdlib server's
        default socket settings can otherwise add an alternating ~40 ms delay even though GB
        inference itself is sub-millisecond.
        """
        request, client_address = super().get_request()
        request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return request, client_address


class GBInferenceHandler(BaseHTTPRequestHandler):
    """Narrow JSON-only HTTP contract; never logs packet/prompt content."""

    server: GBInferenceHTTPServer
    protocol_version = "HTTP/1.1"
    server_version = "IoTNTA-GB-Sidecar/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        LOG.info("%s - %s", self.client_address[0], format % args)

    def _send_json(self, status: HTTPStatus | int, payload: Mapping[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: HTTPStatus, code: str, message: str) -> None:
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _path(self) -> str | None:
        split = urlsplit(self.path)
        return split.path if not split.query and not split.fragment else None

    def do_GET(self) -> None:  # noqa: N802 - stdlib HTTP handler name
        if self._path() != "/health":
            self._error(HTTPStatus.NOT_FOUND, "not_found", "only GET /health is available")
            return
        payload = self.server.state.health_payload()
        status = HTTPStatus.OK if self.server.state.ready else HTTPStatus.SERVICE_UNAVAILABLE
        self._send_json(status, payload)

    def _read_json_body(self) -> Any:
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";", 1)[0].strip().lower() != JSON_CONTENT_TYPE:
            raise RequestValidationError("Content-Type must be application/json")
        content_length = self.headers.get("Content-Length")
        if content_length is None:
            raise RequestValidationError("Content-Length is required")
        try:
            length = int(content_length)
        except ValueError as exc:
            raise RequestValidationError("Content-Length must be an integer") from exc
        if length < 1:
            raise RequestValidationError("request body must not be empty")
        if length > self.server.max_request_bytes:
            raise RequestValidationError(
                f"request body exceeds {self.server.max_request_bytes} byte limit")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise RequestValidationError("request body ended before Content-Length")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RequestValidationError("request body must be valid UTF-8 JSON") from exc

    def do_POST(self) -> None:  # noqa: N802 - stdlib HTTP handler name
        if self._path() != "/predict":
            self._error(HTTPStatus.NOT_FOUND, "not_found", "only POST /predict is available")
            return
        if not self.server.state.ready:
            self._error(HTTPStatus.SERVICE_UNAVAILABLE, "model_unavailable", "GB model is unavailable")
            return
        try:
            proto, content = _validate_prediction_payload(self._read_json_body())
        except RequestValidationError as exc:
            self._error(HTTPStatus.BAD_REQUEST, "invalid_request", str(exc))
            return
        try:
            self._send_json(HTTPStatus.OK, self.server.state.predict(proto, content))
        except ServiceUnavailableError:
            self._error(HTTPStatus.SERVICE_UNAVAILABLE, "model_unavailable", "GB model is unavailable")
        except FeatureParseError:
            # Do not reflect a packet line back to the caller; it can be untrusted capture content.
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_window",
                        "content is not a valid parity-v1 rendered traffic window")
        except GBBaselineError:
            self.server.state.mark_unavailable("GB predictor integrity failure")
            self._error(HTTPStatus.SERVICE_UNAVAILABLE, "model_unavailable", "GB model is unavailable")
        except Exception:  # Fail closed on an unexpected inference/runtime failure.
            self.server.state.mark_unavailable("unexpected GB predictor failure")
            LOG.exception("unexpected GB inference failure")
            self._error(HTTPStatus.SERVICE_UNAVAILABLE, "model_unavailable", "GB model is unavailable")

    def do_PUT(self) -> None:  # noqa: N802
        self._error(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "use POST /predict")

    def do_DELETE(self) -> None:  # noqa: N802
        self._error(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "use POST /predict")


def create_server(host: str, port: int, state: SidecarState,
                  *, max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES) -> GBInferenceHTTPServer:
    if not isinstance(max_request_bytes, int) or max_request_bytes < 1:
        raise ValueError("max_request_bytes must be a positive integer")
    return GBInferenceHTTPServer((host, int(port)), GBInferenceHandler, state, max_request_bytes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=DEFAULT_HOST, help="bind host (default: %(default)s)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="bind port (default: %(default)s)")
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_SIDECAR_MODEL_DIR,
                        help="reviewed parity-v1 bundle directory (default: CLASSICAL_MODEL_DIR, "
                             "GB_MODEL_DIR, or project GB bundle)")
    parser.add_argument("--algorithm", choices=ALGORITHMS, default=DEFAULT_SIDECAR_ALGORITHM,
                        help="persisted estimator key (default: CLASSICAL_ALGORITHM or gb)")
    parser.add_argument("--max-request-bytes", type=int, default=DEFAULT_MAX_REQUEST_BYTES,
                        help="maximum JSON request body size (default: %(default)s)")
    parser.add_argument("--log-level", default="INFO", help="Python log level (default: %(default)s)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        state = bootstrap_state(args.model_dir, algorithm=args.algorithm)
        server = create_server(args.host, args.port, state, max_request_bytes=args.max_request_bytes)
    except (OSError, ValueError, SidecarStartupError) as exc:
        LOG.error("classical sidecar startup failed: %s", exc)
        return 2

    LOG.info("classical sidecar ready on http://%s:%s (algorithm=%s bundle=%s schema=%s)",
             args.host, args.port, state.metadata.get("algorithm_key"), state.metadata.get("bundle_id"),
             state.metadata.get("feature_schema_version"))
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        LOG.info("GB sidecar stopping")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
