"""Unit tests for the portable llama.cpp Docker wrapper; Docker is never invoked."""

from pathlib import Path

import pytest

import llama_runtime as R


pytestmark = pytest.mark.offline


def test_registry_paths_are_absolute_external_artifact_locations():
    assert all(Path(path).is_absolute() for path in R.ARMS.values())
    assert "e2b_distilled_v5" in R.ARMS
    assert "e2b_distilled_v6" not in R.ARMS


def test_missing_model_fails_before_docker(monkeypatch, tmp_path):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("docker must not be called")

    monkeypatch.setattr(R.subprocess, "run", forbidden)

    with pytest.raises(FileNotFoundError, match="GGUF model does not exist"):
        R.docker_up(tmp_path / "missing.gguf")


def test_health_timeout_removes_container_and_mounts_only_model_read_only(monkeypatch, tmp_path):
    model = tmp_path / "model.gguf"
    model.write_bytes(b"gguf")
    calls = []

    def record(command, **_kwargs):
        calls.append(command)

    monkeypatch.setattr(R.subprocess, "run", record)
    monkeypatch.setattr(R, "START_TIMEOUT_S", 0.0)

    assert R.docker_up(model, ctx=16384, parallel=2) is False
    assert calls[0][:4] == ["docker", "rm", "-f", R.CONTAINER_NAME]
    assert calls[-1][:4] == ["docker", "rm", "-f", R.CONTAINER_NAME]
    run = calls[1]
    mount = run[run.index("-v") + 1]
    assert mount == f"{model.resolve()}:/models/model.gguf:ro"


@pytest.mark.parametrize("field,value", [("ctx", 0), ("parallel", -1)])
def test_invalid_serving_dimensions_fail_closed(monkeypatch, tmp_path, field, value):
    model = tmp_path / "model.gguf"
    model.write_bytes(b"gguf")
    monkeypatch.setattr(
        R.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("docker must not be called")
    )
    kwargs = {"ctx": 16384, "parallel": 2, field: value}

    with pytest.raises(ValueError, match="positive integer"):
        R.docker_up(model, **kwargs)
