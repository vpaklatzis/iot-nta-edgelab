"""Portable llama.cpp Docker runtime shared by distillation and evaluation.

Only source configuration lives here.  Model files remain external artifacts and
can be relocated with the ``NTA_*_DIR`` environment variables.
"""

import os
import subprocess
import time
import urllib.request
from pathlib import Path

from pipeline_config import WORKSPACE_ROOT, gguf_dir, path_from_env


IMAGE = os.environ.get("NTA_LLAMA_IMAGE", "ghcr.io/ggml-org/llama.cpp:server-cuda")
CONTAINER_NAME = os.environ.get("NTA_LLAMA_CONTAINER", "nta-eval")
PORT = int(os.environ.get("NTA_LLAMA_PORT", "8082"))
URL = f"http://127.0.0.1:{PORT}/v1/chat/completions"
HEALTH = f"http://127.0.0.1:{PORT}/health"
CONC = int(os.environ.get("NTA_LLAMA_PARALLEL", "4"))
START_TIMEOUT_S = float(os.environ.get("NTA_LLAMA_START_TIMEOUT_S", "360"))
POLL_INTERVAL_S = float(os.environ.get("NTA_LLAMA_POLL_INTERVAL_S", "3"))

FINAL_GGUF_DIR = gguf_dir()
BASE_MODELS_DIR = path_from_env("NTA_BASE_MODELS_DIR", WORKSPACE_ROOT / "models_base")
EXTRA_MODELS_DIR = path_from_env("NTA_EXTRA_MODELS_DIR", WORKSPACE_ROOT / "models_extra")


# Stable public arm identifiers.  The unversioned fine-tune is the historical
# v2 artifact; there is no retained v1 GGUF in this workspace.
ARMS = {
    "e2b_finetuned": str(FINAL_GGUF_DIR / "NTA-Gemma4-E2B-PerProto-q4_k_m.gguf"),
    "e2b_distilled_v3": str(FINAL_GGUF_DIR / "NTA-Gemma4-E2B-PerProto-v3-q4_k_m.gguf"),
    "e2b_distilled_v4": str(FINAL_GGUF_DIR / "NTA-Gemma4-E2B-PerProto-v4-q4_k_m.gguf"),
    "e2b_distilled_v5": str(FINAL_GGUF_DIR / "NTA-Gemma4-E2B-PerProto-v5-q4_k_m.gguf"),
    "e2b_base_q4": str(EXTRA_MODELS_DIR / "gemma-4-E2B-it-GGUF" / "gemma-4-E2B-it-Q4_K_M.gguf"),
    "e4b_base_q4": str(BASE_MODELS_DIR / "gemma-4-E4B-it-Q4_K_M.gguf"),
    "gemma4_31b_q4": str(BASE_MODELS_DIR / "gemma-4-31B-it-Q4_K_M.gguf"),
    "qwen36_27b_q4": str(EXTRA_MODELS_DIR / "Qwen3.6-27B-GGUF" / "Qwen3.6-27B-Q4_K_M.gguf"),
    "nemotron30b_a3b_q4": str(
        EXTRA_MODELS_DIR / "Nemotron-3-Nano-30B-A3B-GGUF" / "Nemotron-3-Nano-30B-A3B-Q4_K_M.gguf"
    ),
}


# Long prompts need at least about 8k context tokens per parallel slot.
ARM_OPTS = {
    "nemotron30b_a3b_q4": {"ctx": 16384, "parallel": 2},
}


def model_path(value) -> Path:
    """Resolve an arm registry value or caller-provided model path."""
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = WORKSPACE_ROOT / path
    return path.resolve()


def _positive_int(name: str, value) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a positive integer, got {value!r}") from exc
    if parsed <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return parsed


def docker_up(relpath, ctx=32768, parallel=CONC):
    """Start one read-only llama.cpp server and wait for its health endpoint.

    ``relpath`` is retained as the parameter name for compatibility with the
    original scripts, but absolute paths are preferred and are what ``ARMS``
    contains.
    """
    model = model_path(relpath)
    if not model.is_file():
        raise FileNotFoundError(f"GGUF model does not exist: {model}")
    ctx = _positive_int("ctx", ctx)
    parallel = _positive_int("parallel", parallel)

    subprocess.run(
        ["docker", "rm", "-f", CONTAINER_NAME],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    subprocess.run(
        [
            "docker", "run", "-d", "--name", CONTAINER_NAME,
            "--gpus", "all", "-p", f"{PORT}:8080",
            "-v", f"{model}:/models/model.gguf:ro", IMAGE,
            "-m", "/models/model.gguf", "--host", "0.0.0.0", "--port", "8080",
            "--n-gpu-layers", "999", "--flash-attn", "on", "--threads", "8",
            "--ctx-size", str(ctx), "--parallel", str(parallel), "--jinja",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    deadline = time.monotonic() + START_TIMEOUT_S
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(HEALTH, timeout=3) as response:
                if response.status == 200:
                    return True
        except (OSError, TimeoutError):
            pass
        time.sleep(POLL_INTERVAL_S)
    docker_down()
    return False


def docker_down():
    """Remove the evaluation server if it exists."""
    subprocess.run(
        ["docker", "rm", "-f", CONTAINER_NAME],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
