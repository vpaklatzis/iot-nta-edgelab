"""Portable configuration helpers shared by the IoT-NTA-Edge ML pipeline.

All defaults are derived from this source tree.  Environment variables may point at
data/model directories kept outside the public checkout, but artifact versions are
deliberately constrained to the historical ``_vN`` naming contract.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable


class PipelineConfigError(ValueError):
    """Raised when a pipeline environment/argument value is unsafe or ambiguous."""


def path_from_env(name: str, default: str | Path) -> Path:
    """Return an expanded, absolute path from ``name`` or ``default``."""
    raw = os.environ.get(name)
    return Path(raw if raw else default).expanduser().resolve()


EDGE_ROOT = path_from_env("NTA_EDGE_ROOT", Path(__file__).resolve().parents[1])
WORKSPACE_ROOT = path_from_env("NTA_WORKSPACE_ROOT", EDGE_ROOT.parent)
DATA_DIR = path_from_env("NTA_DATA_DIR", EDGE_ROOT / "data")
RESULTS_DIR = path_from_env("NTA_RESULTS_DIR", EDGE_ROOT / "results")
BASE_MODEL = path_from_env("NTA_BASE_MODEL", EDGE_ROOT / "base" / "gemma-4-E2B-it")

PROTOCOLS = ("coap", "mqtt", "tcp")
_VERSION_RE = re.compile(r"^_v[1-9][0-9]*$")


def require_version(value: str | None = None) -> str:
    """Return a safe explicit artifact suffix such as ``_v4`` or ``_v5``.

    Artifact-producing commands must not fall back to the legacy unsuffixed paths:
    an accidental rerun there can overwrite a previous adapter, merged checkpoint,
    GGUF, or distilled dataset.
    """
    version = os.environ.get("NTA_VER") if value is None else value
    if not version:
        raise PipelineConfigError(
            "set NTA_VER explicitly (for example NTA_VER=_v4 or NTA_VER=_v5)"
        )
    if not _VERSION_RE.fullmatch(version):
        raise PipelineConfigError(
            f"invalid NTA_VER {version!r}; expected a safe suffix matching _vN"
        )
    return version


def selected_protocols(
    value: str | None = None,
    *,
    default: Iterable[str] = PROTOCOLS,
    env_var: str = "NTA_PROTOS",
) -> tuple[str, ...]:
    """Parse a comma-separated non-empty subset in canonical protocol order."""
    raw = os.environ.get(env_var) if value is None else value
    requested = set(default) if raw is None else {part.strip() for part in raw.split(",") if part.strip()}
    unknown = requested.difference(PROTOCOLS)
    if unknown:
        raise PipelineConfigError(
            f"unknown protocol(s) for {env_var}: {', '.join(sorted(unknown))}; "
            f"choose from {', '.join(PROTOCOLS)}"
        )
    if not requested:
        raise PipelineConfigError(f"{env_var} must select at least one protocol")
    return tuple(proto for proto in PROTOCOLS if proto in requested)


def adapter_path(version: str) -> Path:
    return path_from_env("NTA_ADAPTER_DIR", EDGE_ROOT / f"NTA-E2B-Adapter{version}")


def merged_path(version: str) -> Path:
    return path_from_env("NTA_MERGED_DIR", EDGE_ROOT / f"NTA-E2B-Merged{version}")


def gguf_dir() -> Path:
    return path_from_env("NTA_GGUF_DIR", EDGE_ROOT / "NTA-Final-GGUF")
