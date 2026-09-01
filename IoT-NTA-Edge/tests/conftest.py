"""Pytest fixtures + markers for the IoT-NTA-Edge test suite.

Markers (declared in pytest.ini; select with `-m`):
  offline  — default; synthetic/unit checks with no model artifacts, GPU, or stack.
  gpu      — replays the deployed arm fresh through llama.cpp (needs the GPU free).
  live     — needs the running docker stack (dashboard on :8085).

The metrics core is dependency-free, so `pytest -m offline` runs under plain python3 with only pytest.
"""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))


@pytest.fixture(scope="session")
def dashboard_url():
    return os.environ.get("NTA_DASHBOARD_URL", "http://localhost:8085").rstrip("/")
