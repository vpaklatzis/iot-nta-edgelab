"""Token-budget window truncation shared by distillation and QLoRA training."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


MAX_LEN = 2560
TRUNCATION_MARKER = "... <TRUNCATED_DUE_TO_SIZE> ..."


def truncate_window(content: str, drop: int = 6) -> str:
    """Drop middle flow-body lines while preserving the prompt, head, tail and summary.

    This is the historical v4/v5 transformation, moved into a dependency-free
    module so teacher distillation does not need to import the PyTorch trainer.
    """
    if drop < 0:
        raise ValueError("drop must be non-negative")
    if "<FLOW_START>" not in content or "<FLOW_END>" not in content:
        return content
    head, rest = content.split("<FLOW_START>", 1)
    body, _, tail = rest.partition("<FLOW_END>")
    lines = [line for line in body.split("\n") if line != ""]
    if len(lines) <= 4 or drop == 0:
        return content
    drop = min(drop, len(lines) - 4)
    keep_head = (len(lines) - drop) // 2
    keep_tail = len(lines) - drop - keep_head
    new_lines = lines[:keep_head] + [TRUNCATION_MARKER] + lines[len(lines) - keep_tail :]
    return f"{head}<FLOW_START>\n" + "\n".join(new_lines) + "\n<FLOW_END>" + tail


@dataclass(frozen=True)
class WindowFit:
    content: str
    truncated: bool
    fits: bool
    rounds: int


def fit_window(
    content: str,
    token_count: Callable[[str], int],
    *,
    budget: int = MAX_LEN,
    drop: int = 6,
    max_rounds: int = 25,
) -> WindowFit:
    """Repeatedly truncate ``content`` until ``token_count`` fits ``budget``."""
    if budget <= 0:
        raise ValueError("budget must be positive")
    current = content
    rounds = 0
    while token_count(current) > budget and rounds < max_rounds:
        shortened = truncate_window(current, drop)
        if shortened == current:
            break
        current = shortened
        rounds += 1
    return WindowFit(
        content=current,
        truncated=rounds > 0,
        fits=token_count(current) <= budget,
        rounds=rounds,
    )
