"""Deterministic static analysis. Output goes to triage, never straight into a report."""

from __future__ import annotations

from ..models import ProjectInfo, Signal
from ..sandbox import Sandbox
from .slither import run_slither

__all__ = ["run_static", "compile_project"]


def compile_project(sandbox: Sandbox, timeout: int = 900):
    """Pre-flight build. Uses Foundry for every framework (non-Foundry projects get an overlay)."""
    return sandbox.run(
        "forge build --force 2>&1 | tail -n 60; exit ${PIPESTATUS[0]}", timeout=timeout
    )


def run_static(sandbox: Sandbox, info: ProjectInfo) -> tuple[list[Signal], dict[str, str]]:
    signals, log = run_slither(sandbox, info)
    return signals, {"slither": log}
