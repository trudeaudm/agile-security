"""Sandboxed execution of client code."""

from __future__ import annotations

import os
from pathlib import Path

from .base import ExecResult, Sandbox
from .docker import DockerSandbox, docker_available
from .local import LocalSandbox

__all__ = [
    "ExecResult",
    "Sandbox",
    "DockerSandbox",
    "LocalSandbox",
    "docker_available",
    "make_sandbox",
]


def make_sandbox(workspace: Path) -> Sandbox:
    """Docker by default; the unsandboxed runner only when explicitly allowed."""
    kind = os.environ.get("AGILE_SANDBOX", "docker")
    if kind == "local":
        return LocalSandbox(workspace)
    return DockerSandbox(workspace)
