"""Unsandboxed runner for development and CI only.

Runs commands directly on the host. Refuses to start unless AGILE_ALLOW_UNSANDBOXED=1,
because client code must never run this way in production.
"""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

from .base import ExecResult, Sandbox


class LocalSandbox(Sandbox):
    def __init__(self, workspace: Path, env: dict[str, str] | None = None):
        if os.environ.get("AGILE_ALLOW_UNSANDBOXED") != "1":
            raise PermissionError(
                "LocalSandbox runs code unisolated; set AGILE_ALLOW_UNSANDBOXED=1"
            )
        super().__init__(workspace)
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "FOUNDRY_OFFLINE": "true",
            "FOUNDRY_FFI": "false",
            **(env or {}),
        }

    def run(self, command: str, *, timeout: int = 600, workdir: str = ".") -> ExecResult:
        start = time.monotonic()
        try:
            res = subprocess.run(
                ["bash", "-c", command],
                cwd=self.workspace / workdir,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=self.env,
            )
            return ExecResult(
                res.returncode, res.stdout, res.stderr, False, time.monotonic() - start
            )
        except subprocess.TimeoutExpired:
            return ExecResult(
                124, "", f"timed out after {timeout}s", True, time.monotonic() - start
            )
