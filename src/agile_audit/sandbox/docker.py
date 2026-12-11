"""Docker-based sandbox: one throwaway container per command, networking off.

This is the Phase 1 isolation layer. Production should move to microVMs (Firecracker or
gVisor), keeping this same interface.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from .base import ExecResult, Sandbox

DEFAULT_IMAGE = os.environ.get("AGILE_SANDBOX_IMAGE", "agile-sandbox:latest")


class DockerUnavailable(RuntimeError):
    pass


def docker_available(image: str = DEFAULT_IMAGE) -> bool:
    if shutil.which("docker") is None:
        return False
    res = subprocess.run(
        ["docker", "image", "inspect", image], capture_output=True, text=True, timeout=30
    )
    return res.returncode == 0


class DockerSandbox(Sandbox):
    def __init__(
        self,
        workspace: Path,
        image: str = DEFAULT_IMAGE,
        cpus: float = 2.0,
        memory: str = "4g",
        pids: int = 512,
    ):
        super().__init__(workspace)
        if shutil.which("docker") is None:
            raise DockerUnavailable("docker is not installed")
        self.image, self.cpus, self.memory, self.pids = image, cpus, memory, pids

    def _base_args(self, name: str, workdir: str) -> list[str]:
        uid = os.getuid() if hasattr(os, "getuid") else 1000
        return [
            "docker",
            "run",
            "--rm",
            "--name",
            name,
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--cpus",
            str(self.cpus),
            "--memory",
            self.memory,
            "--memory-swap",
            self.memory,
            "--pids-limit",
            str(self.pids),
            "--user",
            f"{uid}:{uid}" if uid != 0 else "1000:1000",
            "--tmpfs",
            "/tmp:rw,size=1g",
            "-e",
            "HOME=/home/sandbox",
            "-v",
            f"{self.workspace}:/work",
            "-w",
            f"/work/{workdir}".rstrip("/."),
            self.image,
        ]

    def run(self, command: str, *, timeout: int = 600, workdir: str = ".") -> ExecResult:
        if os.getuid() == 0:
            # Container runs as uid 1000; make the workspace writable for it.
            subprocess.run(["chown", "-R", "1000:1000", str(self.workspace)], check=False)
        name = f"agile-{uuid.uuid4().hex[:12]}"
        args = self._base_args(name, workdir) + ["bash", "-lc", command]
        start = time.monotonic()
        try:
            res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
            return ExecResult(
                res.returncode, res.stdout, res.stderr, False, time.monotonic() - start
            )
        except subprocess.TimeoutExpired as e:
            subprocess.run(["docker", "kill", name], capture_output=True)
            return ExecResult(
                124,
                (e.stdout or b"").decode(errors="replace")
                if isinstance(e.stdout, bytes)
                else (e.stdout or ""),
                f"timed out after {timeout}s",
                True,
                time.monotonic() - start,
            )

    def __repr__(self) -> str:
        return f"DockerSandbox({self.workspace}, image={self.image})"
