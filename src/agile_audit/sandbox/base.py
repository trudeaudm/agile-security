"""Sandbox interface: the only way the engine executes client code."""

from __future__ import annotations

import abc
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_s: float = 0.0

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    def tail(self, chars: int = 4000) -> str:
        text = (self.stdout + ("\n" + self.stderr if self.stderr else "")).strip()
        return text[-chars:]


class Sandbox(abc.ABC):
    """Runs commands against a workspace directory on the host.

    Implementations must ensure the command cannot reach the network or the host's
    secrets, and must enforce the timeout.
    """

    def __init__(self, workspace: Path):
        self.workspace = Path(workspace).resolve()

    @abc.abstractmethod
    def run(self, command: str, *, timeout: int = 600, workdir: str = ".") -> ExecResult:
        """Run a shell command with the workspace as /work (or its host path)."""

    def close(self) -> None:  # noqa: B027 - optional hook
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
