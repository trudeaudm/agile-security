"""Read-only access to the project's code for agents (runs on the host, executes nothing)."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

from ..models import ProjectInfo
from .loop import Tool

MAX_READ_LINES = 400
MAX_GREP_HITS = 80
SKIP_DIRS = {".git", "out", "cache", "out-agile", "cache-agile", "artifacts", ".agile"}


class CodeBase:
    def __init__(self, info: ProjectInfo):
        self.info = info
        self.root = Path(info.root).resolve()

    def _resolve(self, rel: str) -> Path:
        p = (self.root / rel.lstrip("/")).resolve()
        if p != self.root and self.root not in p.parents:
            raise ValueError("path is outside the project")
        return p

    def numbered(self, rel: str, start: int = 1, end: int | None = None) -> str:
        lines = self._resolve(rel).read_text(errors="replace").splitlines()
        end = min(end or len(lines), len(lines))
        start = max(1, start)
        width = len(str(end))
        return "\n".join(f"{i:>{width}}| {lines[i - 1]}" for i in range(start, end + 1))

    def bundle(self) -> str:
        """All in-scope files with line numbers, for the cached prompt prefix."""
        parts = []
        for rel in self.info.in_scope:
            parts.append(f'<file path="{rel}">\n{self.numbered(rel)}\n</file>')
        return "\n\n".join(parts)

    # Tool handlers -------------------------------------------------------------------

    def read_file(self, inp: dict[str, Any]) -> str:
        path = inp["path"]
        start = int(inp.get("start_line") or 1)
        end = inp.get("end_line") or start + MAX_READ_LINES - 1
        end = min(int(end), start + MAX_READ_LINES - 1)
        p = self._resolve(path)
        if not p.is_file():
            raise ValueError(f"{path} is not a file")
        total = len(p.read_text(errors="replace").splitlines())
        body = self.numbered(path, start, end)
        more = f"\n[... {total - end} more lines]" if end < total else ""
        return f"{path} (lines {start}-{min(end, total)} of {total})\n{body}{more}"

    def list_files(self, inp: dict[str, Any]) -> str:
        base = self._resolve(inp.get("directory") or ".")
        out = []
        for p in sorted(base.rglob("*")):
            rel = p.relative_to(self.root)
            if any(part in SKIP_DIRS or part == "node_modules" for part in rel.parts):
                continue
            if p.is_file() and p.suffix in (".sol", ".md", ".toml", ".json", ".txt"):
                out.append(rel.as_posix())
            if len(out) >= 300:
                out.append("[... truncated]")
                break
        return "\n".join(out) or "(no files)"

    def grep(self, inp: dict[str, Any]) -> str:
        try:
            rx = re.compile(inp["pattern"])
        except re.error as e:
            raise ValueError(f"bad regex: {e}") from e
        glob = inp.get("path_glob") or "**/*.sol"
        hits: list[str] = []
        for p in sorted(self.root.rglob("*.sol")):
            rel = p.relative_to(self.root).as_posix()
            if any(part in SKIP_DIRS for part in p.relative_to(self.root).parts):
                continue
            if not fnmatch.fnmatch(rel, glob):
                continue
            for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{rel}:{i}: {line.strip()[:200]}")
                    if len(hits) >= MAX_GREP_HITS:
                        return "\n".join(hits) + "\n[... more matches truncated]"
        return "\n".join(hits) or "(no matches)"

    def tools(self) -> list[Tool]:
        return [
            Tool(
                "read_file",
                "Read a file from the project with line numbers (dependencies under lib/ and "
                f"node_modules/ included). At most {MAX_READ_LINES} lines per call.",
                {
                    "path": {"type": "string", "description": "Path relative to project root"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                self.read_file,
                required=["path"],
            ),
            Tool(
                "grep",
                "Search Solidity files for a regular expression. Returns file:line: text.",
                {
                    "pattern": {"type": "string", "description": "Python regular expression"},
                    "path_glob": {
                        "type": "string",
                        "description": "Glob on the relative path, e.g. 'src/**/*.sol' or "
                        "'lib/openzeppelin-contracts/**'. Default: all .sol files.",
                    },
                },
                self.grep,
                required=["pattern"],
            ),
            Tool(
                "list_files",
                "List source, docs and config files under a directory.",
                {"directory": {"type": "string"}},
                self.list_files,
                required=[],
            ),
        ]
