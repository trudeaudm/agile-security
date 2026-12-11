"""Pieces shared by the agents: the cached prompt prefix and small formatters."""

from __future__ import annotations

import json
from typing import Any

from ..models import Signal
from .codetools import CodeBase
from .prompts import CODE_HEADER, PREAMBLE


def system_blocks(code: CodeBase) -> list[dict[str, Any]]:
    """Preamble + full in-scope code. Identical for every agent in a job, so it caches."""
    info = code.info
    header = CODE_HEADER.format(
        framework=info.framework, nfiles=len(info.in_scope), nsloc=info.nsloc
    )
    return [
        {"type": "text", "text": PREAMBLE},
        {
            "type": "text",
            "text": header + "\n" + code.bundle(),
            "cache_control": {"type": "ephemeral"},
        },
    ]


def format_model(system_model: dict[str, Any] | None) -> str:
    if not system_model:
        return "(not available)"
    return json.dumps(system_model, indent=1)


def format_signals(signals: list[Signal], limit: int = 40) -> str:
    if not signals:
        return "(none)"
    ranked = sorted(signals, key=lambda s: -s.severity.rank)[:limit]
    lines = []
    for s in ranked:
        where = ", ".join(loc.short() for loc in s.locations[:3])
        first = s.description.splitlines()[0][:240] if s.description else ""
        lines.append(f"- [{s.severity}] {s.tool}:{s.detector} at {where}: {first}")
    return "\n".join(lines)
