"""Context agent: writes the system model every later agent works from."""

from __future__ import annotations

from typing import Any

from ..llm import LLM
from ..tiers import Tier
from .codetools import CodeBase
from .common import system_blocks
from .loop import parse_json
from .prompts import CONTEXT_SCHEMA, CONTEXT_TASK, LENSES


def build_system_model(llm: LLM, code: CodeBase, tier: Tier) -> dict[str, Any]:
    resp = llm.complete(
        tag="context",
        model=tier.models.context,
        system=system_blocks(code),
        messages=[{"role": "user", "content": CONTEXT_TASK.format(lenses=", ".join(LENSES))}],
        output_schema=CONTEXT_SCHEMA,
        effort="high",
    )
    if resp.stop_reason == "refusal":
        return {}
    return parse_json(resp.text)
