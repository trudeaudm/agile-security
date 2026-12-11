"""Scripted stand-in for the Claude API, for tests and offline pipeline runs."""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable
from typing import Any

from .budget import Budget
from .client import LLMResponse, Usage

_ids = itertools.count(1)


def text(t: str) -> dict[str, Any]:
    return {"type": "text", "text": t}


def tool_use(name: str, **inputs: Any) -> dict[str, Any]:
    return {"type": "tool_use", "id": f"toolu_fake{next(_ids)}", "name": name, "input": inputs}


def reply(*blocks: dict[str, Any], stop_reason: str | None = None) -> LLMResponse:
    if stop_reason is None:
        stop_reason = "tool_use" if any(b["type"] == "tool_use" for b in blocks) else "end_turn"
    return LLMResponse(content=list(blocks), stop_reason=stop_reason, model="fake")


def json_reply(obj: Any) -> LLMResponse:
    return reply(text(json.dumps(obj)))


Responder = Callable[[dict[str, Any]], LLMResponse]


class ScriptedLLM:
    """Routes each call by its tag prefix ('hunter', 'triage', ...) to a responder function.

    A responder gets the call's arguments as a dict and returns an LLMResponse. Every call
    is charged `cost_per_call` so budget logic is exercised.
    """

    def __init__(
        self,
        responders: dict[str, Responder],
        cost_per_call: float = 0.01,
        budget: Budget | None = None,
    ):
        self.responders = responders
        self.cost_per_call = cost_per_call
        self.budget = budget or Budget(1000.0)
        self.calls: list[dict[str, Any]] = []

    def complete(self, **kwargs: Any) -> LLMResponse:
        tag = kwargs["tag"]
        self.budget.ensure(what=tag)
        self.calls.append(kwargs)
        key = next((k for k in self.responders if tag.startswith(k)), None)
        if key is None:
            raise KeyError(f"no scripted responder for call tagged {tag!r}")
        resp = self.responders[key](kwargs)
        resp.usage = Usage(cost_usd=self.cost_per_call)
        self.budget.charge(self.cost_per_call, tag)
        return resp
