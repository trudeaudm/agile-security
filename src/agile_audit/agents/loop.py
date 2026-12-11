"""A small tool-use loop shared by every agent.

The orchestrator owns the loop: it executes tools itself (reading code on the host, running
tests in the sandbox), charges every call to the job budget, and stops at a turn limit.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..llm import LLM, BudgetExceeded, StageLimit

log = logging.getLogger(__name__)


@dataclass
class Tool:
    name: str
    description: str
    properties: dict[str, Any]
    handler: Callable[[dict[str, Any]], str]
    required: list[str] | None = None
    ends_turn: bool = False  # the agent is done once it calls this tool

    def schema(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "strict": True,
            "input_schema": {
                "type": "object",
                "properties": self.properties,
                "required": self.required if self.required is not None else list(self.properties),
                "additionalProperties": False,
            },
        }


@dataclass
class AgentRun:
    messages: list[dict[str, Any]]
    turns: int = 0
    stop: str = ""  # done, end_turn, max_turns, budget, time, refusal, max_tokens
    final_text: str = ""
    tool_calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    models: list[str] = field(default_factory=list)  # models that served turns, in order
    # Every time a model declined: {"turn", "model", "category", "rescued_by", "how"}.
    # how is "server" (the API's fallback), "client" (our retry on fallback_model) or None.
    declines: list[dict[str, Any]] = field(default_factory=list)

    @property
    def fell_back(self) -> bool:
        return any(d["rescued_by"] for d in self.declines)


class ToolInputError(Exception):
    pass


def _validate(tool: Tool, data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ToolInputError("tool input must be a JSON object")
    req = tool.required if tool.required is not None else list(tool.properties)
    missing = [k for k in req if k not in data]
    if missing:
        raise ToolInputError(f"missing required fields: {', '.join(missing)}")
    return data


def run_agent(
    llm: LLM,
    *,
    tag: str,
    model: str,
    system: list[dict[str, Any]] | str,
    task: str | list[dict[str, Any]],
    tools: list[Tool],
    max_turns: int,
    effort: str = "medium",
    wrap_up_at: int = 3,
    fallback_model: str | None = None,
) -> AgentRun:
    """Run the loop. When a turn is declined (stop_reason "refusal") and the API's own
    fallback did not rescue it, the same request is sent once more on fallback_model, which
    then serves the rest of the run. Every decline is recorded in run.declines."""
    by_name = {t.name: t for t in tools}
    schemas = [t.schema() for t in tools]
    run = AgentRun(messages=[{"role": "user", "content": task}])
    while run.turns < max_turns:
        run.turns += 1
        try:
            resp = llm.complete(
                tag=f"{tag}:t{run.turns}",
                model=model,
                system=system,
                messages=run.messages,
                tools=schemas,
                effort=effort,
            )
        except StageLimit as e:
            run.stop = "budget" if isinstance(e, BudgetExceeded) else "time"
            return run
        for fb in resp.fallbacks:
            run.declines.append(
                {
                    "turn": run.turns,
                    "model": fb["from"],
                    "category": fb["category"],
                    "rescued_by": fb["to"],
                    "how": "server",
                }
            )
            log.warning(
                "%s: %s declined (%s); the API's fallback %s continued",
                tag,
                fb["from"],
                fb["category"],
                fb["to"],
            )
        if resp.stop_reason == "refusal" and fallback_model and resp.model != fallback_model:
            run.declines.append(
                {
                    "turn": run.turns,
                    "model": resp.model,
                    "category": resp.refusal_category,
                    "rescued_by": fallback_model,
                    "how": "client",
                }
            )
            log.warning(
                "%s: %s declined (%s); retrying the turn on %s",
                tag,
                resp.model,
                resp.refusal_category,
                fallback_model,
            )
            model = fallback_model
            continue
        if resp.model and resp.model not in run.models:
            run.models.append(resp.model)
        run.messages.append({"role": "assistant", "content": resp.content})
        run.final_text = resp.text or run.final_text
        if resp.stop_reason == "refusal":
            run.declines.append(
                {
                    "turn": run.turns,
                    "model": resp.model,
                    "category": resp.refusal_category,
                    "rescued_by": None,
                    "how": None,
                }
            )
        if resp.stop_reason == "refusal" or (
            resp.stop_reason == "max_tokens" and not resp.tool_uses
        ):
            run.stop = resp.stop_reason
            return run
        if not resp.tool_uses:
            run.stop = "end_turn"
            return run
        if resp.stop_reason == "max_tokens":
            # A truncated tool call can still parse as a valid partial object: never run it.
            run.messages.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": b["id"],
                            "content": "Error: your output was cut off; retry with less text.",
                            "is_error": True,
                        }
                        for b in resp.tool_uses
                    ],
                }
            )
            continue

        results, done = [], False
        for block in resp.tool_uses:
            tool = by_name.get(block["name"])
            try:
                if tool is None:
                    raise ToolInputError(f"unknown tool {block['name']!r}")
                data = _validate(tool, block.get("input"))
                out = tool.handler(data)
                run.tool_calls.append((tool.name, data))
                results.append({"type": "tool_result", "tool_use_id": block["id"], "content": out})
                done = done or tool.ends_turn
            except Exception as e:  # tool failures go back to the model, not up the stack
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block["id"],
                        "content": f"Error: {e}",
                        "is_error": True,
                    }
                )
        run.messages.append({"role": "user", "content": results})
        if done:
            run.stop = "done"
            return run
        left = max_turns - run.turns
        if 0 < left <= wrap_up_at:
            run.messages.append(
                {
                    "role": "system",
                    "content": f"{left} turn(s) left. Record anything you have confirmed now, "
                    "then call the finishing tool.",
                }
            )
    run.stop = "max_turns"
    return run


def parse_json(text: str) -> Any:
    """Parse a structured-output reply (tolerates a fenced block)."""
    t = text.strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[1].rsplit("```", 1)[0]
    return json.loads(t)
