"""Thin wrapper over the Claude API that charges every call to the job budget and logs it.

Agents talk to the `LLM` protocol, so tests and the benchmark's replay mode can swap in a
scripted fake without touching agent code.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .budget import Budget
from .pricing import cost_usd

FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Models with no server-side refusal fallback.
_NO_FALLBACK = ("claude-haiku",)


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_usd: float = 0.0


@dataclass
class LLMResponse:
    content: list[dict[str, Any]]  # API content blocks as plain dicts, echoed back verbatim
    stop_reason: str
    model: str
    usage: Usage = field(default_factory=Usage)
    # Server-side fallbacks this turn: {"from": model, "to": model, "category": str | None}.
    fallbacks: list[dict[str, Any]] = field(default_factory=list)
    refusal_category: str | None = None  # set when stop_reason is "refusal"

    @property
    def text(self) -> str:
        return "".join(b.get("text", "") for b in self.content if b.get("type") == "text")

    @property
    def tool_uses(self) -> list[dict[str, Any]]:
        return [b for b in self.content if b.get("type") == "tool_use"]


class LLM(Protocol):
    budget: Budget

    def complete(
        self,
        *,
        tag: str,
        model: str,
        system: list[dict[str, Any]] | str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 16000,
        effort: str = "medium",
        output_schema: dict[str, Any] | None = None,
    ) -> LLMResponse: ...


class CallLog:
    """Append-only JSONL of every model call: the audit trail for disputes and tuning."""

    def __init__(self, path: Path | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict[str, Any]) -> None:
        if not self.path:
            return
        with self._lock, self.path.open("a") as f:
            f.write(json.dumps(record, default=str) + "\n")


def api_key_from_env() -> str | None:
    """The engine's Claude API key.

    AGILE_ANTHROPIC_API_KEY wins over ANTHROPIC_API_KEY: some hosts (Claude Code cloud
    sessions among them) manage ANTHROPIC_* variables for their own use and do not pass
    them through, so the engine can be given its key under its own name.
    """
    return os.environ.get("AGILE_ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")


class AnthropicLLM:
    def __init__(self, budget: Budget, log: CallLog | None = None, client: Any = None):
        import anthropic

        self.budget = budget
        self.log = log or CallLog(None)
        self.client = client or anthropic.Anthropic(
            api_key=api_key_from_env(),
            base_url=os.environ.get("AGILE_ANTHROPIC_BASE_URL", "https://api.anthropic.com"),
            max_retries=4,
            timeout=600,
        )

    def complete(
        self,
        *,
        tag: str,
        model: str,
        system: list[dict[str, Any]] | str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int = 16000,
        effort: str = "medium",
        output_schema: dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.budget.ensure(what=tag)
        output_config: dict[str, Any] = {"effort": effort}
        if output_schema:
            output_config["format"] = {"type": "json_schema", "schema": output_schema}
        kwargs: dict[str, Any] = dict(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=messages,
            output_config=output_config,
            cache_control={"type": "ephemeral"},
        )
        if tools:
            kwargs["tools"] = tools
        if not model.startswith(_NO_FALLBACK):
            # Security work can trip the cyber safety classifier; let the API retry the
            # request on a fallback model instead of failing the stage.
            kwargs["betas"] = [FALLBACK_BETA]
            kwargs["fallbacks"] = "default"
        started = time.monotonic()
        # Stream so long outputs never hit the SDK's non-streaming timeout guard.
        with self.client.beta.messages.stream(**kwargs) as stream:
            resp = stream.get_final_message()
        u = resp.usage
        usage = Usage(
            input_tokens=u.input_tokens or 0,
            output_tokens=u.output_tokens or 0,
            cache_read_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
            cache_write_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
        )
        usage.cost_usd = cost_usd(
            resp.model or model,
            usage.input_tokens,
            usage.output_tokens,
            usage.cache_read_tokens,
            usage.cache_write_tokens,
        )
        self.budget.charge(usage.cost_usd, tag)
        content = [b.to_dict() for b in resp.content]
        fallbacks = [
            {
                "from": (b.get("from") or {}).get("model"),
                "to": (b.get("to") or {}).get("model"),
                "category": (b.get("trigger") or {}).get("category"),
            }
            for b in content
            if b.get("type") == "fallback"
        ]
        details = getattr(resp, "stop_details", None)
        refusal_category = getattr(details, "category", None) if details else None
        self.log.write(
            {
                "tag": tag,
                "requested_model": model,
                "model": resp.model,
                "request_id": getattr(resp, "_request_id", None),
                "stop_reason": resp.stop_reason,
                "refusal_category": refusal_category,
                "fallbacks": fallbacks,
                "usage": usage.__dict__,
                "seconds": round(time.monotonic() - started, 2),
                "messages_in": len(messages),
                "last_message": messages[-1] if messages else None,
                "response": content,
            }
        )
        return LLMResponse(
            content=content,
            stop_reason=resp.stop_reason or "",
            model=resp.model,
            usage=usage,
            fallbacks=fallbacks,
            refusal_category=refusal_category,
        )
