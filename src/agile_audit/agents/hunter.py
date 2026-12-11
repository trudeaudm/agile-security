"""Hunter agents: each reads the whole in-scope code through one bug-class lens."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from ..llm import LLM
from ..models import Candidate, Location, Severity, Signal
from ..tiers import Tier
from .codetools import CodeBase
from .common import format_model, format_signals, system_blocks
from .loop import Tool, run_agent
from .prompts import HUNTER_TASK, LENSES, PASS_NOTES

log = logging.getLogger(__name__)

FINDING_PROPERTIES = {
    "title": {"type": "string", "description": "What is wrong and its consequence"},
    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
    "bug_class": {"type": "string", "description": "e.g. reentrancy, access-control, rounding"},
    "file": {"type": "string", "description": "In-scope file path"},
    "contract": {"type": "string"},
    "function": {"type": "string", "description": "Function name, or empty if contract-wide"},
    "start_line": {"type": "integer"},
    "end_line": {"type": "integer"},
    "description": {"type": "string", "description": "Root cause, citing the code"},
    "attack_scenario": {"type": "string", "description": "Numbered exploit or failure steps"},
}


class Hunter:
    def __init__(self, llm: LLM, code: CodeBase, tier: Tier, lens: str, pass_no: int):
        self.llm, self.code, self.tier = llm, code, tier
        self.lens, self.pass_no = lens, pass_no
        self.candidates: list[Candidate] = []
        self.summary = ""

    @property
    def name(self) -> str:
        return f"{self.lens}#{self.pass_no + 1}"

    def _report(self, inp: dict[str, Any]) -> str:
        if inp["file"] not in self.code.info.in_scope:
            raise ValueError(f"{inp['file']} is not in scope; report only in-scope code")
        cid = f"H-{self.lens}-{self.pass_no + 1}-{len(self.candidates) + 1}"
        self.candidates.append(
            Candidate(
                id=cid,
                title=inp["title"],
                severity=Severity(inp["severity"]),
                bug_class=inp["bug_class"],
                locations=[
                    Location(
                        file=inp["file"],
                        contract=inp.get("contract") or None,
                        function=inp.get("function") or None,
                        start_line=inp.get("start_line") or None,
                        end_line=inp.get("end_line") or None,
                    )
                ],
                description=inp["description"],
                attack_scenario=inp["attack_scenario"],
                source=f"hunter:{self.lens}",
            )
        )
        return f"Recorded as {cid}. Keep looking."

    def _finish(self, inp: dict[str, Any]) -> str:
        self.summary = inp.get("summary", "")
        return "Done."

    def run(self, system_model: dict[str, Any], signals: list[Signal]) -> list[Candidate]:
        tools = self.code.tools() + [
            Tool("report_finding", "Record one confirmed issue.", FINDING_PROPERTIES, self._report),
            Tool(
                "finish",
                "Call when you have reviewed the code through your lens.",
                {"summary": {"type": "string", "description": "What you covered"}},
                self._finish,
                ends_turn=True,
            ),
        ]
        task = HUNTER_TASK.format(
            system_model=format_model(system_model),
            signals=format_signals(signals),
            lens=self.lens,
            lens_description=LENSES.get(self.lens, ""),
            pass_note=PASS_NOTES[self.pass_no % len(PASS_NOTES)],
        )
        run = run_agent(
            self.llm,
            tag=f"hunter:{self.name}",
            model=self.tier.models.hunter,
            system=system_blocks(self.code),
            task=task,
            tools=tools,
            max_turns=self.tier.hunters.max_turns,
            effort=self.tier.hunters.effort,
        )
        log.info("hunter %s: %d candidates, stop=%s", self.name, len(self.candidates), run.stop)
        return self.candidates


def run_hunters(
    llm: LLM,
    code: CodeBase,
    tier: Tier,
    system_model: dict[str, Any],
    signals: list[Signal],
    max_parallel: int = 8,
) -> list[Candidate]:
    hunters = [
        Hunter(llm, code, tier, lens, p)
        for p in range(tier.hunters.passes)
        for lens in tier.hunters.lenses
    ]
    with ThreadPoolExecutor(max_workers=max_parallel) as pool:
        results = list(pool.map(lambda h: h.run(system_model, signals), hunters))
    return [c for batch in results for c in batch]
