"""Exploit (PoC) agent: writes a Foundry test that demonstrates a finding, in a sandbox."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from ..llm import LLM
from ..models import Evidence, Finding, PocResult, ProjectInfo, Severity
from ..sandbox import Sandbox
from ..tiers import Tier
from ..verify import run_forge_test, verify_poc
from ..workspace import POC_DIR, clone_workspace
from .codetools import CodeBase
from .common import format_model, system_blocks
from .loop import AgentRun, Tool, run_agent
from .prompts import POC_TASK

log = logging.getLogger(__name__)


def poc_path_for(finding_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_]", "_", finding_id)
    return f"{POC_DIR}/PoC_{safe}.t.sol"


def finding_brief(f: Finding) -> str:
    return json.dumps(
        {
            "title": f.title,
            "severity": f.severity.value,
            "bug_class": f.bug_class,
            "locations": [loc.short() for loc in f.locations],
            "description": f.description,
            "impact": f.impact,
            "attack_scenario": f.attack_scenario,
        },
        indent=1,
    )


class PocAgent:
    def __init__(
        self,
        llm: LLM,
        finding: Finding,
        info: ProjectInfo,
        tier: Tier,
        workspace: Path,
        sandbox: Sandbox,
    ):
        self.llm, self.finding, self.info, self.tier = llm, finding, info, tier
        self.workspace, self.sandbox = Path(workspace), sandbox
        self.test_rel = poc_path_for(finding.id)
        self.max_runs = tier.poc.max_attempts * 2
        self.runs = 0
        self.last_pass = False
        self.source: str | None = None
        self.outcome = "gave_up"
        self.submitted = False
        self.explanation = ""
        self.last_output = ""
        self.run_info: AgentRun | None = None

    def _write(self, inp: dict[str, Any]) -> str:
        self.source = inp["content"]
        path = self.workspace / self.test_rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.source)
        self.last_pass = False
        return f"Saved {self.test_rel} ({len(self.source.splitlines())} lines)."

    def _run(self, inp: dict[str, Any]) -> str:
        if self.source is None:
            raise ValueError("write the test with write_test first")
        if self.runs >= self.max_runs:
            raise ValueError("no test runs left; call submit")
        self.runs += 1
        run = run_forge_test(self.sandbox, self.test_rel)
        self.last_pass = run.passed
        self.last_output = run.output
        status = "PASSED" if run.passed else ("FAILED" if run.compiled else "DID NOT COMPILE")
        return f"test_exploit {status} (run {self.runs}/{self.max_runs})\n{run.output}"

    def _submit(self, inp: dict[str, Any]) -> str:
        self.outcome = inp["outcome"]
        self.submitted = True
        self.explanation = inp["explanation"]
        return "Submitted."

    def run(self, system_model: dict[str, Any]) -> None:
        code = CodeBase(self.info.model_copy(update={"root": str(self.workspace)}))
        tools = code.tools() + [
            Tool(
                "write_test",
                f"Write (or overwrite) the exploit test file {self.test_rel}.",
                {"content": {"type": "string", "description": "Complete Solidity test file"}},
                self._write,
            ),
            Tool("run_test", "Compile and run the exploit test in the sandbox.", {}, self._run),
            Tool(
                "submit",
                "Finish with the outcome.",
                {
                    "outcome": {
                        "type": "string",
                        "enum": ["confirmed", "not_exploitable", "gave_up"],
                    },
                    "explanation": {"type": "string"},
                },
                self._submit,
                ends_turn=True,
            ),
        ]
        task = POC_TASK.format(
            system_model=format_model(system_model),
            finding_id=self.finding.id,
            finding=finding_brief(self.finding),
            test_path=self.test_rel,
            max_runs=self.max_runs,
        )
        self.run_info = run_agent(
            self.llm,
            tag=f"poc:{self.finding.id}",
            model=self.tier.models.poc,
            system=system_blocks(code),
            task=task,
            tools=tools,
            max_turns=self.max_runs * 3 + 6,
            effort="high",
            fallback_model=self.tier.models.poc_fallback,
        )


def run_pocs(
    llm: LLM,
    findings: list[Finding],
    info: ProjectInfo,
    tier: Tier,
    system_model: dict[str, Any],
    base: Path,
    scratch: Path,
    make_sandbox: Callable[[Path], Sandbox],
    max_parallel: int = 3,
) -> None:
    """Attempt exploits for findings at or above the tier's threshold; updates them in place.

    Evidence: CONFIRMED only when the verifier's clean re-run passes. A finding the agent
    shows to be wrong is downgraded to low; one it could not demonstrate is UNCONFIRMED.
    """
    eligible = [f for f in findings if f.severity.at_least(tier.poc.threshold)]
    eligible = sorted(eligible, key=lambda f: -f.severity.rank)[: tier.poc.max_candidates]

    def attempt(f: Finding) -> None:
        ws = clone_workspace(base, scratch / f"poc-{f.id}")
        agent = PocAgent(llm, f, info, tier, ws, make_sandbox(ws))
        try:
            agent.run(system_model)
        except Exception as e:  # one failed attempt must not stop the job
            log.warning("poc agent for %s failed: %s", f.id, e)
        f.poc_code = agent.source
        # A run can end without a submit (a refusal, the turn or time limit) right after the
        # test passed. The verifier and critic judge the test, so a passing test still goes
        # to them unless the agent itself said the bug is not exploitable.
        said_yes = agent.outcome == "confirmed" or not agent.submitted
        claimed = said_yes and agent.last_pass and agent.source
        verified = False
        output = agent.last_output
        if claimed:
            check = verify_poc(
                base, info, agent.test_rel, agent.source, scratch / f"verify-{f.id}", make_sandbox
            )
            verified = check.passed
            output = check.output
        f.poc = PocResult(
            test_file=agent.test_rel,
            test_name="test_exploit",
            passed=verified,
            attempts=agent.runs,
            output_tail=output[-3000:],
            models=agent.run_info.models if agent.run_info else [],
            declines=agent.run_info.declines if agent.run_info else [],
        )
        f.verified = verified
        if verified:
            f.evidence = Evidence.CONFIRMED
        elif agent.outcome == "not_exploitable":
            f.original_severity = f.original_severity or f.severity
            f.severity = min(f.severity, Severity.LOW, key=lambda s: s.rank)
            f.evidence = Evidence.UNCONFIRMED
            f.critic_notes = f"Exploit agent: {agent.explanation}".strip()
        else:
            f.evidence = Evidence.UNCONFIRMED

    def safe_attempt(f: Finding) -> None:
        try:
            attempt(f)
        except Exception as e:
            log.error("exploit stage failed for %s: %s", f.id, e)
            f.evidence = Evidence.UNCONFIRMED

    with ThreadPoolExecutor(max_workers=max_parallel) as pool:
        list(pool.map(safe_attempt, eligible))
