"""The audit pipeline: one fixed sequence of stages, the same for every tier.

intake -> build -> static -> context -> hunt -> triage -> exploit -> critic -> report

Each stage writes a checkpoint under <job>/state/, so a crashed job resumes from the last
finished stage. Every stage has a share of the tier's deadline and of its AI spend cap;
when one runs out, the stage stops early and the report says so, rather than the job
missing its deadline or overspending.
"""

from __future__ import annotations

import json
import logging
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agents.codetools import CodeBase
from .agents.context import build_system_model
from .agents.critic import criticise
from .agents.hunter import run_hunters
from .agents.poc import run_pocs
from .agents.reporter import executive_summary
from .agents.triage import fallback_merge, triage
from .intake import check_tier, intake
from .llm import LLM, AnthropicLLM, Budget, CallLog, StageLimit, TimeUp
from .models import Candidate, Finding, ProjectInfo, Signal
from .report import ReportData, write_report
from .sandbox import Sandbox, make_sandbox
from .static import compile_project, run_static
from .tiers import Tier

log = logging.getLogger(__name__)

# (stage, share of the deadline by which it must finish, share of the spend cap to keep back)
STAGE_PLAN: dict[str, tuple[float, float]] = {
    "context": (0.10, 0.85),
    "hunt": (0.55, 0.40),
    "triage": (0.65, 0.30),
    "exploit": (0.88, 0.06),
    "critic": (0.95, 0.02),
    "report": (1.00, 0.00),
}


class BuildFailed(Exception):
    pass


class StagedLLM:
    """Passes calls through, but refuses new ones once the stage's time is up."""

    def __init__(self, inner: LLM, stop_at: float):
        self.inner, self.stop_at = inner, stop_at
        self.budget = inner.budget

    def complete(self, **kwargs: Any):
        if time.time() >= self.stop_at:
            raise TimeUp(f"stage time limit reached before {kwargs.get('tag')}")
        return self.inner.complete(**kwargs)


@dataclass
class AuditResult:
    job_dir: Path
    info: ProjectInfo
    findings: list[Finding]
    report: dict[str, Path]
    spend: dict[str, Any]
    notes: list[str] = field(default_factory=list)
    seconds: float = 0.0


class Pipeline:
    def __init__(
        self,
        source: str,
        tier: Tier,
        job_dir: Path,
        scope: list[str] | None = None,
        llm: LLM | None = None,
        sandbox_factory: Callable[[Path], Sandbox] = make_sandbox,
        keep_scratch: bool = False,
        subdir: str | None = None,
    ):
        self.source, self.tier, self.scope = source, tier, scope
        self.job_dir = Path(job_dir).resolve()
        self.state_dir = self.job_dir / "state"
        self.repo_dir = self.job_dir / "workspace"
        self.subdir = subdir
        self.workspace = self.repo_dir / subdir if subdir else self.repo_dir
        self.scratch = self.job_dir / "scratch"
        self.sandbox_factory = sandbox_factory
        self.keep_scratch = keep_scratch
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.job = self._load("job") or {"started_at": time.time(), "spent_usd": 0.0, "notes": []}
        self.budget = llm.budget if llm else Budget(tier.spend_cap_usd)
        self.budget.spent_usd = max(self.budget.spent_usd, self.job.get("spent_usd", 0.0))
        self.llm = llm or AnthropicLLM(self.budget, CallLog(self.job_dir / "calls.jsonl"))
        self.notes: list[str] = list(self.job.get("notes", []))
        self._save("job", self.job)

    # Checkpoints -------------------------------------------------------------------

    def _path(self, name: str) -> Path:
        return self.state_dir / f"{name}.json"

    def _load(self, name: str) -> Any:
        p = self._path(name)
        return json.loads(p.read_text()) if p.exists() else None

    def _save(self, name: str, data: Any) -> None:
        tmp = self._path(name).with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1, default=str))
        tmp.replace(self._path(name))

    def _checkpoint(self) -> None:
        self.job["spent_usd"] = self.budget.spent_usd
        self.job["notes"] = self.notes
        self._save("job", self.job)

    def _note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)
        log.warning(text)

    # Time and money ----------------------------------------------------------------

    @property
    def deadline(self) -> float:
        return self.job["started_at"] + self.tier.turnaround_hours * 3600

    def _stage_llm(self, stage: str) -> StagedLLM:
        share = STAGE_PLAN[stage][0]
        stop_at = self.job["started_at"] + share * self.tier.turnaround_hours * 3600
        return StagedLLM(self.llm, stop_at)

    def _run_stage(self, stage: str, fn: Callable[[LLM], Any]) -> Any:
        llm = self._stage_llm(stage)
        with self.budget.hold_back(STAGE_PLAN[stage][1]):
            try:
                return fn(llm)
            except StageLimit as e:
                self._note(f"The {stage} stage stopped early: {e}.")
                return None
            finally:
                self._checkpoint()

    # Stages ------------------------------------------------------------------------

    def stage_intake(self) -> ProjectInfo:
        saved = self._load("intake")
        if saved and self.workspace.exists():
            return ProjectInfo.model_validate(saved)
        info = intake(self.source, self.repo_dir, scope=self.scope, subdir=self.subdir)
        check_tier(info, self.tier)
        self._save("intake", info.model_dump())
        return info

    def stage_build_and_static(self, info: ProjectInfo) -> list[Signal]:
        saved = self._load("static")
        if saved is not None:
            return [Signal.model_validate(s) for s in saved]
        sandbox = self.sandbox_factory(self.workspace)
        build = compile_project(sandbox)
        if not build.ok:
            raise BuildFailed(build.tail(3000))
        signals, logs = run_static(sandbox, info)
        if not signals and logs.get("slither") and "error" in logs["slither"].lower():
            self._note("Slither could not analyse this project; static analysis was skipped.")
        self._save("static", [s.model_dump() for s in signals])
        return signals

    def stage_context(self, code: CodeBase) -> dict[str, Any]:
        saved = self._load("context")
        if saved is not None:
            return saved
        model = self._run_stage("context", lambda llm: build_system_model(llm, code, self.tier))
        model = model or {}
        self._save("context", model)
        return model

    def stage_hunt(self, code, model, signals) -> list[Candidate]:
        saved = self._load("hunt")
        if saved is not None:
            return [Candidate.model_validate(c) for c in saved]
        cands = self._run_stage(
            "hunt", lambda llm: run_hunters(llm, code, self.tier, model, signals)
        )
        cands = cands or []
        self._save("hunt", [c.model_dump() for c in cands])
        return cands

    def stage_triage(self, code, model, cands, signals) -> list[Finding]:
        saved = self._load("triage")
        if saved is not None:
            return [Finding.model_validate(f) for f in saved["findings"]]
        try:
            res = self._run_stage(
                "triage", lambda llm: triage(llm, code, self.tier, model, cands, signals)
            )
        except RuntimeError as e:
            log.error("triage failed: %s", e)
            res = None
        if res is None:
            self._note("Triage could not run; findings were merged without model review.")
            findings, dropped = fallback_merge(cands), []
        else:
            findings, dropped = res
        self._save("triage", {"findings": [f.model_dump() for f in findings], "dropped": dropped})
        return findings

    def stage_exploit(self, info, model, findings) -> list[Finding]:
        saved = self._load("exploit")
        if saved is not None:
            return [Finding.model_validate(f) for f in saved]
        self._run_stage(
            "exploit",
            lambda llm: run_pocs(
                llm,
                findings,
                info,
                self.tier,
                model,
                self.workspace,
                self.scratch,
                self.sandbox_factory,
            ),
        )
        self._save("exploit", [f.model_dump() for f in findings])
        return findings

    def stage_critic(self, code, model, findings) -> list[Finding]:
        saved = self._load("critic")
        if saved is not None:
            return [Finding.model_validate(f) for f in saved]
        self._run_stage("critic", lambda llm: criticise(llm, code, self.tier, model, findings))
        self._save("critic", [f.model_dump() for f in findings])
        return findings

    def stage_report(self, info, model, findings) -> dict[str, Path]:
        data = ReportData(
            info=info,
            tier=self.tier,
            findings=findings,
            system_model=model,
            notes=self.notes,
            job_id=self.job_dir.name,
        )
        summary = self._run_stage("report", lambda llm: executive_summary(llm, data))
        data.executive_summary = summary or ""
        return write_report(data, self.job_dir / "report")

    # Run ---------------------------------------------------------------------------

    def run(self) -> AuditResult:
        t0 = time.time()
        info = self.stage_intake()
        signals = self.stage_build_and_static(info)
        code = CodeBase(info)
        model = self.stage_context(code)
        cands = self.stage_hunt(code, model, signals)
        findings = self.stage_triage(code, model, cands, signals)
        findings = self.stage_exploit(info, model, findings)
        findings = self.stage_critic(code, model, findings)
        report = self.stage_report(info, model, findings)
        self._checkpoint()
        if not self.keep_scratch and self.scratch.exists():
            shutil.rmtree(self.scratch, ignore_errors=True)
        return AuditResult(
            job_dir=self.job_dir,
            info=info,
            findings=findings,
            report=report,
            spend=self.budget.summary(),
            notes=self.notes,
            seconds=time.time() - t0,
        )
