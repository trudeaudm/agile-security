"""Run the pipeline over a suite of benchmark cases and score it.

Results go to <out>/: one JSON per case under cases/, each audit's job folder under jobs/,
and summary.md / summary.json for the suite. Re-running with the same <out> skips cases
already scored and resumes unfinished audits.
"""

from __future__ import annotations

import json
import logging
import time
import traceback
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from ..intake import TierMismatch
from ..llm import LLM, AnthropicLLM, Budget, CallLog
from ..pipeline import Pipeline
from ..sandbox import Sandbox, make_sandbox
from ..tiers import load_tier
from .dataset import Case
from .match import heuristic_match, llm_match
from .score import CaseScore, aggregate, model_call_stats, score_case

log = logging.getLogger(__name__)

LLMFactory = Callable[[Budget, Path], LLM]


def default_llm_factory(budget: Budget, job_dir: Path) -> LLM:
    return AnthropicLLM(budget, CallLog(job_dir / "calls.jsonl"))


def run_case(
    case: Case,
    manifest_dir: Path,
    out: Path,
    tier_name: str | None,
    judge: str,
    llm_factory: LLMFactory,
    sandbox_factory: Callable[[Path], Sandbox],
    judge_llm: LLM | None,
) -> CaseScore | None:
    """Audit and score one case; None when the code does not fit the tier."""
    tier = load_tier(tier_name or case.tier)
    job_dir = out / "jobs" / case.id
    job_dir.mkdir(parents=True, exist_ok=True)
    budget = Budget(tier.spend_cap_usd)
    t0 = time.time()
    try:
        result = Pipeline(
            case.resolved_source(manifest_dir),
            tier,
            job_dir,
            scope=case.scope,
            subdir=case.subdir,
            llm=llm_factory(budget, job_dir),
            sandbox_factory=sandbox_factory,
        ).run()
    except TierMismatch as e:
        log.info("case %s skipped: %s", case.id, e)
        return None
    except Exception as e:
        log.error("case %s failed: %s", case.id, e)
        (job_dir / "error.txt").write_text(traceback.format_exc())
        return CaseScore(
            case_id=case.id,
            known_high=sum(1 for t in case.scored if t.severity.value in ("high", "critical")),
            known_medium=sum(1 for t in case.scored if t.severity.value == "medium"),
            cost_usd=round(budget.spent_usd, 4),
            seconds=round(time.time() - t0, 1),
            error=f"{type(e).__name__}: {str(e)[:500]}",
        )
    if judge == "llm":
        assert judge_llm is not None
        matches = llm_match(judge_llm, case.scored, result.findings)
    else:
        matches = heuristic_match(case.scored, result.findings)
    s = score_case(case, result.findings, matches, budget.spent_usd, time.time() - t0)
    s.model_calls = model_call_stats(job_dir / "calls.jsonl")
    return s


def run_suite(
    cases: list[tuple[Case, Path]],
    out: Path,
    tier_name: str | None = None,
    judge: str = "llm",
    llm_factory: LLMFactory = default_llm_factory,
    sandbox_factory: Callable[[Path], Sandbox] = make_sandbox,
    judge_llm: LLM | None = None,
) -> dict:
    out = Path(out)
    (out / "cases").mkdir(parents=True, exist_ok=True)
    if judge == "llm" and judge_llm is None:
        judge_llm = AnthropicLLM(Budget(1000.0), CallLog(out / "judge-calls.jsonl"))
    scores: list[CaseScore] = []
    skipped: list[str] = []
    for case, manifest_dir in cases:
        path = out / "cases" / f"{case.id}.json"
        if path.exists():
            saved = json.loads(path.read_text())
            saved.pop("recall", None)
            saved.pop("precision", None)
            scores.append(CaseScore(**saved))
            continue
        log.info("benchmark case %s", case.id)
        s = run_case(
            case, manifest_dir, out, tier_name, judge, llm_factory, sandbox_factory, judge_llm
        )
        if s is None:
            skipped.append(case.id)
            continue
        if s.error is None:  # failed cases are retried on the next run
            path.write_text(json.dumps(s.to_dict(), indent=1))
        scores.append(s)
    summary = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "tier": tier_name or "per case",
        "judge": judge,
        "aggregate": aggregate(scores),
        "skipped_too_large_for_tier": skipped,
        "cases": [s.to_dict() for s in scores],
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    (out / "summary.md").write_text(render_summary(summary))
    return summary


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.0f}%"


def refusal_lines(a: dict) -> list[str]:
    """How often models declined, and how much of the result rests on the fallback model."""
    lines = []
    if a.get("poc_attempts"):
        lines += [
            f"Exploit step: {a['poc_attempts']} attempts; the first-choice model declined in "
            f"{a['poc_declined']} ({a['poc_unrescued']} with no fallback taking over). "
            f"{a['poc_confirmed']} exploits confirmed, {a['poc_confirmed_after_decline']} of "
            "them written by the fallback model.",
            "",
        ]
    calls = a.get("model_calls") or {}
    if calls:
        lines += ["| Stage | Calls | Declined | Served by |", "| --- | --- | --- | --- |"]
        for stage, st in sorted(calls.items()):
            served = ", ".join(f"{m} {n}" for m, n in sorted(st["served"].items()))
            lines.append(f"| {stage} | {st['calls']} | {st['declined']} | {served} |")
        lines.append("")
    return lines


def render_summary(summary: dict) -> str:
    a = summary["aggregate"]
    known = a["known_high"] + a["known_medium"]
    found = a["found_high"] + a["found_medium"]
    lines = [
        "# Benchmark results",
        "",
        f"Run {summary['generated_at']}, tier: {summary['tier']}, matching: {summary['judge']}.",
        "",
        f"**Found {found} of {known} known High and Medium findings ({_pct(a['recall'])}).** "
        f"High: {a['found_high']} of {a['known_high']} ({_pct(a['recall_high'])}). "
        f"Medium: {a['found_medium']} of {a['known_medium']} ({_pct(a['recall_medium'])}).",
        "",
        f"Precision against known findings: {_pct(a['precision'])} of reported Medium-or-above "
        "findings match a known one. This is a lower bound: some unmatched findings may be "
        "real issues the contest did not record.",
        "",
        f"Known findings found with a working exploit test: {a['found_confirmed']}. "
        f"Total AI cost: ${a['cost_usd']:.2f}. Total time: {a['hours']} hours. "
        f"Cases: {a['cases']} ({a['cases_failed']} failed"
        + (
            f", {len(summary['skipped_too_large_for_tier'])} skipped as too large for the tier"
            if summary.get("skipped_too_large_for_tier")
            else ""
        )
        + ").",
        "",
        *refusal_lines(a),
        "| Case | Known H/M | Found H/M | Recall | Reported | Precision | Confirmed | Cost | "
        "Minutes |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for c in summary["cases"]:
        if c.get("error"):
            lines.append(
                f"| {c['case_id']} | {c['known_high']}/{c['known_medium']} | failed: "
                f"{c['error'][:80]} | | | | | ${c['cost_usd']:.2f} | {c['seconds'] / 60:.0f} |"
            )
            continue
        lines.append(
            f"| {c['case_id']} | {c['known_high']}/{c['known_medium']} | "
            f"{c['found_high']}/{c['found_medium']} | {_pct(c['recall'])} | {c['reported']} | "
            f"{_pct(c['precision'])} | {c['found_confirmed']} | ${c['cost_usd']:.2f} | "
            f"{c['seconds'] / 60:.0f} |"
        )
    lines.append("")
    return "\n".join(lines)
