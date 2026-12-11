"""Deterministic report rendering.

Everything in the report comes from `Finding` records that passed triage, the exploit stage
and the critic. The only model-written text is the executive summary, and it is given the
same structured data, so it cannot introduce issues that never passed the earlier stages.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..models import Evidence, Finding, ProjectInfo, Severity
from ..tiers import Tier

PREFIX = {
    Severity.CRITICAL: "C",
    Severity.HIGH: "H",
    Severity.MEDIUM: "M",
    Severity.LOW: "L",
    Severity.INFO: "I",
}
EVIDENCE_LABEL = {
    Evidence.CONFIRMED: "Confirmed by exploit test",
    Evidence.LIKELY: "Likely (not exploit-tested)",
    Evidence.UNCONFIRMED: "Unconfirmed (exploit attempt failed)",
    Evidence.INFORMATIONAL: "Informational",
}
SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

DISCLAIMER = (
    "This report was produced by Agile Security's automated audit pipeline. An audit "
    "reduces risk; it does not guarantee that the code is free of vulnerabilities. Findings "
    "marked as confirmed were reproduced by an exploit test in an isolated environment. "
    "Findings marked likely or unconfirmed were not proven by a test and should be reviewed "
    "by your team."
)


@dataclass
class ReportData:
    info: ProjectInfo
    tier: Tier
    findings: list[Finding]
    system_model: dict[str, Any] = field(default_factory=dict)
    executive_summary: str = ""
    notes: list[str] = field(default_factory=list)  # e.g. stages skipped for time or budget
    job_id: str = ""
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).strftime("%Y-%m-%d"))


def number_findings(findings: list[Finding]) -> dict[str, str]:
    """Report ids like H-01, ordered by severity then confirmed first. Returns id -> number."""
    ordered = sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.evidence != Evidence.CONFIRMED, f.title),
    )
    counters: dict[Severity, int] = {}
    out = {}
    for f in ordered:
        counters[f.severity] = counters.get(f.severity, 0) + 1
        out[f.id] = f"{PREFIX[f.severity]}-{counters[f.severity]:02d}"
    return out


def summary_counts(findings: list[Finding]) -> dict[str, dict[str, int]]:
    counts = {s.value: {"total": 0, "confirmed": 0} for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity.value]["total"] += 1
        if f.evidence == Evidence.CONFIRMED:
            counts[f.severity.value]["confirmed"] += 1
    return counts


def _md_escape_cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def _finding_md(num: str, f: Finding) -> str:
    lines = [f"### {num}: {f.title}", ""]
    sev = f.severity.value.capitalize()
    if f.original_severity and f.original_severity != f.severity:
        sev += f" (raised as {f.original_severity.value.capitalize()})"
    lines += [
        f"**Severity:** {sev}  ",
        f"**Evidence:** {EVIDENCE_LABEL[f.evidence]}  ",
        "**Location:** " + "; ".join(f"`{loc.short()}`" for loc in f.locations),
        "",
        "**Description**",
        "",
        f.description.strip(),
        "",
    ]
    if f.impact:
        lines += ["**Impact**", "", f.impact.strip(), ""]
    if f.attack_scenario:
        lines += ["**Attack scenario**", "", f.attack_scenario.strip(), ""]
    if f.recommendation:
        lines += ["**Recommendation**", "", f.recommendation.strip(), ""]
    if f.poc and f.poc_code:
        status = "passes" if f.poc.passed else "does not pass"
        lines += [
            f"**Exploit test** (`{f.poc.test_file}`, {status} in a clean run)",
            "",
            *poc_provenance(f),
            "```solidity",
            f.poc_code.strip(),
            "```",
            "",
        ]
    if f.critic_notes:
        lines += ["**Reviewer notes**", "", f.critic_notes.strip(), ""]
    return "\n".join(lines)


def render_markdown(d: ReportData) -> str:
    nums = number_findings(d.findings)
    by_num = sorted(d.findings, key=lambda f: (-f.severity.rank, nums[f.id]))
    counts = summary_counts(d.findings)
    info = d.info
    out = [
        "# Security audit report",
        "",
        "| | |",
        "| --- | --- |",
        f"| Project | {info.origin or Path(info.root).name} |",
        f"| Commit | `{info.commit or 'n/a'}` |",
        f"| Code hash | `{info.code_hash[:16]}` |",
        f"| Tier | {d.tier.display_name} |",
        f"| Date | {d.generated_at} |",
        f"| Scope | {len(info.in_scope)} files, {info.nsloc} nSLOC |",
        "",
        "## Summary",
        "",
        "| Severity | Findings | Confirmed by exploit test |",
        "| --- | --- | --- |",
    ]
    for s in SEVERITY_ORDER:
        c = counts[s.value]
        out.append(f"| {s.value.capitalize()} | {c['total']} | {c['confirmed']} |")
    out.append("")
    if d.executive_summary:
        out += [d.executive_summary.strip(), ""]
    if d.system_model.get("summary"):
        out += ["## System overview", "", d.system_model["summary"].strip(), ""]
    if d.notes:
        out += ["## Notes on this run", ""] + [f"- {n}" for n in d.notes] + [""]

    main = [f for f in by_num if f.severity != Severity.INFO]
    info_f = [f for f in by_num if f.severity == Severity.INFO]
    out += ["## Findings", ""]
    if main:
        out += [
            "| ID | Title | Severity | Evidence |",
            "| --- | --- | --- | --- |",
        ]
        for f in main:
            out.append(
                f"| {nums[f.id]} | {_md_escape_cell(f.title)} | {f.severity.value.capitalize()}"
                f" | {EVIDENCE_LABEL[f.evidence]} |"
            )
        out.append("")
        for f in main:
            out += [_finding_md(nums[f.id], f), ""]
    else:
        out += ["No issues of Low severity or above were found.", ""]
    if info_f:
        out += ["## Informational", ""]
        for f in info_f:
            out += [_finding_md(nums[f.id], f), ""]
    out += [
        "## Scope",
        "",
        "| File | nSLOC |",
        "| --- | --- |",
    ]
    out += [f"| `{p}` | {n} |" for p, n in sorted(info.nsloc_by_file.items())]
    out += ["", "## Disclaimer", "", DISCLAIMER, ""]
    return "\n".join(out)


def poc_provenance(f: Finding) -> list[str]:
    """One line saying which model wrote the test when the first choice declined."""
    if not f.poc or not f.poc.declines:
        return []
    d = f.poc.declines[0]
    cat = f" ({d['category']} safeguard)" if d.get("category") else ""
    if any(x["rescued_by"] for x in f.poc.declines):
        by = ", ".join(f.poc.models) or d["rescued_by"]
        text = f"Written by {by} after {d['model']} declined{cat}."
    else:
        text = f"{d['model']} declined{cat} before finishing; the test was checked as left."
    return [f"_{text}_", ""]


def findings_json(d: ReportData) -> dict[str, Any]:
    nums = number_findings(d.findings)
    return {
        "job_id": d.job_id,
        "generated_at": d.generated_at,
        "tier": d.tier.name,
        "project": {
            "origin": d.info.origin,
            "commit": d.info.commit,
            "code_hash": d.info.code_hash,
            "in_scope": d.info.in_scope,
            "nsloc": d.info.nsloc,
        },
        "summary": summary_counts(d.findings),
        "notes": d.notes,
        "findings": [
            {"number": nums[f.id], **f.model_dump(mode="json")}
            for f in sorted(d.findings, key=lambda f: nums[f.id])
        ],
    }


def write_report(d: ReportData, out_dir: Path) -> dict[str, Path]:
    out_dir = Path(out_dir)
    (out_dir / "pocs").mkdir(parents=True, exist_ok=True)
    md = out_dir / "report.md"
    md.write_text(render_markdown(d))
    js = out_dir / "findings.json"
    js.write_text(json.dumps(findings_json(d), indent=2))
    nums = number_findings(d.findings)
    for f in d.findings:
        if f.poc_code:
            (out_dir / "pocs" / f"{nums[f.id]}.t.sol").write_text(f.poc_code)
    return {"markdown": md, "json": js, "pocs": out_dir / "pocs"}
