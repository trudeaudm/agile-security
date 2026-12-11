"""Triage agent: merges hunter candidates and tool signals into de-duplicated findings."""

from __future__ import annotations

import json
from typing import Any

from ..llm import LLM
from ..models import Candidate, Finding, Location, Severity, Signal, stable_id
from ..tiers import Tier
from .codetools import CodeBase
from .common import format_model, system_blocks
from .loop import parse_json
from .prompts import TRIAGE_SCHEMA, TRIAGE_TASK

# Tool signals below this severity are not worth a triage slot.
MIN_SIGNAL_SEVERITY = Severity.LOW


def signal_candidates(signals: list[Signal]) -> list[Candidate]:
    out = []
    for i, s in enumerate(signals, 1):
        if not s.severity.at_least(MIN_SIGNAL_SEVERITY):
            continue
        out.append(
            Candidate(
                id=f"S-{i}",
                title=f"{s.tool} {s.detector}",
                severity=s.severity,
                bug_class=s.detector,
                locations=s.locations[:3],
                description=s.description[:1200],
                attack_scenario="",
                source=f"{s.tool}:{s.detector}",
            )
        )
    return out


def _candidate_json(c: Candidate) -> dict[str, Any]:
    return {
        "id": c.id,
        "source": c.source,
        "title": c.title,
        "severity": c.severity.value,
        "bug_class": c.bug_class,
        "locations": [loc.short() for loc in c.locations],
        "description": c.description,
        "attack_scenario": c.attack_scenario,
    }


def triage(
    llm: LLM,
    code: CodeBase,
    tier: Tier,
    system_model: dict[str, Any],
    candidates: list[Candidate],
    signals: list[Signal],
) -> tuple[list[Finding], list[dict[str, str]]]:
    pool = candidates + signal_candidates(signals)
    if not pool:
        return [], []
    by_id = {c.id: c for c in pool}
    resp = llm.complete(
        tag="triage",
        model=tier.models.triage,
        system=system_blocks(code),
        messages=[
            {
                "role": "user",
                "content": TRIAGE_TASK.format(
                    system_model=format_model(system_model),
                    candidates=json.dumps([_candidate_json(c) for c in pool], indent=1),
                ),
            }
        ],
        output_schema=TRIAGE_SCHEMA,
        max_tokens=48000,
        effort="high",
    )
    data = parse_json(resp.text)
    findings: list[Finding] = []
    for issue in data["issues"]:
        members = [by_id[i] for i in issue["candidate_ids"] if i in by_id]
        sources = sorted({m.source for m in members}) or ["triage"]
        loc = Location(
            file=issue["file"],
            contract=issue["contract"] or None,
            function=issue["function"] or None,
            start_line=issue["start_line"] or None,
            end_line=issue["end_line"] or None,
        )
        extra = [
            m_loc
            for m in members
            for m_loc in m.locations
            if (m_loc.file, m_loc.function) != (loc.file, loc.function)
        ]
        findings.append(
            Finding(
                id=stable_id(issue["title"], loc.short(), prefix="F-"),
                title=issue["title"],
                severity=Severity(issue["severity"]),
                bug_class=issue["bug_class"],
                locations=[loc, *extra[:4]],
                description=issue["description"],
                impact=issue["impact"],
                attack_scenario=issue["attack_scenario"],
                recommendation=issue["recommendation"],
                sources=sources,
            )
        )
    findings.sort(key=lambda f: -f.severity.rank)
    return findings, data.get("dropped", [])


def fallback_merge(candidates: list[Candidate]) -> list[Finding]:
    """Deterministic merge used when the triage model cannot run (budget or time).

    Groups hunter candidates by file, function and bug class and keeps the most severe.
    Tool signals are not promoted without model review.
    """
    groups: dict[tuple[str, str, str], list[Candidate]] = {}
    for c in candidates:
        if not c.source.startswith("hunter:"):
            continue
        loc = c.locations[0]
        groups.setdefault((loc.file, loc.function or "", c.bug_class.lower()), []).append(c)
    findings = []
    for members in groups.values():
        top = max(members, key=lambda c: c.severity.rank)
        findings.append(
            Finding(
                id=stable_id(top.title, top.locations[0].short(), prefix="F-"),
                title=top.title,
                severity=top.severity,
                bug_class=top.bug_class,
                locations=top.locations,
                description=top.description,
                impact="",
                attack_scenario=top.attack_scenario,
                sources=sorted({m.source for m in members}),
            )
        )
    findings.sort(key=lambda f: -f.severity.rank)
    return findings
