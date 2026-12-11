"""Critic agent: argues against every finding before it reaches the report.

Disagreement lowers severity rather than deleting: an invalid finding is kept as
informational with the critic's reason, so nothing disappears silently.
"""

from __future__ import annotations

import json
from typing import Any

from ..llm import LLM
from ..models import Evidence, Finding, Severity
from ..tiers import Tier
from .codetools import CodeBase
from .common import format_model, system_blocks
from .loop import parse_json
from .prompts import CRITIC_SCHEMA, CRITIC_TASK


def _finding_json(f: Finding) -> dict[str, Any]:
    d: dict[str, Any] = {
        "id": f.id,
        "title": f.title,
        "severity": f.severity.value,
        "locations": [loc.short() for loc in f.locations],
        "description": f.description,
        "impact": f.impact,
        "attack_scenario": f.attack_scenario,
        "evidence": f.evidence.value,
    }
    if f.poc_code:
        d["exploit_test"] = f.poc_code
        d["exploit_test_passed_in_clean_run"] = f.verified
    return d


def criticise(
    llm: LLM, code: CodeBase, tier: Tier, system_model: dict[str, Any], findings: list[Finding]
) -> None:
    if not tier.critic.enabled:
        return
    reviewable = [f for f in findings if f.severity.at_least(Severity.LOW)]
    if not reviewable:
        return
    resp = llm.complete(
        tag="critic",
        model=tier.models.critic,
        system=system_blocks(code),
        messages=[
            {
                "role": "user",
                "content": CRITIC_TASK.format(
                    system_model=format_model(system_model),
                    findings=json.dumps([_finding_json(f) for f in reviewable], indent=1),
                ),
            }
        ],
        output_schema=CRITIC_SCHEMA,
        max_tokens=32000,
        effort="high",
    )
    if resp.stop_reason == "refusal":
        return
    verdicts = {v["finding_id"]: v for v in parse_json(resp.text)["verdicts"]}
    for f in reviewable:
        v = verdicts.get(f.id)
        if not v:
            continue
        notes = v["notes"].strip()
        f.critic_notes = "\n".join(x for x in (f.critic_notes, notes) if x)
        new = Severity(v["severity"])
        if v["verdict"] == "invalid":
            new = Severity.INFO
            f.evidence = Evidence.INFORMATIONAL
        elif f.verified and not v["poc_honest"]:
            # A passing test that fakes the outcome does not count as proof.
            f.verified = False
            f.evidence = Evidence.UNCONFIRMED
        if new != f.severity:
            f.original_severity = f.original_severity or f.severity
            f.severity = new
    findings.sort(key=lambda f: (-f.severity.rank, f.evidence != Evidence.CONFIRMED))
