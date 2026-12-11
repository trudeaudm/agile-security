"""Report agent: writes only the executive summary, from structured data."""

from __future__ import annotations

import json

from ..llm import LLM, StageLimit
from ..models import Evidence
from ..report.render import ReportData, number_findings, summary_counts
from .prompts import SUMMARY_TASK


def executive_summary(llm: LLM, d: ReportData) -> str:
    nums = number_findings(d.findings)
    data = {
        "project": d.info.origin,
        "files_in_scope": len(d.info.in_scope),
        "nsloc": d.info.nsloc,
        "tier": d.tier.display_name,
        "system_summary": d.system_model.get("summary", ""),
        "counts_by_severity": summary_counts(d.findings),
        "findings": [
            {
                "id": nums[f.id],
                "title": f.title,
                "severity": f.severity.value,
                "confirmed_by_exploit_test": f.evidence == Evidence.CONFIRMED,
            }
            for f in d.findings
        ],
        "notes": d.notes,
    }
    try:
        resp = llm.complete(
            tag="report",
            model=d.tier.models.report,
            system="You write clear, accurate security audit summaries.",
            messages=[{"role": "user", "content": SUMMARY_TASK.format(data=json.dumps(data))}],
            max_tokens=4000,
            effort="low",
        )
    except StageLimit:
        return ""
    return resp.text.strip() if resp.stop_reason != "refusal" else ""
