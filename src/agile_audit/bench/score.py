"""Scores for one case and for a whole suite."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..models import Evidence, Finding, Severity
from .dataset import Case
from .match import Match


@dataclass
class CaseScore:
    case_id: str
    known_high: int = 0
    known_medium: int = 0
    found_high: int = 0
    found_medium: int = 0
    reported: int = 0  # pipeline findings at Medium or above
    reported_matched: int = 0  # of those, how many match a known High/Medium finding
    found_confirmed: int = 0  # known findings found by an exploit-confirmed finding
    cost_usd: float = 0.0
    seconds: float = 0.0
    error: str | None = None
    matches: list[dict] = field(default_factory=list)
    # Exploit step: attempts, attempts where a model declined at least once, and how many of
    # the confirmed exploits were written after a decline (by the fallback model).
    poc_attempts: int = 0
    poc_declined: int = 0
    poc_unrescued: int = 0
    poc_confirmed: int = 0
    poc_confirmed_after_decline: int = 0
    # Per stage, from the call log: {"calls", "declined", "served": {model: calls}}.
    model_calls: dict = field(default_factory=dict)

    @property
    def recall(self) -> float:
        known = self.known_high + self.known_medium
        return (self.found_high + self.found_medium) / known if known else 0.0

    @property
    def precision(self) -> float:
        return self.reported_matched / self.reported if self.reported else 0.0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["recall"] = round(self.recall, 4)
        d["precision"] = round(self.precision, 4)
        return d


def score_case(
    case: Case, findings: list[Finding], matches: list[Match], cost: float, seconds: float
) -> CaseScore:
    by_id = {f.id: f for f in findings}
    truth = {t.id: t for t in case.scored}
    s = CaseScore(case_id=case.id, cost_usd=round(cost, 4), seconds=round(seconds, 1))
    s.known_high = sum(1 for t in truth.values() if t.severity.at_least(Severity.HIGH))
    s.known_medium = len(truth) - s.known_high
    matched_findings = set()
    for m in matches:
        t = truth.get(m.truth_id)
        if t is None:
            continue
        s.matches.append({"truth": m.truth_id, "finding": m.finding_id, "reason": m.reason})
        if not m.finding_id:
            continue
        matched_findings.add(m.finding_id)
        if t.severity.at_least(Severity.HIGH):
            s.found_high += 1
        else:
            s.found_medium += 1
        f = by_id.get(m.finding_id)
        if f and f.evidence == Evidence.CONFIRMED:
            s.found_confirmed += 1
    for f in findings:
        if not f.poc:
            continue
        s.poc_attempts += 1
        declined = bool(f.poc.declines)
        rescued = any(d.get("rescued_by") for d in f.poc.declines)
        s.poc_declined += declined
        s.poc_unrescued += declined and not rescued
        if f.evidence == Evidence.CONFIRMED:
            s.poc_confirmed += 1
            s.poc_confirmed_after_decline += declined
    reported = [f for f in findings if f.severity.at_least(Severity.MEDIUM)]
    s.reported = len(reported)
    s.reported_matched = sum(1 for f in reported if f.id in matched_findings)
    return s


def aggregate(scores: list[CaseScore]) -> dict:
    ok = [s for s in scores if s.error is None]
    kh = sum(s.known_high for s in ok)
    km = sum(s.known_medium for s in ok)
    fh = sum(s.found_high for s in ok)
    fm = sum(s.found_medium for s in ok)
    rep = sum(s.reported for s in ok)
    rep_m = sum(s.reported_matched for s in ok)
    return {
        "cases": len(scores),
        "cases_failed": len(scores) - len(ok),
        "known_high": kh,
        "known_medium": km,
        "found_high": fh,
        "found_medium": fm,
        "recall_high": round(fh / kh, 4) if kh else None,
        "recall_medium": round(fm / km, 4) if km else None,
        "recall": round((fh + fm) / (kh + km), 4) if kh + km else None,
        "precision": round(rep_m / rep, 4) if rep else None,
        "found_confirmed": sum(s.found_confirmed for s in ok),
        "poc_attempts": sum(s.poc_attempts for s in ok),
        "poc_declined": sum(s.poc_declined for s in ok),
        "poc_unrescued": sum(s.poc_unrescued for s in ok),
        "poc_confirmed": sum(s.poc_confirmed for s in ok),
        "poc_confirmed_after_decline": sum(s.poc_confirmed_after_decline for s in ok),
        "model_calls": merge_model_calls([s.model_calls for s in ok]),
        "cost_usd": round(sum(s.cost_usd for s in scores), 2),
        "hours": round(sum(s.seconds for s in scores) / 3600, 2),
    }


def model_call_stats(calls_jsonl: Path) -> dict:
    """Per stage: calls, declines (API fallbacks plus refusals) and which models served them."""
    out: dict = {}
    if not calls_jsonl.exists():
        return out
    for line in calls_jsonl.read_text().splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        stage = str(rec.get("tag", "?")).split(":")[0]
        st = out.setdefault(stage, {"calls": 0, "declined": 0, "served": {}})
        st["calls"] += 1
        fallbacks = rec.get("fallbacks")
        if fallbacks is None:  # logs written before fallbacks were recorded
            fallbacks = [b for b in rec.get("response") or [] if b.get("type") == "fallback"]
        st["declined"] += len(fallbacks) + (rec.get("stop_reason") == "refusal")
        model = rec.get("model") or "?"
        st["served"][model] = st["served"].get(model, 0) + 1
    return out


def merge_model_calls(items: list[dict]) -> dict:
    out: dict = {}
    for item in items:
        for stage, st in (item or {}).items():
            o = out.setdefault(stage, {"calls": 0, "declined": 0, "served": {}})
            o["calls"] += st.get("calls", 0)
            o["declined"] += st.get("declined", 0)
            for m, n in st.get("served", {}).items():
                o["served"][m] = o["served"].get(m, 0) + n
    return out
