"""Scores for one case and for a whole suite."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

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
        "cost_usd": round(sum(s.cost_usd for s in scores), 2),
        "hours": round(sum(s.seconds for s in scores) / 3600, 2),
    }
