"""Decide which pipeline findings correspond to which known findings.

Two matchers:
- LLMJudge: a model compares root causes (the default; what published scores use).
- heuristic_match: same file plus overlapping lines or function, for offline runs and tests.

A known finding counts as found when some pipeline finding describes the same root cause,
whatever severity the pipeline gave it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from ..llm import LLM
from ..models import Finding
from .dataset import KnownFinding

JUDGE_MODEL = "claude-opus-5-5"


@dataclass
class Match:
    truth_id: str
    finding_id: str | None
    reason: str = ""


def _same_file(a: str, b: str) -> bool:
    a, b = a.lstrip("./"), b.lstrip("./")
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def _files(locs) -> set[str]:
    return {loc.file for loc in locs}


def files_overlap(truth: KnownFinding, f: Finding) -> bool:
    if not truth.locations:
        return True
    return any(_same_file(a, b) for a in _files(truth.locations) for b in _files(f.locations))


def _words(s: str) -> set[str]:
    stop = {"the", "a", "an", "of", "to", "in", "and", "is", "be", "can", "for", "on", "by"}
    return {w for w in re.findall(r"[a-z_][a-z0-9_]{2,}", s.lower()) if w not in stop}


def heuristic_match(truth: list[KnownFinding], findings: list[Finding]) -> list[Match]:
    out = []
    used: set[str] = set()
    for t in truth:
        best, best_score = None, 0.0
        for f in findings:
            if f.id in used or not files_overlap(t, f):
                continue
            score = 0.0
            for tl in t.locations:
                for fl in f.locations:
                    if not _same_file(tl.file, fl.file) or not (tl.start_line and fl.start_line):
                        continue
                    t_end = tl.end_line or tl.start_line
                    f_end = fl.end_line or fl.start_line
                    if fl.start_line <= t_end + 5 and tl.start_line <= f_end + 5:
                        score += 1.0
            if any(fl.function and fl.function.lower() in t.title.lower() for fl in f.locations):
                score += 1.0
            tw, fw = _words(t.title), _words(f.title)
            score += len(tw & fw) / max(1, len(tw))
            if score > best_score:
                best, best_score = f, score
        if best is not None and best_score >= 1.0:
            used.add(best.id)
            out.append(Match(t.id, best.id, f"heuristic score {best_score:.2f}"))
        else:
            out.append(Match(t.id, None, "no heuristic match"))
    return out


JUDGE_PROMPT = """\
You are judging an automated security audit against the published results of a human \
audit contest on the same code.

Known findings (ground truth):
{truth}

Findings reported by the automated audit:
{findings}

For each known finding, decide whether any reported finding identifies the same \
vulnerability: the same root cause in the same code, such that a developer fixing the \
reported issue would fix the known one. A reported finding that only mentions the same \
function for a different reason does not match. Severity differences do not matter. One \
reported finding can match at most one known finding; pick the best. Answer for every known \
finding id, with finding_id empty when nothing matches.
"""

JUDGE_SCHEMA = {
    "type": "object",
    "properties": {
        "matches": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "truth_id": {"type": "string"},
                    "finding_id": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["truth_id", "finding_id", "reason"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["matches"],
    "additionalProperties": False,
}


def _truth_json(t: KnownFinding) -> dict[str, Any]:
    return {
        "id": t.id,
        "title": t.title,
        "locations": [loc.short() for loc in t.locations],
        "description": t.description[:1200],
    }


def _finding_json(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "title": f.title,
        "locations": [loc.short() for loc in f.locations],
        "description": f.description[:1200],
    }


def llm_match(
    llm: LLM, truth: list[KnownFinding], findings: list[Finding], model: str = JUDGE_MODEL
) -> list[Match]:
    if not truth:
        return []
    if not findings:
        return [Match(t.id, None, "no findings reported") for t in truth]
    resp = llm.complete(
        tag="judge",
        model=model,
        system="You are a meticulous smart contract security reviewer.",
        messages=[
            {
                "role": "user",
                "content": JUDGE_PROMPT.format(
                    truth=json.dumps([_truth_json(t) for t in truth], indent=1),
                    findings=json.dumps([_finding_json(f) for f in findings], indent=1),
                ),
            }
        ],
        output_schema=JUDGE_SCHEMA,
        max_tokens=16000,
        effort="high",
    )
    data = json.loads(resp.text)
    valid = {f.id for f in findings}
    by_truth = {m["truth_id"]: m for m in data["matches"]}
    used: set[str] = set()
    out = []
    for t in truth:
        m = by_truth.get(t.id)
        fid = m["finding_id"] if m and m["finding_id"] in valid else None
        if fid in used:
            fid = None
        if fid:
            used.add(fid)
        out.append(Match(t.id, fid, m["reason"] if m else "not judged"))
    return out
