"""Shared data types for the audit engine.

Every stage reads and writes these, and they are serialised to JSON between stages so
a job can resume from the last finished stage.
"""

from __future__ import annotations

import hashlib
from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def at_least(self, other: Severity) -> bool:
        return self.rank >= other.rank


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Evidence(StrEnum):
    """How strongly a finding is backed. Only the verifier may set CONFIRMED."""

    CONFIRMED = "confirmed"  # PoC passes in a clean verifier run
    LIKELY = "likely"  # tool and/or agent agree, no working PoC
    UNCONFIRMED = "unconfirmed"  # PoC attempted and failed, kept at reduced severity
    INFORMATIONAL = "informational"


class Location(BaseModel):
    file: str  # path relative to the project root
    contract: str | None = None
    function: str | None = None
    start_line: int | None = None
    end_line: int | None = None

    def short(self) -> str:
        s = self.file
        if self.start_line:
            s += f":{self.start_line}"
            if self.end_line and self.end_line != self.start_line:
                s += f"-{self.end_line}"
        if self.function:
            name = f"{self.contract}.{self.function}" if self.contract else self.function
            s += f" ({name})"
        return s


class Signal(BaseModel):
    """Raw output of a deterministic tool (Slither, Aderyn). Never reported directly."""

    tool: str
    detector: str
    severity: Severity
    confidence: str = "medium"
    description: str
    locations: list[Location] = Field(default_factory=list)


class Candidate(BaseModel):
    """A possible vulnerability proposed by a hunter agent or promoted from a tool signal."""

    id: str
    title: str
    severity: Severity
    bug_class: str
    locations: list[Location]
    description: str
    attack_scenario: str
    source: str  # "hunter:<lens>", "slither:<detector>", ...
    related_signals: list[str] = Field(default_factory=list)


class PocResult(BaseModel):
    test_file: str  # path relative to project root
    test_name: str | None = None
    passed: bool
    attempts: int
    output_tail: str = ""
    models: list[str] = []  # models that wrote the test, in order
    # Turns a model declined: {"turn", "model", "category", "rescued_by", "how"}.
    declines: list[dict] = []


class Finding(BaseModel):
    """A triaged finding. The report is written from these only."""

    id: str
    title: str
    severity: Severity
    bug_class: str
    locations: list[Location]
    description: str
    impact: str
    attack_scenario: str
    recommendation: str = ""
    evidence: Evidence = Evidence.LIKELY
    sources: list[str] = Field(default_factory=list)
    poc: PocResult | None = None
    poc_code: str | None = None
    verified: bool = False  # set only by the independent verifier
    critic_notes: str = ""
    original_severity: Severity | None = None  # set when the critic or a failed PoC downgrades


class ProjectInfo(BaseModel):
    """What intake learned about the code before any job runs."""

    root: str
    framework: str  # "foundry" | "hardhat" | "plain"
    source_dirs: list[str]
    in_scope: list[str]  # files relative to root
    nsloc: int
    nsloc_by_file: dict[str, int]
    code_hash: str
    scope_hash: str = ""  # in-scope files only; the verifier checks it before every run
    solc_versions: list[str] = Field(default_factory=list)
    has_tests: bool = False
    commit: str | None = None
    origin: str | None = None


def stable_id(*parts: str, prefix: str = "") -> str:
    h = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:10]
    return f"{prefix}{h}"
