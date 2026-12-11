"""Benchmark cases: one JSON manifest per codebase, listing its known findings."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from ..models import Location, Severity


class KnownFinding(BaseModel):
    id: str  # as published, e.g. "H-01"
    severity: Severity
    title: str
    locations: list[Location] = Field(default_factory=list)
    description: str = ""
    url: str | None = None


class Case(BaseModel):
    id: str
    source: str  # git URL pinned with @commit, or a path relative to the manifest
    subdir: str | None = None
    scope: list[str] | None = None
    tier: str = "standard"
    reference: str | None = None  # where the known findings come from
    findings: list[KnownFinding]
    notes: str = ""

    def resolved_source(self, manifest_dir: Path) -> str:
        if "://" in self.source or self.source.startswith("git@"):
            return self.source
        return str((manifest_dir / self.source).resolve())

    @property
    def scored(self) -> list[KnownFinding]:
        """Findings the score counts: Medium and above."""
        return [f for f in self.findings if f.severity.at_least(Severity.MEDIUM)]


def load_suite(path: Path) -> list[tuple[Case, Path]]:
    """Load every *.json manifest under a suite folder (or a single manifest file)."""
    path = Path(path)
    files = (
        [path]
        if path.is_file()
        else sorted(path.rglob("case.json")) + sorted(p for p in path.glob("*.json"))
    )
    cases = []
    for f in files:
        cases.append((Case.model_validate(json.loads(f.read_text())), f.parent))
    return cases
