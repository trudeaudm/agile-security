"""Run Slither inside the sandbox and normalise its detector output into Signals."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Location, ProjectInfo, Severity, Signal
from ..sandbox import Sandbox

OUTPUT = ".agile/slither.json"

_IMPACT = {
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Informational": Severity.INFO,
    "Optimization": Severity.INFO,
}

# Detectors that are almost always noise for an audit report.
IGNORED_DETECTORS = {
    "solc-version",
    "pragma",
    "naming-convention",
    "similar-names",
    "too-many-digits",
    "dead-code",
    "assembly",
    "low-level-calls",
    "unused-state",
    "constable-states",
    "immutable-states",
    "external-function",
    "cache-array-length",
}


def run_slither(
    sandbox: Sandbox, info: ProjectInfo, timeout: int = 900
) -> tuple[list[Signal], str]:
    """Returns (signals, log tail). An empty list with a log means Slither could not run."""
    out = Path(sandbox.workspace) / OUTPUT
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    cmd = (
        f"slither . --json {OUTPUT} --exclude-dependencies "
        "--filter-paths '(^|/)(lib|node_modules|test|tests|script|mocks?)/' "
        f"--exclude {','.join(sorted(IGNORED_DETECTORS))}"
    )
    res = sandbox.run(cmd, timeout=timeout)
    if not out.exists():
        return [], res.tail()
    data = json.loads(out.read_text())
    return parse_slither(data, info), res.tail(1500)


def parse_slither(data: dict, info: ProjectInfo) -> list[Signal]:
    in_scope = set(info.in_scope)
    signals: list[Signal] = []
    for det in (data.get("results") or {}).get("detectors", []):
        check = det.get("check", "")
        if check in IGNORED_DETECTORS:
            continue
        locations: list[Location] = []
        for el in det.get("elements", []):
            sm = el.get("source_mapping") or {}
            path = sm.get("filename_relative") or ""
            if path not in in_scope:
                continue
            lines = sm.get("lines") or []
            parent = (el.get("type_specific_fields") or {}).get("parent") or {}
            contract, function = None, None
            if el.get("type") == "function":
                function = el.get("name")
                contract = parent.get("name")
            elif el.get("type") == "contract":
                contract = el.get("name")
            elif parent.get("type") == "function":
                function = parent.get("name")
                contract = ((parent.get("type_specific_fields") or {}).get("parent") or {}).get(
                    "name"
                )
            locations.append(
                Location(
                    file=path,
                    contract=contract,
                    function=function,
                    start_line=min(lines) if lines else None,
                    end_line=max(lines) if lines else None,
                )
            )
        if not locations:
            continue
        signals.append(
            Signal(
                tool="slither",
                detector=check,
                severity=_IMPACT.get(det.get("impact", ""), Severity.INFO),
                confidence=(det.get("confidence") or "medium").lower(),
                description=(det.get("description") or "").strip()[:2000],
                locations=locations,
            )
        )
    return signals
