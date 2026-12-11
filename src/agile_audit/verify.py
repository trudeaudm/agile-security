"""Independent verifier: re-runs an exploit test in a clean copy of the client's code.

Only this module may mark a finding as verified. It never trusts what the PoC agent said:
it copies the untouched project, adds only the test file, checks that no in-scope source
changed, and runs the test in a fresh sandbox.
"""

from __future__ import annotations

import json
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .intake.project import scope_hash
from .models import ProjectInfo
from .sandbox import Sandbox
from .workspace import clone_workspace


@dataclass
class TestRun:
    compiled: bool
    passed: bool
    results: dict[str, str]  # test signature -> "Success" | "Failure" | ...
    output: str


def run_forge_test(sandbox: Sandbox, test_path: str, timeout: int = 600) -> TestRun:
    res = sandbox.run(
        f"forge test --match-path {shlex.quote(test_path)} --json 2>/dev/null; "
        f"echo '===HUMAN==='; forge test --match-path {shlex.quote(test_path)} -vvv 2>&1 "
        "| tail -n 120",
        timeout=timeout,
    )
    out = res.stdout
    json_part, _, human = out.partition("===HUMAN===")
    results: dict[str, str] = {}
    for line in json_part.strip().splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        for suite in data.values():
            for name, r in (suite.get("test_results") or {}).items():
                results[name] = r.get("status", "")
    compiled = bool(results)
    passed = compiled and any(
        n.startswith("test_exploit") and s == "Success" for n, s in results.items()
    )
    if res.timed_out:
        human = f"timed out after {timeout}s\n" + human
    return TestRun(compiled, passed, results, human.strip()[-6000:] or res.tail(6000))


def verify_poc(
    base: Path,
    info: ProjectInfo,
    test_rel: str,
    test_source: str,
    scratch: Path,
    make_sandbox: Callable[[Path], Sandbox],
) -> TestRun:
    ws = clone_workspace(base, scratch)
    if info.scope_hash and scope_hash(ws, info.in_scope) != info.scope_hash:
        raise RuntimeError("in-scope code differs from intake; refusing to verify")
    target = ws / test_rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(test_source)
    run = run_forge_test(make_sandbox(ws), test_rel)
    return run
