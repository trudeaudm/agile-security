"""Command line entry point: `agile <command>`."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from .intake import IntakeError, check_tier, intake
from .sandbox import make_sandbox
from .static import compile_project, run_static
from .tiers import load_tier


def _workspace(arg: str | None) -> Path:
    return Path(arg) if arg else Path(tempfile.mkdtemp(prefix="agile-"))


def cmd_intake(args: argparse.Namespace) -> int:
    ws = _workspace(args.workspace)
    try:
        info = intake(args.source, ws, scope=args.scope)
        check_tier(info, load_tier(args.tier))
    except IntakeError as e:
        print(f"intake refused: {e}", file=sys.stderr)
        return 2
    print(json.dumps(info.model_dump(), indent=2))
    return 0


def cmd_static(args: argparse.Namespace) -> int:
    ws = _workspace(args.workspace)
    try:
        info = intake(args.source, ws, scope=args.scope)
    except IntakeError as e:
        print(f"intake refused: {e}", file=sys.stderr)
        return 2
    sandbox = make_sandbox(ws)
    build = compile_project(sandbox)
    if not build.ok:
        print("build failed:\n" + build.tail(), file=sys.stderr)
        return 3
    signals, logs = run_static(sandbox, info)
    if not signals and logs.get("slither"):
        print("slither log:\n" + logs["slither"], file=sys.stderr)
    print(json.dumps([s.model_dump() for s in signals], indent=2))
    return 0


def cmd_hunt(args: argparse.Namespace) -> int:
    """Intake, static analysis, context, hunters and triage. Needs ANTHROPIC_API_KEY."""
    from .agents.codetools import CodeBase
    from .agents.context import build_system_model
    from .agents.hunter import run_hunters
    from .agents.triage import triage
    from .llm import AnthropicLLM, Budget, CallLog

    ws = _workspace(args.workspace)
    tier = load_tier(args.tier)
    try:
        info = intake(args.source, ws, scope=args.scope)
        check_tier(info, tier)
    except IntakeError as e:
        print(f"intake refused: {e}", file=sys.stderr)
        return 2
    sandbox = make_sandbox(ws)
    build = compile_project(sandbox)
    signals = run_static(sandbox, info)[0] if build.ok else []
    budget = Budget(tier.spend_cap_usd)
    llm = AnthropicLLM(budget, CallLog(ws / ".agile" / "calls.jsonl"))
    code = CodeBase(info)
    model = build_system_model(llm, code, tier)
    candidates = run_hunters(llm, code, tier, model, signals)
    findings, dropped = triage(llm, code, tier, model, candidates, signals)
    print(
        json.dumps(
            {
                "findings": [f.model_dump(mode="json") for f in findings],
                "dropped": dropped,
                "candidates": len(candidates),
                "spend": budget.summary(),
            },
            indent=2,
        )
    )
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    """Full audit: every stage, report written to <job-dir>/report. Resumes if re-run."""
    import logging

    from .pipeline import BuildFailed, Pipeline

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    tier = load_tier(args.tier)
    job_dir = Path(args.job_dir or Path("jobs") / Path(tempfile.mkdtemp(prefix="job-")).name)
    try:
        result = Pipeline(args.source, tier, job_dir, scope=args.scope).run()
    except IntakeError as e:
        print(f"intake refused: {e}", file=sys.stderr)
        return 2
    except BuildFailed as e:
        print(f"build failed in the sandbox:\n{e}", file=sys.stderr)
        return 3
    print(f"report: {result.report['markdown']}")
    print(json.dumps({"findings": len(result.findings), "spend": result.spend}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agile", description="Agile Security audit engine")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("source", help="local path, or git URL with optional @commit")
        sp.add_argument(
            "--scope", nargs="*", help="in-scope files or globs (default: scope.txt or src)"
        )
        sp.add_argument("--workspace", help="directory to fetch into (default: a temp dir)")

    sp = sub.add_parser("intake", help="fetch code, measure it and check it fits a tier")
    common(sp)
    sp.add_argument("--tier", default="starter")
    sp.set_defaults(func=cmd_intake)

    sp = sub.add_parser("static", help="build in the sandbox and run static analysis")
    common(sp)
    sp.set_defaults(func=cmd_static)

    sp = sub.add_parser("hunt", help="run the AI hunters and triage (needs ANTHROPIC_API_KEY)")
    common(sp)
    sp.add_argument("--tier", default="starter")
    sp.set_defaults(func=cmd_hunt)

    sp = sub.add_parser("audit", help="run a full audit and write the report")
    sp.add_argument("source", help="local path, or git URL with optional @commit")
    sp.add_argument("--tier", default="starter")
    sp.add_argument("--scope", nargs="*")
    sp.add_argument("--job-dir", help="job folder; re-running with the same folder resumes")
    sp.set_defaults(func=cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
