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
    """Intake, static analysis, context, hunters and triage. Needs an API key.

    The key comes from AGILE_ANTHROPIC_API_KEY, or ANTHROPIC_API_KEY.
    """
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


def cmd_bench_import(args: argparse.Namespace) -> int:
    """Create a benchmark case from a Code4rena contest's published findings report."""
    import subprocess

    from .bench.c4import import import_contest

    with tempfile.TemporaryDirectory() as tmp:
        url = f"https://github.com/code-423n4/{args.contest}-findings"
        subprocess.run(
            ["git", "clone", "--quiet", "--depth", "1", url, tmp + "/f"], check=True, timeout=300
        )
        case = import_contest(
            Path(tmp) / "f" / "report.md",
            case_id=f"c4-{args.contest}",
            tier=args.tier,
            subdir=args.subdir,
        )
    out = Path(args.out or f"benchmarks/c4/{args.contest}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(case.model_dump_json(indent=1, exclude_none=True) + "\n")
    high = sum(1 for f in case.findings if f.severity.value == "high")
    print(f"{out}: {high} high, {len(case.findings) - high} medium, source {case.source}")
    return 0


def cmd_bench_check(args: argparse.Namespace) -> int:
    """Intake and build every case in the sandbox (no AI), to curate a suite."""
    from .bench.dataset import load_suite
    from .intake import intake as do_intake

    rows = []
    for case, mdir in load_suite(Path(args.suite)):
        ws = Path(tempfile.mkdtemp(prefix=f"check-{case.id}-"))
        row = {"case": case.id}
        try:
            info = do_intake(case.resolved_source(mdir), ws, scope=case.scope, subdir=case.subdir)
            row.update(framework=info.framework, files=len(info.in_scope), nsloc=info.nsloc)
            build = compile_project(make_sandbox(Path(info.root)))
            row["build"] = "ok" if build.ok else "failed: " + build.tail(300).replace("\n", " ")
        except Exception as e:
            row["build"] = f"intake failed: {e}"[:300]
        rows.append(row)
        print(json.dumps(row), flush=True)
    return 0 if all(r.get("build") == "ok" for r in rows) else 1


def cmd_bench_run(args: argparse.Namespace) -> int:
    import logging

    from .bench.dataset import load_suite
    from .bench.runner import run_suite

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cases = load_suite(Path(args.suite))
    if args.cases:
        wanted = set(args.cases)
        cases = [(c, d) for c, d in cases if c.id in wanted]
    out = Path(args.out or f"bench-results/{Path(args.suite).name}-{args.tier or 'case'}")
    summary = run_suite(cases, out, tier_name=args.tier, judge=args.judge)
    print((out / "summary.md").read_text())
    return 0 if summary["aggregate"]["cases_failed"] == 0 else 1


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

    sp = sub.add_parser(
        "hunt",
        help="run the AI hunters and triage (needs AGILE_ANTHROPIC_API_KEY or ANTHROPIC_API_KEY)",
    )
    common(sp)
    sp.add_argument("--tier", default="starter")
    sp.set_defaults(func=cmd_hunt)

    sp = sub.add_parser("audit", help="run a full audit and write the report")
    sp.add_argument("source", help="local path, or git URL with optional @commit")
    sp.add_argument("--tier", default="starter")
    sp.add_argument("--scope", nargs="*")
    sp.add_argument("--job-dir", help="job folder; re-running with the same folder resumes")
    sp.set_defaults(func=cmd_audit)

    bench = sub.add_parser("bench", help="benchmark the pipeline").add_subparsers(
        dest="bench_command", required=True
    )
    sp = bench.add_parser("import-c4", help="make a case from a Code4rena findings report")
    sp.add_argument("contest", help="contest slug, e.g. 2024-01-curves")
    sp.add_argument("--tier", default="standard")
    sp.add_argument("--subdir", help="project folder inside the contest repo")
    sp.add_argument("--out")
    sp.set_defaults(func=cmd_bench_import)

    sp = bench.add_parser("check", help="intake and build each case without AI")
    sp.add_argument("suite")
    sp.set_defaults(func=cmd_bench_check)

    sp = bench.add_parser("run", help="audit every case and score the results")
    sp.add_argument("suite", help="suite folder (e.g. benchmarks/c4) or one manifest")
    sp.add_argument("--tier", help="override each case's tier")
    sp.add_argument("--cases", nargs="*", help="only these case ids")
    sp.add_argument("--judge", choices=["llm", "heuristic"], default="llm")
    sp.add_argument("--out", help="results folder (re-running resumes)")
    sp.set_defaults(func=cmd_bench_run)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
