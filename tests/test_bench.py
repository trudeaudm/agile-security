import json

from conftest import requires_docker

from agile_audit.bench.c4import import parse_report, scope_from_repo
from agile_audit.bench.dataset import Case, KnownFinding, load_suite
from agile_audit.bench.match import Match, heuristic_match, llm_match
from agile_audit.bench.runner import render_summary, run_suite
from agile_audit.bench.score import aggregate, score_case
from agile_audit.llm.fake import ScriptedLLM, json_reply
from agile_audit.models import Evidence, Finding, Location, Severity


def test_parse_c4_report(fixtures):
    findings, repo = parse_report((fixtures / "c4-report-snippet.md").read_text())
    assert repo == "https://github.com/code-423n4/2099-01-demo"
    assert [f.id for f in findings] == ["H-01", "M-01", "M-02"]
    h = findings[0]
    assert h.severity == Severity.HIGH and h.title.startswith("Anyone can drain")
    assert (h.locations[0].file, h.locations[0].start_line, h.locations[0].end_line) == (
        "src/Vault.sol",
        10,
        20,
    )
    assert "Submitted by" not in h.description and "function withdraw" not in h.description
    assert [loc.file for loc in findings[1].locations] == ["src/Fees.sol"]  # other repo dropped
    assert [loc.file for loc in findings[2].locations] == ["Router.sol"]  # named in the text


def test_scope_from_repo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text("")
    (tmp_path / "src" / "B.sol").write_text("")
    (tmp_path / "README.md").write_text(
        "# Intro\n\n## Scope\n\n| [src/A.sol](src/A.sol) | 10 |\n\n## Out of scope\n\nsrc/B.sol\n"
    )
    assert scope_from_repo(tmp_path) == ["src/A.sol"]
    (tmp_path / "scope.txt").write_text("./src/B.sol\n")
    assert scope_from_repo(tmp_path) == ["src/B.sol"]


def _finding(fid, file, line, title, function=None, sev=Severity.HIGH, ev=Evidence.LIKELY):
    return Finding(
        id=fid,
        title=title,
        severity=sev,
        bug_class="x",
        locations=[Location(file=file, start_line=line, end_line=line + 3, function=function)],
        description="d",
        impact="",
        attack_scenario="",
        evidence=ev,
    )


TRUTH = [
    KnownFinding(
        id="H-01",
        severity=Severity.HIGH,
        title="Reentrancy in withdraw drains vault",
        locations=[Location(file="contracts/Vault.sol", start_line=10, end_line=20)],
    ),
    KnownFinding(
        id="M-01",
        severity=Severity.MEDIUM,
        title="Fee rounding",
        locations=[Location(file="contracts/Fees.sol", start_line=33)],
    ),
    KnownFinding(id="L-01", severity=Severity.LOW, title="ignored", locations=[]),
]


def test_heuristic_match_and_score():
    findings = [
        _finding(
            "F-1",
            "contracts/Vault.sol",
            12,
            "withdraw reentrancy",
            "withdraw",
            ev=Evidence.CONFIRMED,
        ),
        _finding("F-2", "contracts/Other.sol", 1, "unrelated", sev=Severity.MEDIUM),
        _finding("F-3", "contracts/Vault.sol", 80, "different bug", sev=Severity.LOW),
    ]
    case = Case(id="c", source="x", findings=TRUTH)
    matches = heuristic_match(case.scored, findings)
    assert [(m.truth_id, m.finding_id) for m in matches] == [("H-01", "F-1"), ("M-01", None)]
    s = score_case(case, findings, matches, cost=3.5, seconds=60)
    assert (s.known_high, s.known_medium, s.found_high, s.found_medium) == (1, 1, 1, 0)
    assert s.recall == 0.5 and s.reported == 2 and s.precision == 0.5
    assert s.found_confirmed == 1
    agg = aggregate([s])
    assert agg["recall_high"] == 1.0 and agg["recall_medium"] == 0.0
    md = render_summary(
        {
            "generated_at": "now",
            "tier": "starter",
            "judge": "heuristic",
            "aggregate": agg,
            "cases": [s.to_dict()],
        }
    )
    assert "Found 1 of 2 known High and Medium findings (50%)" in md


def test_llm_judge_validates_ids_and_uniqueness():
    findings = [_finding("F-1", "contracts/Vault.sol", 12, "x")]
    llm = ScriptedLLM(
        {
            "judge": lambda c: json_reply(
                {
                    "matches": [
                        {"truth_id": "H-01", "finding_id": "F-1", "reason": "same root cause"},
                        {"truth_id": "M-01", "finding_id": "F-1", "reason": "reused"},
                    ]
                }
            )
        }
    )
    matches = llm_match(llm, TRUTH[:2], findings)
    assert matches == [Match("H-01", "F-1", "same root cause"), Match("M-01", None, "reused")]
    assert llm_match(llm, TRUTH[:2], [])[0].finding_id is None


def test_smoke_suite_manifests_are_valid():
    cases = load_suite("benchmarks/smoke")
    assert len(cases) == 4
    for case, mdir in cases:
        assert (mdir / case.source).is_dir()
        for f in case.findings:
            for loc in f.locations:
                assert (mdir / case.source / loc.file).exists()


@requires_docker
def test_run_suite_end_to_end_with_scripted_agents(tmp_path):
    from agile_audit.llm.fake import reply, tool_use

    cases = [c for c in load_suite("benchmarks/smoke") if c[0].id == "smoke-eth-vault"]
    finding = dict(
        title="withdraw is reentrant",
        severity="high",
        bug_class="reentrancy",
        file="src/EthVault.sol",
        contract="EthVault",
        function="withdraw",
        start_line=32,
        end_line=41,
        description="d",
        attack_scenario="a",
    )

    def factory(budget, job_dir):
        def hunter(call):
            if (
                len(call["messages"]) == 1
                and "reentrancy" in call["messages"][0]["content"][-2500:]
            ):
                return reply(tool_use("report_finding", **finding))
            return reply(tool_use("finish", summary=""))

        def triage(call):
            return json_reply(
                {
                    "issues": [
                        {**finding, "candidate_ids": [], "impact": "i", "recommendation": "r"}
                    ],
                    "dropped": [],
                }
            )

        llm = ScriptedLLM(
            {
                "context": lambda c: json_reply({}),
                "hunter": hunter,
                "triage": triage,
                "poc": lambda c: reply(tool_use("submit", outcome="gave_up", explanation="")),
                "critic": lambda c: json_reply({"verdicts": []}),
                "report": lambda c: reply(),
            },
            budget=budget,
        )
        return llm

    from agile_audit.sandbox import DockerSandbox

    summary = run_suite(
        cases,
        tmp_path / "out",
        judge="heuristic",
        llm_factory=factory,
        sandbox_factory=DockerSandbox,
    )
    agg = summary["aggregate"]
    assert agg["known_high"] == 2 and agg["found_high"] == 1 and agg["cases_failed"] == 0
    saved = json.loads((tmp_path / "out" / "cases" / "smoke-eth-vault.json").read_text())
    assert saved["matches"][0]["finding"] is not None
    assert (tmp_path / "out" / "summary.md").exists()


def test_model_call_stats_counts_declines_per_stage(tmp_path):
    import json

    from agile_audit.bench.score import merge_model_calls, model_call_stats

    p = tmp_path / "calls.jsonl"
    recs = [
        {
            "tag": "poc:F-1:t1",
            "model": "b",
            "stop_reason": "tool_use",
            "response": [{"type": "fallback", "from": {"model": "a"}, "to": {"model": "b"}}],
        },
        {"tag": "poc:F-1:t2", "model": "b", "stop_reason": "tool_use", "fallbacks": []},
        {"tag": "poc:F-2:t1", "model": "a", "stop_reason": "refusal", "fallbacks": []},
        {"tag": "hunter:x#1:t1", "model": "s", "stop_reason": "tool_use", "fallbacks": []},
    ]
    p.write_text("\n".join(json.dumps(r) for r in recs))
    st = model_call_stats(p)
    assert st["poc"] == {"calls": 3, "declined": 2, "served": {"b": 2, "a": 1}}
    assert merge_model_calls([st, st])["hunter"]["calls"] == 2
