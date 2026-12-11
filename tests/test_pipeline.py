import json

from conftest import requires_docker

from agile_audit.llm import Budget
from agile_audit.llm.fake import ScriptedLLM, json_reply, reply, text, tool_use
from agile_audit.models import Evidence, Finding, Location, Severity
from agile_audit.pipeline import Pipeline
from agile_audit.report import ReportData, number_findings, render_markdown
from agile_audit.tiers import load_tier

MODEL = {
    "summary": "A vault that holds ETH deposits.",
    "actors": [],
    "assets": [],
    "trust_assumptions": [],
    "external_integrations": [],
    "invariants": [],
    "risk_areas": [],
    "recommended_lenses": [],
}

REENTRANCY = dict(
    title="Reentrancy in withdraw lets an attacker drain all deposits",
    severity="high",
    bug_class="reentrancy",
    file="src/SimpleVault.sol",
    contract="SimpleVault",
    function="withdraw",
    start_line=18,
    end_line=25,
    description="withdraw sends ETH before reducing the balance.",
    attack_scenario="1. Deposit 1 ETH. 2. Withdraw; re-enter from receive().",
)
OWNER = dict(
    REENTRANCY,
    title="Anyone can become owner via setOwner",
    severity="medium",
    bug_class="access-control",
    function="setOwner",
    start_line=28,
    end_line=30,
    description="setOwner has no access control.",
    attack_scenario="1. Call setOwner(attacker).",
)


def scripted(poc_source: str) -> ScriptedLLM:
    def hunter(call):
        if len(call["messages"]) > 1:
            return reply(tool_use("finish", summary="done"))
        if "reentrancy" in call["messages"][0]["content"].split("lens for this pass")[1][:60]:
            return reply(tool_use("report_finding", **REENTRANCY))
        if "access-control" in call["messages"][0]["content"].split("lens for this pass")[1][:60]:
            return reply(tool_use("report_finding", **OWNER))
        return reply(tool_use("finish", summary="nothing"))

    def triage(call):
        issues = []
        for f, ids in (
            (REENTRANCY, ["H-reentrancy-and-external-calls-1-1", "S-1"]),
            (OWNER, ["H-access-control-1-1"]),
        ):
            issues.append(
                {**f, "candidate_ids": ids, "impact": "loss of funds", "recommendation": "fix it"}
            )
        return json_reply({"issues": issues, "dropped": []})

    def poc(call):
        n = len(call["messages"])
        if n == 1:
            return reply(tool_use("write_test", content=poc_source))
        if n == 3:
            return reply(tool_use("run_test"))
        return reply(tool_use("submit", outcome="confirmed", explanation="drained"))

    def critic(call):
        body = call["messages"][0]["content"]
        ids = [line.split('"')[3] for line in body.splitlines() if '"id": "F-' in line]
        return json_reply(
            {
                "verdicts": [
                    {
                        "finding_id": i,
                        "verdict": "valid",
                        "severity": "high" if n == 0 else "medium",
                        "poc_honest": True,
                        "notes": "",
                    }
                    for n, i in enumerate(ids)
                ]
            }
        )

    return ScriptedLLM(
        {
            "context": lambda c: json_reply(MODEL),
            "hunter": hunter,
            "triage": triage,
            "poc": poc,
            "critic": critic,
            "report": lambda c: reply(text("The vault has a critical reentrancy (H-01).")),
        },
        budget=Budget(25),
    )


@requires_docker
def test_full_pipeline_and_resume(fixtures, tmp_path):
    from agile_audit.sandbox import DockerSandbox

    tier = load_tier("starter")
    llm = scripted((fixtures / "pocs" / "reentrancy.t.sol").read_text())
    job = tmp_path / "job"
    result = Pipeline(
        str(fixtures / "simple-vault"), tier, job, llm=llm, sandbox_factory=DockerSandbox
    ).run()

    by_title = {f.title: f for f in result.findings}
    reent = by_title[REENTRANCY["title"]]
    assert reent.evidence == Evidence.CONFIRMED and reent.verified
    assert "slither:reentrancy-eth" in reent.sources
    owner = by_title[OWNER["title"]]
    assert owner.poc is None  # Starter writes PoCs for High and up only

    md = result.report["markdown"].read_text()
    assert "H-01: Reentrancy in withdraw" in md and "Confirmed by exploit test" in md
    assert "The vault has a critical reentrancy" in md
    data = json.loads(result.report["json"].read_text())
    assert data["summary"]["high"] == {"total": 1, "confirmed": 1}
    assert (job / "report" / "pocs" / "H-01.t.sol").exists()
    assert not (job / "scratch").exists()

    # Re-running the same job resumes from checkpoints: only the report summary is redone.
    calls_before = len(llm.calls)
    Pipeline(
        str(fixtures / "simple-vault"), tier, job, llm=llm, sandbox_factory=DockerSandbox
    ).run()
    assert [c["tag"] for c in llm.calls[calls_before:]] == ["report"]


@requires_docker
def test_out_of_time_stages_are_noted(fixtures, tmp_path):
    from agile_audit.sandbox import DockerSandbox

    tier = load_tier("starter").model_copy(update={"turnaround_hours": 0.0})
    llm = scripted("")
    result = Pipeline(
        str(fixtures / "simple-vault"),
        tier,
        tmp_path / "job",
        llm=llm,
        sandbox_factory=DockerSandbox,
    ).run()
    assert llm.calls == []
    assert any("context stage stopped early" in n for n in result.notes)
    assert "Notes on this run" in result.report["markdown"].read_text()


def test_report_numbering_and_rendering(fixtures):
    from agile_audit.intake.project import analyze

    def f(fid, sev, ev=Evidence.LIKELY):
        return Finding(
            id=fid,
            title=f"title {fid}",
            severity=sev,
            bug_class="x",
            locations=[Location(file="src/SimpleVault.sol", start_line=1)],
            description="d",
            impact="i",
            attack_scenario="a",
            evidence=ev,
        )

    findings = [
        f("a", Severity.MEDIUM),
        f("b", Severity.HIGH),
        f("c", Severity.HIGH, Evidence.CONFIRMED),
        f("d", Severity.INFO),
    ]
    nums = number_findings(findings)
    assert nums == {"c": "H-01", "b": "H-02", "a": "M-01", "d": "I-01"}
    md = render_markdown(
        ReportData(
            info=analyze(fixtures / "simple-vault"), tier=load_tier("starter"), findings=findings
        )
    )
    assert md.index("H-01") < md.index("H-02") < md.index("M-01") < md.index("## Informational")
    assert "does not guarantee" in md
