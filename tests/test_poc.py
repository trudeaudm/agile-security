import pytest
from conftest import requires_docker

from agile_audit.agents.codetools import CodeBase
from agile_audit.agents.critic import criticise
from agile_audit.agents.poc import poc_path_for, run_pocs
from agile_audit.intake import intake
from agile_audit.llm.fake import ScriptedLLM, json_reply, reply, tool_use
from agile_audit.models import Evidence, Finding, Location, Severity
from agile_audit.tiers import load_tier
from agile_audit.workspace import clone_workspace


def make_finding(fid="F-reent", severity=Severity.HIGH):
    return Finding(
        id=fid,
        title="Reentrancy in withdraw drains the vault",
        severity=severity,
        bug_class="reentrancy",
        locations=[Location(file="src/SimpleVault.sol", function="withdraw", start_line=18)],
        description="d",
        impact="i",
        attack_scenario="a",
    )


def poc_script(source: str, outcome: str = "confirmed"):
    def responder(call):
        n = len(call["messages"])
        if n == 1:
            return reply(tool_use("write_test", content=source))
        if n == 3:
            return reply(tool_use("run_test"))
        return reply(tool_use("submit", outcome=outcome, explanation="x"))

    return responder


def test_clone_workspace_skips_poc_dir_and_metadata(tmp_path):
    src = tmp_path / "a"
    (src / "test" / "agile-poc").mkdir(parents=True)
    (src / "test" / "agile-poc" / "x.t.sol").write_text("x")
    (src / "test" / "Real.t.sol").write_text("y")
    (src / ".agile").mkdir()
    (src / "src").mkdir()
    (src / "src" / "A.sol").write_text("z")
    dst = clone_workspace(src, tmp_path / "b")
    assert (dst / "src" / "A.sol").exists() and (dst / "test" / "Real.t.sol").exists()
    assert not (dst / "test" / "agile-poc").exists() and not (dst / ".agile").exists()


def test_findings_below_threshold_get_no_poc(fixtures, tmp_path):
    info = intake(str(fixtures / "simple-vault"), tmp_path / "ws")
    llm = ScriptedLLM({})
    f = make_finding(severity=Severity.MEDIUM)
    run_pocs(
        llm,
        [f],
        info,
        load_tier("starter"),
        {},
        tmp_path / "ws",
        tmp_path / "s",
        make_sandbox=lambda p: None,
    )
    assert llm.calls == [] and f.poc is None and f.evidence == Evidence.LIKELY


@pytest.fixture
def prepared(fixtures, tmp_path):
    from agile_audit.sandbox import DockerSandbox
    from agile_audit.static import compile_project

    ws = tmp_path / "ws"
    info = intake(str(fixtures / "simple-vault"), ws)
    assert compile_project(DockerSandbox(ws)).ok
    return info, ws


@requires_docker
def test_poc_confirmed_by_independent_verifier(prepared, fixtures, tmp_path):
    from agile_audit.sandbox import DockerSandbox

    info, ws = prepared
    source = (fixtures / "pocs" / "reentrancy.t.sol").read_text()
    llm = ScriptedLLM({"poc": poc_script(source)})
    f = make_finding()
    run_pocs(llm, [f], info, load_tier("starter"), {}, ws, tmp_path / "scratch", DockerSandbox)
    assert f.verified and f.evidence == Evidence.CONFIRMED
    assert f.poc.passed and f.poc.attempts == 1
    assert f.poc.test_file == poc_path_for(f.id)
    # The PoC never lands in the base workspace.
    assert not (ws / f.poc.test_file).exists()


@requires_docker
def test_passing_poc_is_verified_when_agent_stops_without_submitting(prepared, fixtures, tmp_path):
    # Seen live: the model declined (stop_reason "refusal") right after its test passed.
    from agile_audit.sandbox import DockerSandbox

    info, ws = prepared
    source = (fixtures / "pocs" / "reentrancy.t.sol").read_text()

    def responder(call):
        n = len(call["messages"])
        if n == 1:
            return reply(tool_use("write_test", content=source))
        if n == 3:
            return reply(tool_use("run_test"))
        return reply(stop_reason="refusal")

    llm = ScriptedLLM({"poc": responder})
    f = make_finding()
    run_pocs(llm, [f], info, load_tier("starter"), {}, ws, tmp_path / "scratch", DockerSandbox)
    assert f.verified and f.evidence == Evidence.CONFIRMED


@requires_docker
def test_claimed_but_failing_poc_is_unconfirmed(prepared, fixtures, tmp_path):
    from agile_audit.sandbox import DockerSandbox

    info, ws = prepared
    source = (fixtures / "pocs" / "failing.t.sol").read_text()
    llm = ScriptedLLM({"poc": poc_script(source)})
    f = make_finding()
    run_pocs(llm, [f], info, load_tier("starter"), {}, ws, tmp_path / "scratch", DockerSandbox)
    assert not f.verified and f.evidence == Evidence.UNCONFIRMED
    assert f.severity == Severity.HIGH and "FAIL" in f.poc.output_tail.upper()


@requires_docker
def test_verifier_refuses_tampered_scope(prepared, fixtures, tmp_path):
    from agile_audit.sandbox import DockerSandbox
    from agile_audit.verify import verify_poc

    info, ws = prepared
    (ws / "src" / "SimpleVault.sol").write_text("// tampered\n")
    with pytest.raises(RuntimeError):
        verify_poc(ws, info, "test/agile-poc/x.t.sol", "", tmp_path / "v", DockerSandbox)


def test_not_exploitable_downgrades(fixtures, tmp_path):
    info = intake(str(fixtures / "simple-vault"), tmp_path / "ws")

    class NoSandbox:
        def __init__(self, ws):
            pass

    llm = ScriptedLLM(
        {
            "poc": lambda c: reply(
                tool_use("submit", outcome="not_exploitable", explanation="nonReentrant guard")
            )
        }
    )
    f = make_finding()
    run_pocs(llm, [f], info, load_tier("starter"), {}, tmp_path / "ws", tmp_path / "s", NoSandbox)
    assert f.severity == Severity.LOW and f.original_severity == Severity.HIGH
    assert "nonReentrant" in f.critic_notes and f.evidence == Evidence.UNCONFIRMED


def test_critic_downgrades_and_rejects(fixtures, tmp_path):
    info = intake(str(fixtures / "simple-vault"), tmp_path / "ws")
    a, b, c = make_finding("F-a"), make_finding("F-b"), make_finding("F-c")
    c.verified, c.evidence, c.poc_code = True, Evidence.CONFIRMED, "contract T {}"
    verdicts = [
        {
            "finding_id": "F-a",
            "verdict": "valid",
            "severity": "medium",
            "poc_honest": True,
            "notes": "needs approval first",
        },
        {
            "finding_id": "F-b",
            "verdict": "invalid",
            "severity": "high",
            "poc_honest": True,
            "notes": "guarded by modifier",
        },
        {
            "finding_id": "F-c",
            "verdict": "valid",
            "severity": "high",
            "poc_honest": False,
            "notes": "test uses vm.store",
        },
    ]
    llm = ScriptedLLM({"critic": lambda call: json_reply({"verdicts": verdicts})})
    findings = [a, b, c]
    criticise(llm, CodeBase(info), load_tier("starter"), {}, findings)
    assert a.severity == Severity.MEDIUM and a.original_severity == Severity.HIGH
    assert b.severity == Severity.INFO and b.evidence == Evidence.INFORMATIONAL
    assert not c.verified and c.evidence == Evidence.UNCONFIRMED
    assert findings[0] is c  # high first
