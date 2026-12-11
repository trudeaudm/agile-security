import json

import pytest

from agile_audit.agents.codetools import CodeBase
from agile_audit.agents.context import build_system_model
from agile_audit.agents.hunter import Hunter, run_hunters
from agile_audit.agents.loop import Tool, run_agent
from agile_audit.agents.triage import triage
from agile_audit.intake.project import analyze
from agile_audit.llm import Budget
from agile_audit.llm.fake import ScriptedLLM, json_reply, reply, text, tool_use
from agile_audit.llm.pricing import cost_usd
from agile_audit.models import Location, Severity, Signal
from agile_audit.tiers import load_tier


@pytest.fixture
def code(fixtures):
    return CodeBase(analyze(fixtures / "simple-vault"))


def test_pricing():
    assert cost_usd("claude-opus-5-5", 1_000_000, 0) == pytest.approx(4.0)
    assert cost_usd("claude-sonnet-5-5", 0, 1_000_000) == pytest.approx(10.0)
    assert cost_usd("claude-opus-5-5", cache_write_tokens=1_000_000) == pytest.approx(5.0)
    assert cost_usd("unknown-model", 1_000_000) == pytest.approx(10.0)


def test_codetools_read_grep_and_sandboxing(code):
    out = code.read_file({"path": "src/SimpleVault.sol", "start_line": 18, "end_line": 20})
    assert "18| " in out and "function withdraw" in out
    assert "src/SimpleVault.sol:" in code.grep({"pattern": r"\.call\{"})
    with pytest.raises(ValueError):
        code.read_file({"path": "../../etc/passwd"})
    assert '<file path="src/SimpleVault.sol">' in code.bundle()


def test_loop_runs_tools_and_returns_errors_to_model():
    seen = []
    script = iter(
        [
            reply(tool_use("echo", value="hi"), tool_use("nope")),
            reply(tool_use("done")),
        ]
    )

    def responder(call):
        seen.append(call["messages"][-1])
        return next(script)

    llm = ScriptedLLM({"t": responder})
    tools = [
        Tool("echo", "echo", {"value": {"type": "string"}}, lambda i: i["value"]),
        Tool("done", "finish", {}, lambda i: "ok", ends_turn=True),
    ]
    run = run_agent(llm, tag="t", model="m", system="s", task="go", tools=tools, max_turns=5)
    assert run.stop == "done" and run.turns == 2
    results = seen[1]["content"]
    assert results[0]["content"] == "hi"
    assert results[1]["is_error"] and "unknown tool" in results[1]["content"]


def test_loop_stops_at_turn_limit_and_warns():
    llm = ScriptedLLM({"t": lambda c: reply(tool_use("noop"))})
    tools = [Tool("noop", "noop", {}, lambda i: "")]
    run = run_agent(llm, tag="t", model="m", system="s", task="go", tools=tools, max_turns=4)
    assert run.stop == "max_turns" and run.turns == 4
    assert any(m["role"] == "system" for m in run.messages)


def test_loop_stops_on_budget():
    llm = ScriptedLLM(
        {"t": lambda c: reply(tool_use("noop"))}, cost_per_call=1.0, budget=Budget(2.5)
    )
    tools = [Tool("noop", "noop", {}, lambda i: "")]
    run = run_agent(llm, tag="t", model="m", system="s", task="go", tools=tools, max_turns=10)
    assert run.stop == "budget" and run.turns == 4


def test_loop_never_runs_truncated_tool_call():
    calls = []
    script = iter(
        [reply(tool_use("act", x="partial"), stop_reason="max_tokens"), reply(text("ok"))]
    )
    llm = ScriptedLLM({"t": lambda c: next(script)})
    tools = [Tool("act", "act", {"x": {"type": "string"}}, lambda i: calls.append(i) or "")]
    run = run_agent(llm, tag="t", model="m", system="s", task="go", tools=tools, max_turns=5)
    assert calls == [] and run.stop == "end_turn"


REENTRANCY = dict(
    title="withdraw sends ETH before updating balance, allowing reentrancy to drain the vault",
    severity="high",
    bug_class="reentrancy",
    file="src/SimpleVault.sol",
    contract="SimpleVault",
    function="withdraw",
    start_line=18,
    end_line=25,
    description="call before balance update",
    attack_scenario="1. deposit 2. withdraw re-enters",
)


def test_hunter_records_candidates_and_rejects_out_of_scope(code):
    def responder(call):
        n = len(call["messages"])
        if n == 1:
            assert "SimpleVault" in call["system"][1]["text"]
            return reply(
                tool_use("report_finding", **REENTRANCY),
                tool_use("report_finding", **{**REENTRANCY, "file": "lib/x.sol"}),
            )
        assert call["messages"][-1]["content"][1]["is_error"]
        return reply(tool_use("finish", summary="covered"))

    llm = ScriptedLLM({"hunter": responder})
    h = Hunter(llm, code, load_tier("starter"), "reentrancy-and-external-calls", 0)
    cands = h.run({}, [])
    assert len(cands) == 1 and cands[0].severity == Severity.HIGH
    assert cands[0].locations[0].function == "withdraw"


def test_run_hunters_runs_every_lens(code):
    tier = load_tier("starter")
    llm = ScriptedLLM({"hunter": lambda c: reply(tool_use("finish", summary=""))})
    run_hunters(llm, code, tier, {}, [])
    assert len(llm.calls) == len(tier.hunters.lenses) * tier.hunters.passes
    # Every hunter shares the same cached prefix.
    assert len({json.dumps(c["system"]) for c in llm.calls}) == 1


def test_context_and_triage(code):
    tier = load_tier("starter")
    model = {
        "summary": "ETH vault",
        "actors": [],
        "assets": [],
        "trust_assumptions": [],
        "external_integrations": [],
        "invariants": [],
        "risk_areas": [],
        "recommended_lenses": [],
    }
    signal = Signal(
        tool="slither",
        detector="reentrancy-eth",
        severity=Severity.HIGH,
        description="Reentrancy in withdraw",
        locations=[Location(file="src/SimpleVault.sol", function="withdraw")],
    )

    def triage_responder(call):
        body = call["messages"][0]["content"]
        assert "H-1" in body and "S-1" in body
        issue = {
            **REENTRANCY,
            "candidate_ids": ["H-1", "S-1"],
            "impact": "drain",
            "recommendation": "checks-effects-interactions",
        }
        return json_reply(
            {"issues": [issue], "dropped": [{"candidate_id": "H-2", "reason": "duplicate"}]}
        )

    llm = ScriptedLLM({"context": lambda c: json_reply(model), "triage": triage_responder})
    assert build_system_model(llm, code, tier)["summary"] == "ETH vault"
    from agile_audit.models import Candidate

    cands = [
        Candidate(
            id="H-1",
            title="t",
            severity=Severity.HIGH,
            bug_class="reentrancy",
            locations=[Location(file="src/SimpleVault.sol", function="withdraw")],
            description="d",
            attack_scenario="a",
            source="hunter:reentrancy",
        ),
    ]
    findings, dropped = triage(llm, code, tier, model, cands, [signal])
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH and f.sources == [
        "hunter:reentrancy",
        "slither:reentrancy-eth",
    ]
    assert f.id.startswith("F-") and dropped[0]["reason"] == "duplicate"


def _as(resp, model):
    resp.model = model
    return resp


def test_declined_turn_is_retried_once_on_the_fallback_model():
    done = Tool("submit", "finish", {"x": {"type": "string"}}, lambda d: "ok", ends_turn=True)

    def responder(call):
        if call["model"] == "primary":
            r = reply(stop_reason="refusal")
            r.refusal_category = "cyber"
            return _as(r, "primary")
        return _as(reply(tool_use("submit", x="y")), call["model"])

    llm = ScriptedLLM({"t": responder})
    run = run_agent(
        llm,
        tag="t",
        model="primary",
        system="s",
        task="go",
        tools=[done],
        max_turns=5,
        fallback_model="backup",
    )
    assert run.stop == "done" and run.models == ["backup"] and run.fell_back
    assert run.declines == [
        {
            "turn": 1,
            "model": "primary",
            "category": "cyber",
            "rescued_by": "backup",
            "how": "client",
        }
    ]
    # The refused turn is not kept in the conversation.
    assert [m["role"] for m in run.messages] == ["user", "assistant", "user"]


def test_server_fallback_is_recorded_and_unrescued_refusal_stops():
    def responder(call):
        n = len(call["messages"])
        if n == 1:
            r = _as(reply(tool_use("noop")), "backup")
            r.fallbacks = [{"from": "primary", "to": "backup", "category": "cyber"}]
            return r
        return _as(reply(stop_reason="refusal"), "backup")

    noop = Tool("noop", "nothing", {}, lambda d: "ok")
    llm = ScriptedLLM({"t": responder})
    run = run_agent(
        llm,
        tag="t",
        model="primary",
        system="s",
        task="go",
        tools=[noop],
        max_turns=5,
        fallback_model="backup",
    )
    assert run.stop == "refusal"
    assert [d["how"] for d in run.declines] == ["server", None]


def test_triage_retries_a_cut_off_reply_at_lower_effort(code):
    from agile_audit.models import Candidate

    def responder(call):
        if call["effort"] == "high":
            return reply(text('{"issues": [{"title": "unterminated'), stop_reason="max_tokens")
        return json_reply({"issues": [], "dropped": []})

    llm = ScriptedLLM({"triage": responder})
    cand = Candidate(
        id="C-1",
        source="hunter",
        title="t",
        severity=Severity.HIGH,
        bug_class="x",
        locations=[Location(file="src/SimpleVault.sol")],
        description="d",
        impact="i",
        attack_scenario="a",
    )
    triage(llm, code, load_tier("starter"), {}, [cand], [])
    assert [c["effort"] for c in llm.calls] == ["high", "low"]
