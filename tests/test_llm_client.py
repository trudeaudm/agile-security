"""Exercise AnthropicLLM against a local fake of the Messages API (no network, no key)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from agile_audit.llm import AnthropicLLM, Budget, CallLog


def _sse(events):
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


class _Handler(BaseHTTPRequestHandler):
    requests: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        _Handler.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
        msg = {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": body["model"],
            "content": [],
            "stop_reason": None,
            "stop_sequence": None,
            "usage": {
                "input_tokens": 1000,
                "output_tokens": 1,
                "cache_read_input_tokens": 50000,
                "cache_creation_input_tokens": 0,
            },
        }
        events = [
            {"type": "message_start", "message": msg},
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "tool_use", "id": "toolu_1", "name": "grep", "input": {}},
            },
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": '{"pattern": "call"}'},
            },
            {"type": "content_block_stop", "index": 0},
            {
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use", "stop_sequence": None},
                "usage": {"output_tokens": 500},
            },
            {"type": "message_stop"},
        ]
        data = _sse(events)
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def fake_api():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _Handler.requests.clear()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_request_shape_cost_and_log(fake_api, tmp_path):
    import anthropic

    client = anthropic.Anthropic(api_key="test", base_url=fake_api, max_retries=0)
    budget = Budget(25)
    llm = AnthropicLLM(budget, CallLog(tmp_path / "calls.jsonl"), client=client)
    resp = llm.complete(
        tag="hunter:x",
        model="claude-sonnet-5-5",
        system=[{"type": "text", "text": "sys", "cache_control": {"type": "ephemeral"}}],
        messages=[{"role": "user", "content": "go"}],
        tools=[
            {
                "name": "grep",
                "description": "d",
                "strict": True,
                "input_schema": {
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": False,
                },
            }
        ],
        effort="medium",
    )
    req = _Handler.requests[0]
    body = req["body"]
    assert body["model"] == "claude-sonnet-5-5"
    assert body["stream"] is True
    assert body["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in req["headers"].get("anthropic-beta", "")
    assert body["output_config"] == {"effort": "medium"}
    assert body["cache_control"] == {"type": "ephemeral"}
    assert resp.stop_reason == "tool_use"
    assert resp.tool_uses[0]["input"] == {"pattern": "call"}
    # 1000 in * $2 + 500 out * $10 + 50k cache reads * $0.10, per million
    assert resp.usage.cost_usd == pytest.approx((1000 * 2 + 500 * 10 + 50000 * 0.1) / 1e6)
    assert budget.spent_usd == pytest.approx(resp.usage.cost_usd)
    assert json.loads((tmp_path / "calls.jsonl").read_text())["tag"] == "hunter:x"


def test_haiku_gets_no_fallback_and_schema_is_sent(fake_api):
    import anthropic

    client = anthropic.Anthropic(api_key="test", base_url=fake_api, max_retries=0)
    llm = AnthropicLLM(Budget(1), client=client)
    llm.complete(
        tag="triage",
        model="claude-haiku-5-5",
        system="s",
        messages=[{"role": "user", "content": "go"}],
        output_schema={"type": "object"},
    )
    body = _Handler.requests[0]["body"]
    assert "fallbacks" not in body
    assert body["output_config"]["format"] == {"type": "json_schema", "schema": {"type": "object"}}
