"""Owner item 7 (status 2026-12-09): a real Claude Code request, through the real
API door, with planted values in EVERY part. It fails if a value the person or the
agent added reaches the AI, or if ANY of the AI's or the app's own fields change
(the Constitution's golden rule: the app's parts go as they are). Real engine, real formats;
the request has the shape Claude Code sends (system array with cache_control, the
CLAUDE.md note, thinking + signature, tool_use, tool_result, an image, tools,
metadata, settings)."""
import copy
import json
import random
import string

import httpx
import pytest

from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app
from tests.test_proxy import Upstream

_R = random.Random(11)
_A = string.ascii_letters + string.digits
KEY = "gh" + "p_" + "".join(_R.choice(_A) for _ in range(36))
EM = "dana.planted" + chr(64) + "example-mail.com"
PH = "(415) 555-" + "0134"
PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ" * 12
CLAUDE_MD = ("<system-reminder>\nCodebase and user instructions are shown below. Be sure to adhere to these "
             f"instructions.\nOwner contact: {EM}\n</system-reminder>")


def request() -> dict:
    return {
        "model": "claude-opus-5-5", "max_tokens": 32000, "stream": False, "temperature": 1,
        "metadata": {"user_id": "user_" + "ab12" * 16 + "_account__session_1f2e"},
        "thinking": {"type": "enabled", "budget_tokens": 31999},
        "system": [
            {"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude.",
             "cache_control": {"type": "ephemeral"}},
            {"type": "text", "text": f"Environment: the owner's email is {EM}.", "cache_control": {"type": "ephemeral"}},
        ],
        "tools": [{"name": "Bash", "description": f"Run a command. Example: echo {EM}",
                   "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}}}],
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": CLAUDE_MD},
                {"type": "text", "text": f"My token is {KEY}, call me on {PH} or write to {EM}"},
            ]},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": f"The user gave {EM}; I will read the file.", "signature": "EqQBCkgIBxABGAIq" * 4},
                {"type": "tool_use", "id": "toolu_01", "name": "Bash", "input": {"command": "cat notes.txt"}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_01", "content": f"notes: key {KEY}\nphone {PH}"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PNG}},
                {"type": "text", "text": "thanks", "cache_control": {"type": "ephemeral"}},
            ]},
        ],
    }


@pytest.mark.anyio
async def test_every_part_of_a_claude_code_request(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    up = Upstream()
    app = create_app(MaskingSession(), anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test",
                     client=httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app)))
    sent = request()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788") as c:
        r = await c.post("/v1/messages", content=json.dumps(sent),
                         headers={"content-type": "application/json", "anthropic-version": "2023-06-01",
                                  "anthropic-beta": "interleaved-thinking-2025-05-14", "x-api-key": "test"})
    assert r.status_code == 200
    got = up.calls[-1]
    body = got["json"]
    assert got["headers"]["anthropic-beta"] == "interleaved-thinking-2025-05-14"

    # 1. What the person typed and what the agent read: no planted value reaches the AI.
    typed = body["messages"][0]["content"][1]["text"]
    result = body["messages"][2]["content"][0]["content"]
    for value in (KEY, EM, PH):
        assert value not in typed
    for value in (KEY, PH):
        assert value not in result

    # 2. The AI's and the app's own fields: byte for byte as sent.
    want = request()
    for key in ("model", "max_tokens", "stream", "temperature", "metadata", "thinking", "system", "tools"):
        assert body[key] == want[key], key
    assert body["messages"][0]["content"][0] == want["messages"][0]["content"][0]        # the CLAUDE.md note
    assert body["messages"][1] == want["messages"][1]                                    # thinking, signature, tool_use
    assert body["messages"][2]["content"][1:] == want["messages"][2]["content"][1:]      # image bytes, cache_control
    assert body["messages"][2]["content"][0]["tool_use_id"] == "toolu_01"
    # nothing else was added or taken away
    assert set(body) == set(want)
    assert [len(m["content"]) for m in body["messages"]] == [len(m["content"]) for m in want["messages"]]
    assert sent == request()                                                             # the input was not changed
