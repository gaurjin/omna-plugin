"""Restore on reply turned OFF mid-chat: a value Omna put back earlier in the
chat still goes out as its stand-in (security review 1.19)."""
import pytest, httpx
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app
import tests.test_restore_reply_next_turn as T

pytestmark = pytest.mark.restore_default

@pytest.mark.parametrize("route", T.FORMATS)
async def test_flip_off_mid_chat(tmp_path, monkeypatch, route):
    T._set_restore(tmp_path, monkeypatch, True)
    up = T.Upstream()
    app = create_app(MaskingSession(), anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test",
                     client=httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app)))
    c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788")
    h = {"anthropic-version": "2023-06-01", "authorization": "Bearer sk-test"}
    turns = [("user", "password: " + T.PW)]
    r1 = await c.post(route, json=T._body(route, turns), headers=h)
    seen = T._reply_text(route, r1.json())
    assert T.PW in seen
    T._set_restore(tmp_path, monkeypatch, False)   # person turns Restore on reply off
    turns += [("assistant", seen), ("user", "ok, what next?")]
    await c.post(route, json=T._body(route, turns), headers=h)
    assert T.PW not in up.bodies[1], "real password reached the AI on turn 2"

async def test_flip_off_tool_call(tmp_path, monkeypatch):
    T._set_restore(tmp_path, monkeypatch, True)
    up = T.Upstream()
    app = create_app(MaskingSession(), anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test",
                     client=httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app)))
    c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788")
    h = {"anthropic-version": "2023-06-01", "authorization": "Bearer sk-test"}
    await c.post("/v1/messages", json=T._body("/v1/messages", [("user", "password: " + T.PW)]), headers=h)
    assert T.PW not in up.bodies[0]
    T._set_restore(tmp_path, monkeypatch, False)
    body = {"model": "m", "max_tokens": 50, "messages": [
        {"role": "user", "content": "password: " + T.PW},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Bash",
                                            "input": {"command": "echo " + T.PW + " > pw.txt"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "done"}]}]}
    await c.post("/v1/messages", json=body, headers=h)
    assert T.PW not in up.bodies[1], "real password in tool call reached the AI"
