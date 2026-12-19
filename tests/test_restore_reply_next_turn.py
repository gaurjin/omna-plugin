"""Row 35 (1.18 review): with Restore on reply ON, a secret caught only because
a keyword stood next to it ("password: ...") is put back in the AI's reply.
Claude Code resends that reply on the next turn, where the value no longer has
its keyword next to it. It must still reach the AI as its stand-in.

Two real turns through the proxy, each reply format; the fake AI repeats the
stand-in it was given in a plain sentence.
"""

import re

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from omna_plugin.engine import MaskingSession
from omna_plugin.policy import Policy
from omna_plugin.proxy import create_app

pytestmark = pytest.mark.restore_default   # the real switch, set below

PW = "Tr0ub4" + "dor" + "Qx7z"           # fake password, built in pieces
TOKEN_RE = re.compile(r"\[" + r"SECRET_[A-Z_]+_\d+\]")
SAY = "Got it. I will use {} from now on, and I saved {} for later."
FORMATS = ["/v1/messages", "/v1/chat/completions", "/v1/responses"]


class Upstream:
    def __init__(self):
        self.bodies: list[str] = []
        self.app = Starlette(routes=[Route("/{p:path}", self.any, methods=["POST"])])

    async def any(self, request: Request):
        raw = (await request.body()).decode()
        self.bodies.append(raw)
        tok = (TOKEN_RE.findall(raw) or ["none"])[-1]
        say = SAY.format(tok, tok)
        path = request.url.path
        if path.startswith("/v1/messages"):
            return JSONResponse({"id": "m1", "type": "message", "role": "assistant",
                                 "content": [{"type": "text", "text": say}], "stop_reason": "end_turn"})
        if path.startswith("/v1/chat/completions"):
            return JSONResponse({"choices": [{"index": 0, "message": {"role": "assistant", "content": say},
                                              "finish_reason": "stop"}]})
        return JSONResponse({"output": [{"type": "message", "role": "assistant",
                                         "content": [{"type": "output_text", "text": say}]}]})


def _reply_text(route: str, j: dict) -> str:
    if route == "/v1/messages":
        return j["content"][0]["text"]
    if route == "/v1/chat/completions":
        return j["choices"][0]["message"]["content"]
    return j["output"][0]["content"][0]["text"]


def _body(route: str, turns: list[tuple[str, str]]) -> dict:
    if route == "/v1/responses":
        items = [{"type": "message", "role": r, "content": [
            {"type": "input_text" if r == "user" else "output_text", "text": t}]} for r, t in turns]
        return {"model": "m", "input": items}
    msgs = [{"role": r, "content": t} for r, t in turns]
    return {"model": "m", "max_tokens": 50, "messages": msgs}


def _set_restore(tmp_path, monkeypatch, on: bool) -> None:
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = Policy.load()
    p.restore_browser = on
    p.save()


async def _two_turns(tmp_path, monkeypatch, route: str) -> tuple[str, str]:
    """Returns (what the person saw after turn 1, what the AI got on turn 2)."""
    up = Upstream()
    app = create_app(MaskingSession(), anthropic_upstream="http://anthropic.test",
                     openai_upstream="http://openai.test",
                     client=httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app)))
    c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788")
    h = {"anthropic-version": "2023-06-01", "authorization": "Bearer sk-test"}
    turns = [("user", f"password: {PW}")]
    r1 = await c.post(route, json=_body(route, turns), headers=h)
    assert PW not in up.bodies[0]
    seen = _reply_text(route, r1.json())
    turns += [("assistant", seen), ("user", "ok, what next?")]
    await c.post(route, json=_body(route, turns), headers=h)
    return seen, up.bodies[1]


@pytest.mark.parametrize("route", FORMATS)
async def test_restore_on_a_keyword_secret_never_reaches_the_ai_on_turn_2(tmp_path, monkeypatch, route):
    _set_restore(tmp_path, monkeypatch, True)
    seen, turn2 = await _two_turns(tmp_path, monkeypatch, route)
    assert PW in seen                              # the person sees the real value
    assert PW not in turn2                         # the AI never does
    tok = TOKEN_RE.search(turn2).group(0)
    assert SAY.format(tok, tok) in turn2           # same stand-in as turn 1, sentence unchanged


@pytest.mark.parametrize("route", FORMATS)
async def test_restore_off_the_reply_keeps_its_stand_in(tmp_path, monkeypatch, route):
    _set_restore(tmp_path, monkeypatch, False)
    seen, turn2 = await _two_turns(tmp_path, monkeypatch, route)
    assert PW not in seen and PW not in turn2
