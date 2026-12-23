"""Issue #25: a Pause keeps the proxy running but masks nothing.

While the menu bar's Pause is on, a request still goes through Omna to the AI,
exactly as it was sent: nothing hidden, nothing refused. The pause itself is
on record (``protection-paused``, then ``protection-resumed`` with how long
protection was off), and masking comes back as soon as the pause ends, by a
click on Resume or by itself after 15 minutes.

Every value here is invented. AKIAIOSFODNN7EXAMPLE is AWS's own documented
example key, and the fake upstream below stands in for the AI, so no network
is used.
"""

import json

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from omna_plugin import pause, receipts
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app

KEY = "AKIAIOSFODNN7EXAMPLE"
EMAIL = "micheal.james@example.com"


class Upstream:
    """A stand-in for the AI: keeps every request body it receives."""

    def __init__(self):
        self.bodies: list[str] = []
        self.app = Starlette(routes=[Route("/v1/messages", self.messages, methods=["POST"])])

    async def messages(self, request: Request):
        self.bodies.append((await request.body()).decode("utf-8", "replace"))
        return JSONResponse({"id": "m1", "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"})


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    up = Upstream()
    up_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app))
    app = create_app(MaskingSession(), anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test", client=up_client)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788")
    return up, client


async def _send(client) -> httpx.Response:
    body = {"model": "claude-sonnet-5", "messages": [{"role": "user", "content": f"Email {EMAIL} using key {KEY}"}]}
    return await client.post("/v1/messages", json=body, headers={"anthropic-version": "2023-06-01"})


def _notes() -> list:
    return [r.get("note") for r in receipts.tail(0)]


def _masked(raw: str) -> bool:
    return KEY not in raw and EMAIL not in raw and "[SECRET_AWS_KEY_1]" in raw


@pytest.mark.anyio
async def test_while_paused_a_request_reaches_the_ai_as_it_was_sent(env):
    up, client = env
    pause.begin("menubar")
    assert pause.masking_off()

    r = await _send(client)

    assert r.status_code == 200, "a pause must never block the request"
    assert len(up.bodies) == 1
    assert KEY in up.bodies[0] and EMAIL in up.bodies[0], "nothing is hidden during a pause"
    assert "[SECRET_" not in up.bodies[0] and "[EMAIL_" not in up.bodies[0]
    # Only the pause is written down: a request Omna did not check gets no
    # receipt of its own (proxy.py, the numbers flowchart).
    assert _notes() == [pause.NOTE_PAUSED]


@pytest.mark.anyio
async def test_the_pause_and_the_resume_are_on_record(env, monkeypatch):
    up, client = env
    pause.begin("menubar")
    since = pause.state()["since"]
    monkeypatch.setattr(pause.time, "time", lambda: since + 120)

    assert pause.end("click") is True

    assert _notes() == [pause.NOTE_PAUSED, pause.NOTE_RESUMED]
    paused, resumed = receipts.tail(0)
    assert paused["door"] == "control" and paused["auto_end_seconds"] == 15 * 60
    assert resumed["off_seconds"] == 120 and resumed["why"] == "click"
    assert receipts.verify()[0], "the pause lines keep the receipt chain intact"


@pytest.mark.anyio
async def test_masking_comes_back_after_resume(env):
    up, client = env
    pause.begin("menubar")
    await _send(client)
    assert KEY in up.bodies[-1]

    pause.end("click")
    assert not pause.masking_off()
    r = await _send(client)

    assert r.status_code == 200
    assert _masked(up.bodies[-1]), "after Resume the same secret is hidden again"
    rec = receipts.tail(1)[0]
    assert rec["route"] == "/v1/messages" and rec["masked"] == {"EMAIL": 1, "AWS_KEY": 1}
    assert KEY not in json.dumps(rec) and EMAIL not in json.dumps(rec)


@pytest.mark.anyio
async def test_masking_comes_back_by_itself_after_15_minutes(env, monkeypatch):
    up, client = env
    pause.begin("menubar")
    since = pause.state()["since"]

    monkeypatch.setattr(pause.time, "time", lambda: since + 14 * 60)
    await _send(client)
    assert KEY in up.bodies[-1], "still paused after 14 minutes"

    monkeypatch.setattr(pause.time, "time", lambda: since + 15 * 60 + 1)
    await _send(client)
    assert _masked(up.bodies[-1]), "a pause never outlives its 15 minutes, even if nobody ends it"
