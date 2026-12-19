"""Code review of 1.19 (2026-12-19), three findings.

1. A file attached on claude.ai and sent after the person typed for 45 s is
   ONE message, not two (the file-to-send window was 20 s).
2. A phone field whose name only contains a skip word inside another word
   ("accountPhone" has "count", "contextPhone" has "ext") is still a phone field.
3. Restore on reply turned off, then Omna restarted: a value put back before
   the restart still goes out as its stand-in.
"""

import json

import httpx
import pytest

from omna_plugin import cli
from omna_plugin.body import mask_body
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app
import tests.test_restore_reply_next_turn as T

JP = "090-1234-5678"


def _rec(kind, ts, host="claude.ai"):
    return {"door": "chrome", "kind": kind, "host": host, "ts": ts}


def test_a_file_attached_45_s_before_its_send_is_one_message():
    todays = [_rec("file", "2026-12-19T10:00:00-0500"), _rec("sent", "2026-12-19T10:00:45-0500")]
    assert len(cli.chrome_messages(todays)) == 1


def test_a_file_never_followed_by_a_send_still_counts():
    todays = [_rec("file", "2026-12-19T10:00:00-0500"), _rec("sent", "2026-12-19T12:00:00-0500")]
    assert len(cli.chrome_messages(todays)) == 2


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return MaskingSession()


def test_a_skip_word_inside_another_word_keeps_a_phone_field(session):
    if JP not in session.mask_text(JP).masked and JP in session.mask_text("phone: " + JP).masked:
        pytest.skip("this omna-pii-mask has no local-number rule yet")
    for key in ("accountPhone", "contextPhone", "phone_text"):
        masked, _, _ = mask_body(session, {"model": "m", "input": [{key: JP}]})
        assert JP not in json.dumps(masked), key
    masked, _, _ = mask_body(session, {"model": "m", "input": [{"phone_type": JP}]})
    assert JP in json.dumps(masked), "phone_type is about a phone, not a phone number"


@pytest.mark.restore_default
async def test_restore_off_then_restart_keeps_put_back_values_hidden(tmp_path, monkeypatch):
    T._set_restore(tmp_path, monkeypatch, True)
    h = {"anthropic-version": "2023-06-01", "authorization": "Bearer sk-test"}
    up = T.Upstream()

    def door(sess):
        app = create_app(sess, anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test",
                         client=httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app)))
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788")

    route = "/v1/messages"
    turns = [("user", "password: " + T.PW)]
    r1 = await door(MaskingSession()).post(route, json=T._body(route, turns), headers=h)
    seen = T._reply_text(route, r1.json())
    assert T.PW in seen
    T._set_restore(tmp_path, monkeypatch, False)
    turns += [("assistant", seen), ("user", "ok, what next?")]
    await door(MaskingSession()).post(route, json=T._body(route, turns), headers=h)   # Omna restarted
    assert T.PW not in up.bodies[1], "real password reached the AI after a restart"
