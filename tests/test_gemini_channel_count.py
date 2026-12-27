"""One message on the Gemini website is one message in the numbers (open item 63).

Found 2026-12-25 (real Safari, signed out): Gemini opens a channel, sends the
message on it and closes it again, each a request to the same address, and
each got a record that counted as a message. The flowchart: one message is
counted once, background traffic gets no record. Masking is unchanged.

The shapes are the ones in test_gemini_website.py; the closing call and
``count=0`` have exactly the sizes recorded that day (40 and 7 bytes)."""
import asyncio
import json
from urllib.parse import quote, unquote

import pytest
from mitmproxy.http import Response
from mitmproxy.test import tflow
from test_gemini_deepai_andi_signed_out import GEM, MAIL, MSG
from test_gemini_website import CHANNEL, DEVICE, FORM, GUARD, SESSION_PATH, f, form, send, start, values

from omna_plugin import cli, receipts, webchannel
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.system_door import OmnaAddon

# The channel opened before anything was typed: the opening value without a message.
OPENING = f(1, f(1, f(1, 1) + f(3, "en") + f(4, DEVICE)) + f(2, 0)
            + f(8, f(5, f(1, f(2, f(1, "en")) + f(4, GUARD) + f(8, 1) + f(60, DEVICE)) + f(4, 1))))
CLOSE = f(4, f(1, 1))
PLAIN = "what is the tallest mountain in Peru"


@pytest.fixture
def door(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system",
                      resolver=lambda peer: (1, "com.apple.WebKit.Networking"))

    def through(body: bytes, path: str = SESSION_PATH) -> bytes:
        fl = tflow.tflow()
        fl.request.host, fl.request.port, fl.request.scheme = CHANNEL, 443, "https"
        fl.request.headers["host"], fl.request.headers["content-type"] = CHANNEL, FORM
        fl.request.path, fl.request.method = path, "POST"
        fl.request.set_content(body)
        asyncio.run(addon.request(fl))
        fl.response = Response.make(200, b"{}", {"content-type": "application/json"})
        addon.responseheaders(fl)
        if callable(fl.response.stream):
            fl.response.stream(b"{}"), fl.response.stream(b"")
        addon.response(fl)
        return fl.request.get_content()
    return through


def _messages() -> int:
    return cli.today_counts()[0]


def test_the_closing_call_has_the_recorded_size():
    assert len(form(CLOSE, ofs=2)) == 40


@pytest.mark.parametrize("text", [MSG, PLAIN])
def test_one_message_on_the_channel_counts_once(door, text):
    calls = [b"count=0", form(OPENING), form(send(text), ofs=1), form(CLOSE, ofs=2)]
    sent = [door(c) for c in calls]
    assert MAIL.encode() not in values(sent[2])[0]
    assert [s for i, s in enumerate(sent) if i != 2] == [c for i, c in enumerate(calls) if i != 2]
    assert _messages() == 1
    assert len(receipts.tail(0)) == 1                   # background traffic: no record


@pytest.mark.parametrize("text", [MSG, PLAIN])
def test_a_message_inside_the_opening_call_counts(door, text):
    door(form(start(text), send(text)))
    door(form(CLOSE, ofs=2))
    assert _messages() == 1
    door(form(start(text)))
    assert _messages() == 2


@pytest.mark.parametrize("text", [MSG, PLAIN])
def test_the_newer_address_counts_one_message_once(door, text):
    # Two requests carry the same message, the third closes the channel.
    for r in GEM["requests"]:
        door((r["form_head"] + quote(r["json"].replace("__MSG__", text), safe="!'()*")).encode(), GEM["path"])
    assert _messages() == 1
    assert len({r.get("msg") for r in receipts.tail(0)}) == 1       # one line on the Receipts page


def test_the_newer_address_opened_without_a_message_does_not_count(door):
    r = GEM["requests"][0]
    door((r["form_head"] + quote(r["json"].replace("__MSG__", ""), safe="!'()*")).encode(), GEM["path"])
    assert _messages() == 0 and receipts.tail(0) == []


@pytest.mark.parametrize("body", [
    form(f(7, f(1, "something new"))),                  # a call never recorded
    form(send(PLAIN) + CLOSE),
    b"count=1&ofs=0&req0___data__=" + quote('{"somethingNew":{}}').encode(),
    b"count=1&ofs=0&req0___data__=not base64",          # could not be read: its record says so
    form(f(1, f(9, "write to " + MAIL))),               # something was hidden in it
])
def test_anything_in_doubt_still_gets_its_record(door, body):
    door(body)
    assert _messages() == 1


@pytest.mark.parametrize("broken", [RuntimeError("counting broke"), RecursionError()])
def test_a_counting_error_never_stops_the_masking(door, monkeypatch, broken):
    def boom(*a, **k):
        raise broken
    monkeypatch.setattr(webchannel.protobuf, "rewrite_path", boom)
    sent = door(form(start(MSG), send(MSG)))
    assert all(MAIL.encode() not in v for v in values(sent))
    assert _messages() == 1


def test_a_turn_name_of_the_wrong_type_never_stops_the_masking(door):
    r = GEM["requests"][0]
    obj = json.loads(r["json"].replace("__MSG__", MSG))
    turn = obj["sessionRequest"]["initialRequest"]["sessionStart"]["bard"]["requestTemplate"]
    assert isinstance(turn["clientTurnId"], str)
    for odd in (["a"], {"a": 1}, 7, None):
        turn["clientTurnId"] = odd
        assert MAIL not in unquote(door((r["form_head"] + quote(json.dumps(obj))).encode(), GEM["path"]).decode())
