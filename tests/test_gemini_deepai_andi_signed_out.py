"""Gemini's newer address, DeepAI and Andi (found live 2026-12-25).

With Chrome alone (no Omna for Chrome) a typed chat went out as typed, with
no record: Gemini sometimes sends the message to
``geminiweb-pa.clients6.google.com/v1/executeGraphqlStream`` (the channel
format with JSON values, not the packed ones of ``/v1/processSession``);
DeepAI posts it to three addresses of api.deepai.org; Andi to
``andisearch.com/api/search``. None was on Omna's list of chat sends.

Fixture: the real requests recorded that day (``fixtures/chat_sends_2026_12_25.json``:
a made-up message; Google's tokens replaced by fillers of the same shape).
"""
import asyncio
import json
from pathlib import Path
from urllib.parse import quote, unquote

import pytest
from mitmproxy.http import Response
from mitmproxy.test import tflow

from omna_plugin import totals
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.system_door import OmnaAddon

REC = json.loads((Path(__file__).parent / "fixtures" / "chat_sends_2026_12_25.json").read_text(encoding="utf-8"))
MAIL = "dana.whitlock" + "@" + "example.com"
TEL = "(415) " + "555-" + "0142"
MSG = "Test note — please write to " + MAIL + " and call " + TEL + ". Reply OK."   # a dash before the values (lesson 115)
GEM = REC["gemini"]


def _send(tmp_path, monkeypatch, host, path, content_type, body: bytes, addon=None):
    """Through the system door, as Chrome without Omna for Chrome sends it."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    answered = addon is not None
    addon = addon or OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "Google Chrome"))
    f = tflow.tflow()
    f.request.host, f.request.port, f.request.scheme = host, 443, "https"
    f.request.headers["host"] = host
    f.request.path, f.request.method = path, "POST"
    f.request.headers["content-type"] = content_type
    f.request.set_content(body)
    asyncio.run(addon.request(f))
    if answered:                    # the site answers: now the record is written
        f.response = Response.make(200, b"{}", {"content-type": "application/json"})
        addon.responseheaders(f)
        if callable(f.response.stream):         # Gemini's answer is streamed: its end writes the record
            f.response.stream(b"{}"), f.response.stream(b"")
        addon.response(f)
    return f.request.get_content(), f.metadata


def _recorded(meta) -> bool:
    """Will this request get a record that says what was hidden?"""
    return bool(meta.get("omna_checked")) and meta["omna_stats"].counts.get("EMAIL", 0) >= 1


def _gemini(i: int) -> tuple[bytes, str]:
    r = GEM["requests"][i]
    text = r["json"].replace("__MSG__", MSG)
    return (r["form_head"] + quote(text, safe="!'()*")).encode(), text      # the browser's own encoding


@pytest.mark.parametrize("i", [0, 1])
def test_gemini_newer_address_message_is_masked_and_recorded(tmp_path, monkeypatch, i):
    body, text = _gemini(i)
    sent, meta = _send(tmp_path, monkeypatch, GEM["host"], GEM["path"], GEM["content_type"], body)
    head, _, value = sent.decode().partition("req0___data__=")
    got = unquote(value)
    assert MAIL not in got and TEL not in got
    assert _recorded(meta)
    # Everything else — Google's anti-abuse token included — exactly as sent.
    masked_msg = MSG.replace(MAIL, "[EMAIL_" "1]").replace(TEL, "[PHONE_" "1]")
    assert head + "req0___data__=" == GEM["requests"][i]["form_head"]
    assert got == text.replace(MSG, masked_msg)


def test_gemini_newer_address_other_requests_go_byte_for_byte(tmp_path, monkeypatch):
    # The channel's own "disconnect", and a message with nothing to hide.
    body, _ = _gemini(2)
    sent, _ = _send(tmp_path, monkeypatch, GEM["host"], GEM["path"], GEM["content_type"], body)
    assert sent == body
    r = GEM["requests"][0]
    clean = (r["form_head"] + quote(r["json"].replace("__MSG__", "Reply OK."), safe="!'()*")).encode()
    sent, _ = _send(tmp_path, monkeypatch, GEM["host"], GEM["path"], GEM["content_type"], clean)
    assert sent == clean


@pytest.mark.parametrize("site", ["deepai", "andi"])
def test_deepai_and_andi_message_is_masked_and_recorded(tmp_path, monkeypatch, site):
    for r in REC[site]["requests"]:
        body = r["body"].replace("__MSG__", MSG).encode()
        sent, meta = _send(tmp_path, monkeypatch, REC[site]["host"], r["path"], r["content_type"], body)
        got = sent.decode()
        assert MAIL not in got and TEL not in got, r["path"]
        assert _recorded(meta), r["path"]
        # Only the message changed: the site's own fields exactly as sent.
        masked_msg = MSG.replace(MAIL, "[EMAIL_" "1]").replace(TEL, "[PHONE_" "1]")
        assert got == body.decode().replace(MSG, masked_msg), r["path"]


@pytest.mark.parametrize("site,path", [("deepai", "/get_user_login_type"), ("andi", "/api/settings")])
def test_deepai_and_andi_other_addresses_are_left_alone(tmp_path, monkeypatch, site, path):
    body = json.dumps({"note": "mail " + MAIL}).encode()
    sent, meta = _send(tmp_path, monkeypatch, REC[site]["host"], path, "application/json", body)
    assert sent == body and not meta.get("omna_checked")


@pytest.mark.parametrize("host,path", [("api.deepai.org", "/chat"), ("andisearch.com", "/api/chat")])
def test_a_chat_address_never_recorded_still_gets_the_usual_message_fields_masked(tmp_path, monkeypatch, host, path):
    # As before these two sites had a row of their own (security review 2026-12-25).
    sent, _ = _send(tmp_path, monkeypatch, host, path, "application/json", json.dumps({"prompt": MSG, "id": "a1"}).encode())
    assert MAIL not in sent.decode() and TEL not in sent.decode() and json.loads(sent)["id"] == "a1"


def _numbers(tmp_path, monkeypatch, site, messages):
    """Send each message the way the site does (every request it makes for one
    message) and read the three numbers: (Fields masked, Uploads protected, Sent as-is)."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "Google Chrome"))
    for msg in messages:
        for r in REC[site]["requests"]:
            if site == "gemini":
                body = (r["form_head"] + quote(r["json"].replace("__MSG__", msg), safe="!'()*")).encode()
                sent, _ = _send(tmp_path, monkeypatch, GEM["host"], GEM["path"], GEM["content_type"], body, addon)
            else:
                body = r["body"].replace("__MSG__", msg).encode()
                sent, _ = _send(tmp_path, monkeypatch, REC[site]["host"], r["path"], r["content_type"], body, addon)
            assert MAIL not in sent.decode() and TEL not in sent.decode()
    totals._CACHE.update(stamp=None, data=None)     # another test's file, read a moment ago
    t = totals.read()
    return t["fields_masked"], t["uploads_protected"], t["sent_as_is"]


@pytest.mark.parametrize("site", ["gemini", "deepai", "andi"])
def test_one_message_counts_once_however_many_copies_the_site_sends(tmp_path, monkeypatch, site):
    # The flowchart: 1 message = 1 receipt. DeepAI sends one message in four
    # requests, Gemini in two: an email and a phone number are 2, typed, no upload.
    assert _numbers(tmp_path, monkeypatch, site, [MSG]) == (2, 0, 0)


def test_deepai_second_message_does_not_count_the_first_again(tmp_path, monkeypatch):
    # DeepAI sends the whole chat every turn. Message 1: an email and a phone
    # number. Message 2: one new email. Both stay hidden; the count is 2 + 1.
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "Google Chrome"))
    r = REC["deepai"]["requests"][0]
    other = "raj.patel" + "@" + "shop-example.com"
    second = json.dumps([{"role": "user", "content": MSG}, {"role": "assistant", "content": "OK"},
                         {"role": "user", "content": "Also copy " + other}], separators=(",", ":"))
    for chat in ('[{"role":"user","content":"' + MSG + '"}]', second):
        body = r["body"].replace('[{"role":"user","content":"__MSG__"}]', chat).encode()
        sent, _ = _send(tmp_path, monkeypatch, REC["deepai"]["host"], r["path"], r["content_type"], body, addon)
        assert MAIL not in sent.decode() and TEL not in sent.decode() and other not in sent.decode()
    totals._CACHE.update(stamp=None, data=None)
    assert totals.read()["fields_masked"] == 3


# ---- code review 2026-12-25

def test_a_message_field_that_is_not_utf8_does_not_stop_the_other_fields(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    data = "caf\u00e9 ".encode("latin-1") + MAIL.encode()
    out, st = Pipeline(MaskingSession())._typed_field(data, "tokens")      # no error: read the way a file is
    assert out == data and st.files == 0 and st.files_unread == 0          # goes as it is, and it is not an upload
    bom = "\ufeffwrite to ".encode("utf-16") + MAIL.encode("utf-16-le")    # text Omna can read: masked
    out, st = Pipeline(MaskingSession())._typed_field(bom, "tokens")
    assert MAIL.encode("utf-16-le") not in out and st.files == 0


def test_gemini_side_values_omna_cannot_read_do_not_unmask_the_message(tmp_path, monkeypatch):
    r = GEM["requests"][0]
    obj = json.loads(r["json"].replace("__MSG__", MSG))
    obj["debugJson"] = "{not json"                                  # a new field of Google's
    obj["sessionRequest"]["initialRequest"]["sessionStart"]["bard"]["requestTemplate"]["clientTurnId"] = ["a", "list"]
    body = (r["form_head"] + quote(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), safe="!'()*")).encode()
    sent, meta = _send(tmp_path, monkeypatch, GEM["host"], GEM["path"], GEM["content_type"], body)
    assert MAIL not in unquote(sent.decode()) and TEL not in unquote(sent.decode())
    assert _recorded(meta)


def test_gemini_json_nested_too_deep_is_refused_cleanly():
    deep = "[" * 100_000 + "]" * 100_000
    out = Pipeline(MaskingSession()).mask_channel(("count=1&ofs=0&req0___data__=" + quote("{\"a\":" + deep + "}")).encode())
    assert out.refused == "mask-failed"
