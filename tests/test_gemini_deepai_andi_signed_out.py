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
from mitmproxy.test import tflow

from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.system_door import OmnaAddon

REC = json.loads((Path(__file__).parent / "fixtures" / "chat_sends_2026_12_25.json").read_text(encoding="utf-8"))
MAIL = "dana.whitlock" + "@" + "example.com"
TEL = "(415) " + "555-" + "0142"
MSG = "Test note — please write to " + MAIL + " and call " + TEL + ". Reply OK."   # a dash before the values (lesson 115)
GEM = REC["gemini"]


def _send(tmp_path, monkeypatch, host, path, content_type, body: bytes):
    """Through the system door, as Chrome without Omna for Chrome sends it."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "Google Chrome"))
    f = tflow.tflow()
    f.request.host, f.request.port, f.request.scheme = host, 443, "https"
    f.request.headers["host"] = host
    f.request.path, f.request.method = path, "POST"
    f.request.headers["content-type"] = content_type
    f.request.set_content(body)
    asyncio.run(addon.request(f))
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
