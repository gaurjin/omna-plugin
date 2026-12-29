"""Open item 82: a picture sent in Claude Code (base64 inside the message) is
blacked out like an uploaded one, in the terminal (/v1/messages) and in Claude
Code on the web (claude.ai /v1/code/sessions/.../events). Before the fix it went
out untouched and the record said "NOT masked: a picture".

Reading a picture needs a Mac, so the reader is replaced here; the last test
uses the real one and runs on a Mac only."""

from __future__ import annotations

import base64
import json

import pytest

from omna_plugin import body, ocr, picture, policy, sites
from omna_plugin.adapters import for_host
from omna_plugin.adapters.base import RequestView
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from tests.test_picture import TICKET
from tests.test_resent_picture_counts_once import png

MAIL = "meera.kapoor" + "@" + "lotusmail.in"
SHOT, CLEAN, HIDDEN = png(400, 300, 1), png(400, 300, 2), png(400, 300, 3)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def said(*pictures: bytes, tool: bool = False) -> dict:
    parts = [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64(p)}} for p in pictures]
    if tool:
        parts = [{"type": "tool_result", "tool_use_id": "t1", "content": parts}]
    return {"role": "user", "content": parts}


def request(*messages: dict) -> dict:
    return {"model": "m", "max_tokens": 5, "messages": list(messages)}


def sent_picture(out: dict, message: int = 0, tool: bool = False) -> bytes:
    part = out["messages"][message]["content"][0]
    return base64.b64decode((part["content"][0] if tool else part)["source"]["data"])


@pytest.fixture
def reader(monkeypatch, tmp_path):
    """SHOT holds an email, any other picture nothing. ``calls`` = pictures really read."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    calls = []

    def redact(data, detect):
        calls.append(data)
        spans = detect(f"write to {MAIL}") if data == SHOT else []
        return (HIDDEN if spans else data), picture.stats_of(spans)

    monkeypatch.setattr(picture, "redact", redact)
    return calls


@pytest.mark.parametrize("tool", [False, True])
def test_the_picture_is_blacked_out_and_counted(reader, tool):
    out, counts, _ = body.mask_body(MaskingSession(), request(said(SHOT, tool=tool)))
    assert sent_picture(out, tool=tool) == HIDDEN
    assert counts["EMAIL"] == 1 and counts["_pii"] == 1
    assert counts["_files"] == 1 and "_not_read" not in counts
    assert [f["entity"] for f in counts["_sent"]] == ["EMAIL"]


def test_a_picture_with_nothing_private_goes_byte_for_byte(reader):
    asked = request(said(CLEAN))
    out, counts, _ = body.mask_body(MaskingSession(), asked)
    assert out == asked
    assert counts["_files"] == 1 and "_not_read" not in counts and "_finds" not in counts


def test_the_chat_sent_again_is_the_same_bytes_not_read_and_not_counted_again(reader):
    s = MaskingSession()
    first, _, _ = body.mask_body(s, request(said(SHOT)))
    out, counts, _ = body.mask_body(s, request(said(SHOT), {"role": "assistant", "content": "ok"},
                                               {"role": "user", "content": "thanks"}))
    assert out["messages"][0] == first["messages"][0]
    assert len(reader) == 1
    assert not counts.get("_sent") and "_files" not in counts and "_not_read" not in counts


def test_a_new_always_mask_word_reads_the_picture_again(reader):
    s = MaskingSession()
    body.mask_body(s, request(said(CLEAN)))
    s.mask_always("Nightingale")
    body.mask_body(s, request(said(CLEAN)))
    assert len(reader) == 2


def test_file_uploads_off_leaves_it_and_says_so(reader, monkeypatch):
    monkeypatch.setattr(policy, "file_uploads_on", lambda: False)
    out, counts, _ = body.mask_body(MaskingSession(), request(said(SHOT)))
    assert sent_picture(out) == SHOT and not reader
    assert counts["_not_read"] == ["uploads-off"]


def broken(data, detect):
    raise OSError("no reader")


def too_big(data, detect):
    return b"\x89PNG" + b"x" * body.PICTURE_MAX, picture.stats_of(detect(f"write to {MAIL}"))


@pytest.mark.parametrize("answer", [lambda data, detect: None, broken, too_big])
def test_what_cannot_be_blacked_out_goes_as_it_is_and_is_recorded(reader, monkeypatch, answer):
    calls = []
    monkeypatch.setattr(picture, "redact", lambda data, detect: calls.append(1) or answer(data, detect))
    s = MaskingSession()
    out, counts, _ = body.mask_body(s, request(said(SHOT)))
    assert body.mask_body(s, request(said(SHOT)))[0] == out and len(calls) == 1   # not tried again every turn
    assert sent_picture(out) == SHOT
    assert counts["_not_read"] == ["image"] and "_files" not in counts and "EMAIL" not in counts


def test_claude_code_on_the_web(reader):
    asked = {"events": [{"payload": {"type": "user", "uuid": "u", "session_id": "session_01CLOUD", "message": said(SHOT)}}]}
    raw = json.dumps(asked).encode()
    req = RequestView(host="claude.ai", method="POST", path="/v1/code/sessions/cse_01CLOUD/events",
                      content_type="application/json", body=raw, headers={})
    session = MaskingSession()
    with session.sending_to(sites.site_of(req.host)):       # as the real door does
        out = for_host(req.host).mask(Pipeline(session), req)
    got = json.loads(out.body)["events"][0]["payload"]["message"]
    assert sent_picture({"messages": [got]}) == HIDDEN
    assert out.stats.counts["EMAIL"] == 1 and out.stats.files == 1 and not out.stats.not_masked


@pytest.mark.parametrize("host", ["claude.ai", "chatgpt.com", "chat.mistral.ai"])
@pytest.mark.parametrize("path", ["/api/account/avatar", None])
def test_a_websites_own_picture_is_never_touched(reader, host, path):
    sends = {"claude.ai": "/api/organizations/o/chat_conversations/c/completion", "chatgpt.com": "/backend-api/conversation",
             "chat.mistral.ai": "/api/chat"}
    raw = json.dumps({"thumbnail": "data:image/png;base64," + b64(SHOT), "image_url": "data:image/png;base64," + b64(SHOT)}).encode()
    req = RequestView(host=host, method="POST", path=path or sends[host], content_type="application/json", body=raw, headers={})
    s = MaskingSession()
    with s.sending_to(sites.site_of(host)):
        out = for_host(host).mask(Pipeline(s), req)
        again = Pipeline(s).mask_bytes(raw, "application/json", careful=True)
    assert out.body in (None, raw) and again.body == raw and not reader


@pytest.mark.skipif(not ocr.available(), reason="needs macOS + Apple Vision")
def test_a_real_picture_on_a_mac(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    out, counts, _ = body.mask_body(MaskingSession(), request(said(TICKET)))
    got = sent_picture(out)
    words = " ".join(line["text"] for line in ocr.recognize(got)["lines"])
    assert got.startswith(b"\x89PNG")
    assert "maria.gonzalez" not in words and "Customer support ticket" in words
    assert counts["EMAIL"] >= 1 and counts["_files"] == 1
