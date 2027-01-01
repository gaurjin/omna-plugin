"""Row 34: a picture in a Claude Code chat counts "Sent as-is" once.

Claude Code sends the whole chat again with every turn, so a screenshot pasted
on turn 1 is in every later request too. The flowchart: a value re-sent in a
chat's history changes nothing. Before this fix every later turn added one more
"Sent as-is".
"""

from __future__ import annotations

import base64
import os
import struct
import zlib

import httpx
import pytest

from omna_plugin import picture, receipts
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app
from tests.test_proxy import Upstream


def png(w: int, h: int, seed: int) -> bytes:
    """A real PNG file (a screenshot stand-in): random pixels, zlib-packed."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\x00" + bytes((seed * 31 + x * 7 + y * 13) % 256 for x in range(w * 3)) for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setattr(picture, "redact", lambda data, detect: None)   # a picture Omna cannot read (Linux, a rotated photo)
    up = Upstream()
    upc = httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app))
    app = create_app(MaskingSession(), anthropic_upstream="http://anthropic.test", client=upc)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788")


@pytest.mark.anyio
async def test_one_screenshot_then_three_messages_is_one_sent_as_is(api):
    shot = base64.b64encode(png(400, 300, 1) + os.urandom(20000)).decode()   # > 8 KB, like a real screenshot
    history: list[dict] = []
    turns = [[{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": shot}},
              {"type": "text", "text": "what is on this screen?"}],
             "thanks, and the button on the left?", "make it blue", "now run the tests"]
    for turn in turns:
        history.append({"role": "user", "content": turn})
        r = await api.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": history},
                           headers={"x-api-key": "k", "anthropic-version": "2023-06-01"})
        assert r.status_code == 200
        history.append({"role": "assistant", "content": [{"type": "text", "text": "ok"}]})
    assert sum(receipts.as_is_count(rec) for rec in receipts.tail(0)) == 1


@pytest.mark.anyio
async def test_a_new_picture_later_in_the_chat_still_counts(api):
    first, second = (base64.b64encode(png(400, 300, s) + os.urandom(20000)).decode() for s in (1, 2))
    history: list[dict] = []
    for shot in (first, second):
        history.append({"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": shot}}]})
        r = await api.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": history},
                           headers={"x-api-key": "k", "anthropic-version": "2023-06-01"})
        assert r.status_code == 200
        history.append({"role": "assistant", "content": [{"type": "text", "text": "ok"}]})
    assert sum(receipts.as_is_count(rec) for rec in receipts.tail(0)) == 2
