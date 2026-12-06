"""Issue 22: what a person types on Meta AI goes out as a BINARY WebSocket
frame to gateway.meta.ai/ws/clippy, which the curl command passed on unread.
The frame below is built to the layout recorded live 2026-12-05 (clippy.py);
the real recording is not kept in this public repo (it holds a test
account's ids). Live check: omna-workspace record-send.mjs daily metaai."""

from __future__ import annotations

import asyncio
import base64
import json

from mitmproxy.websocket import WebSocketData, WebSocketMessage
from wsproto.frame_protocol import Opcode

from omna_plugin import clippy, protobuf
from tests.test_system_door import TOKENS, _flow_on, an_addon

AT = chr(64)
EMAIL = "zq.marker" + AT + "example.com"
TYPED = f"Test only, made-up data: write to {EMAIL}. Reply OK."


def _s(field: int, value: bytes) -> bytes:
    return bytes([field << 3 | 2]) + protobuf._encode_varint(len(value)) + value


def frame(text: str = TYPED, extra: bytes = b"\x00\x80") -> bytes:
    packed = (_s(1, _s(1, _s(1, b"KADABRA__HOME__UNIFIED_INPUT_BAR") + _s(15, b"Mozilla/5.0 (Macintosh)")
                       + _s(13, b"Mac OS X")))
              + _s(2, _s(1, b"f7354a1e-4695-4b4e-8354-00aa11bb22cc") + _s(2, text.encode())))
    body = extra + json.dumps({"req-id": "3eaa51ef-7ba4-4bea-9656-f2b40e161a80",
                                "payload": base64.b64encode(packed).decode()}, separators=(",", ":")).encode()
    return b"\x0d\x00\x00" + len(body).to_bytes(3, "little") + body


def typed_in(f: bytes) -> str:
    o = json.loads(f[8:])
    p = base64.b64decode(o["payload"])
    two = [v for s, k, v0, v1 in protobuf._fields(p) if (v := p[v0:v1]) and protobuf._varint(p, s)[0] >> 3 == 2][0]
    return [two[v0:v1].decode() for s, k, v0, v1 in protobuf._fields(two) if protobuf._varint(two, s)[0] >> 3 == 2][0]


def test_only_the_typed_text_is_changed_and_lengths_add_up():
    f = frame()
    out = clippy.rewrite(f, lambda t: t.replace(EMAIL, "[MASKED]"))
    assert out is not None and out != f
    assert int.from_bytes(out[3:6], "little") == len(out) - 6 and out[:3] == f[:3] and out[6:8] == f[6:8]
    assert typed_in(out) == TYPED.replace(EMAIL, "[MASKED]")
    # the browser details and Meta's labels are never handed to the masker
    seen = []
    clippy.rewrite(f, lambda t: seen.append(t) or t)
    assert seen == [TYPED]


def test_a_frame_of_another_layout_is_not_read():
    assert clippy.rewrite(b"\x00\x01\x02 audio bytes", lambda t: t) is None
    hello = b'{"x-dgw-app":"1"}'
    assert clippy.rewrite(b"\x0f\x00\x00" + len(hello).to_bytes(3, "little") + hello, lambda t: t) is not None


def test_the_door_masks_a_meta_ai_message(tmp_path, monkeypatch):
    addon = an_addon(tmp_path, monkeypatch, "system", TOKENS)
    flow = _flow_on(clippy.HOST)
    flow.websocket = WebSocketData()
    flow.websocket.messages.append(WebSocketMessage(Opcode.BINARY, True, frame()))
    asyncio.run(addon.websocket_message(flow))
    sent = flow.websocket.messages[-1].content
    assert EMAIL.encode() not in sent and EMAIL not in typed_in(sent)
    assert typed_in(sent).startswith("Test only, made-up data: write to ")
    assert flow.metadata.get("omna_note") != "websocket-binary-not-masked"


def test_a_message_frame_with_the_text_elsewhere_says_it_was_not_masked(tmp_path, monkeypatch):
    # Reviewer 2026-12-06: it was treated as read, with no note at all.
    addon = an_addon(tmp_path, monkeypatch, "system", TOKENS)
    flow = _flow_on(clippy.HOST)
    packed = _s(3, TYPED.encode())
    body = json.dumps({"payload": base64.b64encode(packed).decode()}, separators=(",", ":")).encode()
    f = b"\x0d\x00\x00" + len(body).to_bytes(3, "little") + body
    flow.websocket = WebSocketData()
    flow.websocket.messages.append(WebSocketMessage(Opcode.BINARY, True, f))
    asyncio.run(addon.websocket_message(flow))
    assert flow.metadata.get("omna_note") == "websocket-binary-not-masked"
