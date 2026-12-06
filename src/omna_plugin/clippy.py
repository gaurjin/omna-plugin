"""Meta AI's message frame (issue 22): what a person types on meta.ai goes to
gateway.meta.ai/ws/clippy as a BINARY WebSocket frame, which the curl command
used to pass on unread — the message reached Meta unmasked.

The frame, recorded live 2026-12-05 (signed in, one made-up message):

    1 byte kind · 2 bytes · 3 bytes length (little-endian) · body
    body = 0 to 4 bytes · JSON {"req-id": …, "payload": base64 of the packed
           format (protobuf)}
    the typed text = packed field 2 → field 2

Only that one field is masked (golden rule: only what the person adds; ids,
the browser details and Meta's own labels go as they are). Anything that
does not match this layout exactly is left to the caller (passed on and
written down as not read, as before)."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Callable

from . import protobuf

HOST = "gateway.meta.ai"
TEXT_PATH = (2, 2)
MESSAGE_KIND = b"\x0d"     # the first byte of a frame that carries a message


def rewrite(frame: bytes, visit: Callable[[str], str]) -> bytes | None:
    """The frame with the typed text passed through ``visit``. The same
    object when nothing changed; None when it is not this layout."""
    if len(frame) < 8:
        return None
    size = int.from_bytes(frame[3:6], "little")
    if 6 + size != len(frame):
        return None
    body = frame[6:]
    j = body.find(b"{")
    if not 0 <= j <= 4:
        return None
    try:
        obj = json.loads(body[j:])
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    payload = obj.get("payload")
    if not isinstance(payload, str):
        return frame                       # a control frame: no text in it
    try:
        packed = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return None
    new = protobuf.rewrite_path(packed, TEXT_PATH, visit)
    if new is None:
        return None
    if new is packed:
        return frame
    obj["payload"] = base64.b64encode(new).decode("ascii")
    out = body[:j] + json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(out) >= 1 << 24:
        return None
    return frame[:3] + len(out).to_bytes(3, "little") + out
