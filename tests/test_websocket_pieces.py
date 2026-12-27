"""A WebSocket message that came in several pieces arrives whole (open item 74).

Found 2026-12-26 (real DuckDuckGo): the relay sent a compressed message that
came in several pieces on with an EMPTY first piece. Apple's browser engine
forgets there that the message is compressed text, then hangs up ("received
invalid utf-8 sequence"), and ChatGPT shows "Connection interrupted". A ping
between two pieces made the relay itself hang up.

Real sockets on this computer only: a small server, Omna's own door in the
middle (a free port), a client that refuses what Apple's engine refuses."""
import asyncio
import base64
import hashlib
import struct
import zlib

import pytest

from omna_plugin import system_door
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy

TEXT = "héllo — नमस्ते दुनिया 🙂 " * 60
MAIL = "dana.whitlock" + "@" + "example.com"
ZIP = "permessage-deflate"
OPENED = b"\r\nSec-WebSocket-Extensions: " + ZIP.encode()
TEXT_OP, BYTES_OP, PING_OP = 1, 2, 9


def _frame(op: int, payload: bytes, fin: bool = True, packed: bool = False, mask: bool = False) -> bytes:
    n = len(payload)
    size, more = (n, b"") if n < 126 else (126, struct.pack("!H", n)) if n < 65536 else (127, struct.pack("!Q", n))
    head = bytes([fin << 7 | packed << 6 | op, mask << 7 | size]) + more
    return head + (bytes(4) if mask else b"") + payload          # a masking key of zeros leaves the payload as it is


def _pieces(op: int, payload: bytes, n: int, packed: bool, ping_before: int | None = None) -> list[bytes]:
    step = len(payload) // n
    out = []
    for i in range(n):
        if i == ping_before:
            out.append(_frame(PING_OP, b"hi"))
        part = payload[i * step:] if i == n - 1 else payload[i * step:(i + 1) * step]
        out.append(_frame(op if i == 0 else 0, part, i == n - 1, packed and i == 0))
    return out


class _Packer:
    """One side's compression, kept from message to message as ChatGPT's is."""

    def __init__(self):
        self.out, self.into = zlib.compressobj(wbits=-15), zlib.decompressobj(-15)

    def pack(self, data: bytes) -> bytes:
        return (self.out.compress(data) + self.out.flush(zlib.Z_SYNC_FLUSH))[:-4]

    def open(self, data: bytes) -> bytes:
        return self.into.decompress(data + b"\x00\x00\xff\xff")


async def _read_frame(r: asyncio.StreamReader) -> tuple[bool, bool, int, bytes]:
    a, b = await r.readexactly(2)
    n = b & 127
    if n > 125:
        n = int.from_bytes(await r.readexactly(2 if n == 126 else 8), "big")
    key = await r.readexactly(4) if b & 128 else b""
    data = await r.readexactly(n)
    if key:
        data = bytes(c ^ key[i % 4] for i, c in enumerate(data))
    return bool(a & 128), bool(a & 64), a & 15, data


async def _through_the_door(tmp_path, monkeypatch, replies: list[bytes], count: int, say: bytes = b""):
    """The server sends ``replies``; returns (the ``count`` messages the
    client got, the frames the server got)."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    at_server: list = []

    async def serve(r, w):
        head = await r.readuntil(b"\r\n\r\n")
        key = next(ln.split(b":", 1)[1].strip() for ln in head.split(b"\r\n") if ln.lower().startswith(b"sec-websocket-key"))
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        w.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                + accept + OPENED + b"\r\n\r\n")
        for piece in replies:
            w.write(piece)
            await w.drain()
            await asyncio.sleep(0.01)                   # each piece on its own, as from a real site
        try:
            while True:
                at_server.append(await _read_frame(r))
        except (asyncio.IncompleteReadError, ConnectionError):
            w.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    site = server.sockets[0].getsockname()[1]
    addon = system_door.OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "DuckDuckGo"))
    master = system_door.build_master(Policy(), addon, port=0, ca_dir=tmp_path / "ca")
    master.options.update(allow_hosts=[r"^127\.0\.0\.1"])
    running = asyncio.ensure_future(master.run())
    try:
        while not (door := next((a for s in master.addons.get("proxyserver").servers for a in s.listen_addrs), None)):
            await asyncio.sleep(0.02)
        r, w = await asyncio.open_connection(*door[:2])
        w.write(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (site, site))
        assert b" 200 " in await r.readuntil(b"\r\n\r\n")
        w.write(b"GET /line HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s%s\r\n\r\n" % (site, base64.b64encode(bytes(16)), OPENED))
        assert b" 101 " in await r.readuntil(b"\r\n\r\n")
        if say:
            w.write(say)
        got, parts, zipped, kind, box = [], [], False, 0, _Packer()
        while len(got) < count:
            fin, packed, op, data = await asyncio.wait_for(_read_frame(r), 10)
            assert op != 8, f"the relay hung up: {data!r}"
            if op == PING_OP:
                continue
            if op:
                assert data or fin, "an empty first piece: Apple's engine hangs up"
                kind, zipped = op, packed
            parts.append(data)
            if fin:
                whole = box.open(b"".join(parts)) if zipped else b"".join(parts)
                got.append(whole.decode("utf-8") if kind == TEXT_OP else whole)
                parts = []
        for _ in range(100 if say else 0):
            if at_server and at_server[-1][0]:
                break
            await asyncio.sleep(0.05)
        w.close()
        return got, at_server
    finally:
        master.shutdown()
        await asyncio.wait_for(running, 10)
        server.close()


async def test_compressed_messages_in_pieces_arrive_whole(tmp_path, monkeypatch):
    box = _Packer()
    messages = [TEXT, "é🙂", "one piece", TEXT[::-1], TEXT * 40]
    replies = [p for m, n in zip(messages, (4, 2, 1, 7, 5)) for p in _pieces(TEXT_OP, box.pack(m.encode()), n, True)]
    got, _ = await _through_the_door(tmp_path, monkeypatch, replies, len(messages))
    assert got == messages


async def test_plain_and_binary_messages_in_pieces_arrive_whole(tmp_path, monkeypatch):
    raw = bytes(range(256)) * 300
    replies = _pieces(TEXT_OP, TEXT.encode(), 9, False) + _pieces(BYTES_OP, raw, 3, False)
    got, _ = await _through_the_door(tmp_path, monkeypatch, replies, 2)
    assert got == [TEXT, raw]


@pytest.mark.parametrize("packed", [True, False])
async def test_a_ping_between_two_pieces_does_not_end_the_line(tmp_path, monkeypatch, packed):
    box = _Packer()
    replies = []
    for m in (TEXT, "after it 🙂"):
        replies += _pieces(TEXT_OP, box.pack(m.encode()) if packed else m.encode(), 3, packed, ping_before=1)
        replies.append(_frame(PING_OP, b"between"))
    got, _ = await _through_the_door(tmp_path, monkeypatch, replies, 2)
    assert got == [TEXT, "after it 🙂"]


async def test_a_long_masked_message_keeps_every_letter(tmp_path, monkeypatch):
    # Cut every 4000 bytes, a letter of several bytes on the cut was lost.
    message = "write to " + MAIL + ": " + TEXT * 5
    _, sent = await _through_the_door(tmp_path, monkeypatch, [_frame(TEXT_OP, b"hello")], 1,
                                      say=_frame(TEXT_OP, message.encode(), mask=True))
    body, box = b"".join(f[3] for f in sent), _Packer()
    got = (box.open(body) if sent[0][1] else body).decode("utf-8")
    assert MAIL not in got and got.endswith(": " + TEXT * 5)


async def test_a_mitmproxy_without_that_part_still_starts(tmp_path, monkeypatch, caplog):
    from mitmproxy.proxy.layers import websocket
    monkeypatch.delattr(websocket, "Fragmentizer")
    system_door._whole_websocket_messages.cache_clear()
    try:
        system_door.build_master(Policy(), system_door.OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system",
                                 resolver=lambda peer: None), port=0, ca_dir=tmp_path / "ca")
        assert "WebSocket" in caplog.text
    finally:
        system_door._whole_websocket_messages.cache_clear()
