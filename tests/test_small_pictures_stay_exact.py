"""Row 36: small pictures and signatures in an agent's request go out byte for byte.

Base64 under 8 KB used to go to fast masking as text when it decoded to bytes:
1 to 8 in 100 small PNGs got a stand-in written into their base64 and reached
the AI broken. Gateway contract: never touch base64 ``data`` or a signature.
The pictures here are real PNG files (zlib-packed pixels), sent the way Claude
Code's Read tool sends an image.
"""

from __future__ import annotations

import base64
import random
import struct
import zlib

import pytest

from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline


def png(w: int, h: int, rng: random.Random, colours: int = 256) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\x00" + bytes(rng.randrange(colours) * (255 // max(colours - 1, 1)) for _ in range(w * 3))
                    for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


@pytest.fixture
def pipe(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return Pipeline(MaskingSession())


@pytest.mark.parametrize("w, colours", [(32, 4), (24, 256), (40, 256)])   # an icon, small and larger noise
def test_150_small_pngs_an_agent_read_are_not_changed(pipe, w, colours):
    rng = random.Random(w)
    changed = 0
    for i in range(150):
        data = base64.b64encode(png(w, w, rng, colours)).decode()
        assert len(data) <= 8192
        body = {"model": "m", "max_tokens": 5, "messages": [
            {"role": "assistant", "content": [{"type": "tool_use", "id": f"t{i}", "name": "Read",
                                               "input": {"file_path": f"/repo/icons/{i}.png"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{i}", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}}]}]}]}
        masked, st = pipe.mask_json(body)
        # "image" where a picture cannot be read (Linux); read and found clean on a Mac (open item 82).
        changed += masked != body or st.not_masked not in ("", "image")
    assert changed == 0


def test_gemini_thought_signatures_are_not_changed(pipe):
    rng = random.Random(11)
    changed = 0
    for _ in range(3000):
        sig = base64.b64encode(rng.randbytes(rng.randrange(300, 3000))).decode()
        body = {"contents": [{"role": "model", "parts": [{"text": "ok", "thoughtSignature": sig}]},
                             {"role": "user", "parts": [{"text": "go on"}]}]}
        changed += pipe.mask_json(body)[0] != body
    assert changed == 0
