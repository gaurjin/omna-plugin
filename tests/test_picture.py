"""Pictures through the curl command: sensitive lines blacked out, same format.

Fake data only (tests/fixtures/fake-ticket.png: a made-up support ticket).
The real-Vision test runs only on a Mac with Vision available.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from omna_plugin import ocr, picture
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

TICKET = (Path(__file__).parent / "fixtures" / "fake-ticket.png").read_bytes()


def _line(text, y):
    return {"text": text, "x": 10.0, "y": y, "w": 300.0, "h": 20.0}


def test_only_lines_with_a_value_get_a_box_even_after_an_emoji():
    lines = [_line("Ticket 😀 #4471", 0), _line("Email: maria@acme-test.com", 30), _line("Thanks!", 60)]
    text, _ = picture.join_lines(lines)
    raw = text.encode()
    a = raw.index(b"maria")
    spans = [{"start": a, "end": a + len(b"maria@acme-test.com"), "entity": "EMAIL", "layer": "L1"}]
    assert picture.boxes_to_hide(lines, spans) == [(10.0, 30.0, 300.0, 20.0)]


def test_stats_count_secrets_and_personal_data_like_the_engine():
    st = picture.stats_of([{"entity": "EMAIL", "layer": "L1"}, {"entity": "AWS_KEY", "layer": "L2", "validated": True}])
    assert st["counts"] == {"EMAIL": 1, "AWS_KEY": 1}
    assert (st["secrets"], st["pii"], st["validated"]) == (1, 1, 1)


def test_pipeline_labels_a_picture_not_masked_when_it_cannot_be_done(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setattr(picture, "redact", lambda data, detect: None)
    out, st = Pipeline(MaskingSession()).mask_file(TICKET, "image/png")
    assert out == TICKET and st.not_masked == "image"


def test_pipeline_uses_the_blacked_out_picture(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setattr(picture, "redact", lambda data, detect: (b"\x89PNG-redacted", picture.stats_of([{"entity": "EMAIL", "layer": "L1"}])))
    out, st = Pipeline(MaskingSession()).mask_file(TICKET, "image/png")
    assert out == b"\x89PNG-redacted" and st.counts == {"EMAIL": 1} and not st.not_masked


@pytest.mark.skipif(not ocr.available(), reason="needs macOS + Apple Vision")
def test_real_picture_values_are_gone_and_it_stays_a_png(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    out, st = Pipeline(MaskingSession()).mask_file(TICKET, "image/png")
    assert out.startswith(b"\x89PNG"), "must stay a PNG"
    assert st.counts and not st.not_masked
    after = " ".join(l["text"] for l in ocr.recognize(out)["lines"])
    for value in ("maria.gonzalez", "415-555-0137", "AKIAIOSFODNN"):
        assert value not in after, f"{value} still readable"
    assert "Customer support ticket" in after and "invoice" in after, "lines without values must stay"


@pytest.mark.skipif(not ocr.available(), reason="needs macOS + Apple Vision")
def test_same_size_upload_keeps_the_announced_size(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    out, st = Pipeline(MaskingSession()).mask_file_same_size(TICKET, "image/png")
    assert out is None or len(out) == len(TICKET), "same size, or refused — never a different size"


def _webp(png: bytes) -> bytes:
    import io

    from PIL import Image
    buf = io.BytesIO()
    Image.open(io.BytesIO(png)).save(buf, "WEBP", quality=90)
    return buf.getvalue()


@pytest.mark.skipif(not ocr.available(), reason="needs macOS + Apple Vision")
@pytest.mark.parametrize("call", ["mask_file", "mask_file_same_size"])
def test_webp_picture_is_blacked_out_and_stays_webp(tmp_path, monkeypatch, call):
    """chatgpt.com turns a picture into WebP before it uploads it. A Mac reads WebP but cannot write it."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    webp = _webp(TICKET)
    out, st = getattr(Pipeline(MaskingSession()), call)(webp, "image/webp")
    assert out is not None and out[:4] == b"RIFF" and out[8:12] == b"WEBP", "must stay a WebP"
    assert st.counts and not st.not_masked
    assert len(out) == len(webp) if call == "mask_file_same_size" else len(out) <= len(webp)
    after = " ".join(l["text"] for l in ocr.recognize(out)["lines"])
    for value in ("maria.gonzalez", "AKIAIOSFODNN"):
        assert value not in after, f"{value} still readable"
    assert "Customer support ticket" in after, "lines without values must stay"


@pytest.mark.skipif(not ocr.available(), reason="needs macOS + Apple Vision")
def test_lossless_webp_screenshot_fits_the_announced_size(tmp_path, monkeypatch):
    """A text screenshot saved as lossless WebP is smaller than any lossy copy of it."""
    import io

    from PIL import Image, ImageDraw, ImageFont
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    img = Image.new("RGB", (1600, 1200), "white")
    draw, font = ImageDraw.Draw(img), ImageFont.load_default(28)
    for i in range(28):
        text = f"Meeting notes line {i}: the review moved to Tuesday afternoon."
        if i == 5:
            text = "Write to " + "maria.gonzalez" + "@" + "example.org" + " about the invoice."
        draw.text((60, 40 + i * 40), text, fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, "WEBP", lossless=True)
    webp = buf.getvalue()
    out, st = Pipeline(MaskingSession()).mask_file_same_size(webp, "image/webp")
    assert st.counts and not st.not_masked
    assert out is not None and len(out) == len(webp), "must fit the announced size"
    assert out[:4] == b"RIFF" and out[8:12] == b"WEBP", "must stay a WebP"
    after = " ".join(l["text"] for l in ocr.recognize(out)["lines"])
    assert "maria.gonzalez" not in after, "the email is still readable"
    assert "Tuesday afternoon" in after, "lines without values must stay"


def test_picture_limit_is_100_mb_and_bigger_is_refused_not_misread():
    # Was 25 MB (copied from the Mac app's chunked path); measured 2026-11-01:
    # an 8000x8000 / 161 MB picture is blacked out in 4.4 s on an M5 Air.
    from omna_plugin import ocr

    assert ocr.MAX_BYTES == 100 * 1024 * 1024
    if not ocr.available():
        pytest.skip("reading pictures needs macOS")
    with pytest.raises(ValueError, match="too large"):
        ocr.recognize(b"\x89PNG" + b"\0" * ocr.MAX_BYTES)
