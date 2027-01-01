"""One safety rule for every file (owner 2026-12-30): a file Omna cannot check goes as it
is, the record says so, and Omna keeps working. Bad files made up here; fake data only."""

from __future__ import annotations

import base64
import io
import struct
import subprocess
import sys
import threading
import time
import zipfile
import zlib
from pathlib import Path

import pytest

from omna_plugin import body, filecheck, ocr, office, pdf, picture
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

from tests.test_release_1_10 import _pdf_call, home  # noqa: F401 (home = the fixture)

MAIL = "nora.quill" + "@" + "example.com"
KEY = "AKIA" + "Z7QX4MNP2RST6VWY"
mac = pytest.mark.skipif(not pdf.available(), reason="needs macOS PDFKit")


@pytest.fixture
def pipe(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return Pipeline(MaskingSession())


def still_works(pipe):
    assert MAIL not in pipe.mask_text(f"Write to {MAIL} today")[0], "the next message is still masked"
    out, stats = pipe.mask_file(f"Write to {MAIL} today".encode(), "text/plain")
    assert MAIL.encode() not in out and stats.files == 1, "so is the next file"


def page(width: int, height: int, text: str = MAIL) -> bytes:
    draw = f"BT /F1 12 Tf 20 40 Td ({text}) Tj ET"
    return (f"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            f"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 {width} {height}]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj\n"
            f"4 0 obj<</Length {len(draw)}>>stream\n{draw}\nendstream endobj\n"
            f"5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n").encode()


def word_file(text: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", f'<w:document xmlns:w="x"><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:document>')
    return out.getvalue()


def blank_png(width: int, height: int) -> bytes:
    def chunk(name: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
    press, rows = zlib.compressobj(9), b"\x00" * (width // 8 + 1) * 1000
    body_ = b"".join(press.compress(rows) for _ in range(height // 1000)) + press.flush()
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 1, 0, 0, 0, 0)) + chunk(b"IDAT", body_) + chunk(b"IEND", b"")


@pytest.mark.parametrize("name, data, word", [
    ("unknown format", b"\x07\x13binary\x00\x01" * 50, "unknown"),
    ("cut-off word file", word_file(f"Mail {MAIL}")[:150], "zip"),
    ("cut-off pdf", page(600, 800)[:60], "pdf"),
    ("text called a picture", b"\x89PNG\r\n\x1a\n" + b"not a picture", "image"),
    ("old word file", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"x" * 600, "old-office"),
])
def test_a_bad_file_goes_as_it_is_and_is_recorded(pipe, name, data, word):
    out, stats = pipe.mask_file(data, "")
    assert (out, stats.not_masked, stats.files_unread) == (data, word, 1), name
    still_works(pipe)


def test_an_empty_file(pipe):
    assert pipe.mask_file(b"", "text/plain")[0] == b""
    still_works(pipe)


def test_just_under_and_just_over_the_size_limit(pipe, monkeypatch):
    text = f"Write to {MAIL} today. ".encode()
    monkeypatch.setattr(filecheck, "MAX_BYTES", len(text))
    assert MAIL.encode() not in pipe.mask_file(text, "text/plain")[0]
    for data in (text + b" ", word_file(MAIL + " " * 50)):
        out, stats = pipe.mask_file(data, "")
        assert (out, stats.not_masked, stats.files_unread) == (data, "too-large", 1)
    # A typed message has no limit.
    assert MAIL not in pipe.mask_text(text.decode() * 3)[0]


def test_the_limits_are_the_ones_the_owner_decided():
    assert (filecheck.MAX_BYTES, filecheck.MAX_OPENED) == (100 * 1024 * 1024, 200 * 1024 * 1024)
    assert (pdf.MAX_PAGES, pdf.SURE_PAGES, ocr.MAX_BYTES) == (2000, 1000, 100 * 1024 * 1024)


def test_an_office_file_that_opens_too_big(pipe, monkeypatch):
    big = word_file(" " * (201 * 1024 * 1024))
    assert len(big) < 1_000_000
    out, stats = pipe.mask_file(big, "")
    assert (out, stats.not_masked) == (big, "too-large")
    assert body._office_file(big, lambda t: t, lambda t: []) == (big, ["too-large"])      # inside an agent's message
    small = word_file(f"Mail {MAIL}")
    with zipfile.ZipFile(io.BytesIO(small)) as z:
        monkeypatch.setattr(filecheck, "MAX_OPENED", sum(i.file_size for i in z.infolist()))
    assert pipe.mask_file(small, "")[0] != small, "exactly at the limit is still read"
    still_works(pipe)


@mac
def test_a_giant_pdf_page(pipe):
    over, under = page(4000, 3000), page(3300, 3030)
    out, stats = pipe.mask_file(over, "")
    assert (out, stats.not_masked) == (over, "too-large")
    out, stats = pipe.mask_file(under, "")
    assert MAIL not in "".join(pdf.page_texts(out)) and stats.counts == {"EMAIL": 1}
    still_works(pipe)


@mac
async def test_chrome_is_told_that_a_page_is_too_big(home):  # noqa: F811
    answer = await _pdf_call(home, {"content_b64": base64.b64encode(page(4000, 3000)).decode()})
    assert answer.json() == {"available": False, "too_long": False, "big_page": True}


@pytest.mark.skipif(not ocr.available(), reason="needs Apple Vision")
def test_a_tiny_picture_that_opens_into_gigabytes(pipe):
    data = blank_png(30_000, 30_000)
    assert len(data) < 1_000_000
    out, stats = pipe.mask_file(data, "image/png")
    assert (out, stats.not_masked) == (data, "too-large")
    still_works(pipe)


@pytest.mark.parametrize("error, word", [(ZeroDivisionError(), "engine-error"), (MemoryError(), "too-large")])
def test_an_error_inside_omna_lets_the_file_go(pipe, monkeypatch, error, word):
    def broken(*a, **k):
        raise error
    monkeypatch.setattr(picture, "redact", broken)
    data = b"\x89PNG\r\n\x1a\n" + b"x" * 40
    out, stats = pipe.mask_file(data, "")
    assert (out, stats.not_masked, stats.files_unread) == (data, word, 1)


def test_a_file_that_hangs_holds_up_nobody(pipe, monkeypatch):
    monkeypatch.setattr(filecheck, "SECONDS", 0.3)
    stuck = threading.Event()
    monkeypatch.setattr(picture, "redact", lambda *a: stuck.wait(20))      # hangs inside a system library
    data = b"\x89PNG\r\n\x1a\n" + b"x" * 40
    t = time.monotonic()
    out, stats = pipe.mask_file(data, "")
    assert (out, stats.not_masked) == (data, "too-large") and time.monotonic() - t < 3
    stuck.set()
    monkeypatch.undo()


def test_too_slow_stops_the_work_by_itself(pipe, monkeypatch):
    monkeypatch.setattr(filecheck, "SECONDS", 0.2)
    seen: list[str] = []

    def slow(data, mask, same_size=False):
        while True:
            seen.append(mask("nothing private here"))
            time.sleep(0.05)
    monkeypatch.setattr(office, "mask_office", slow)
    data = word_file("nothing")
    assert pipe.mask_file(data, "")[1].not_masked == "too-large"
    time.sleep(0.3)
    n = len(seen)
    time.sleep(0.3)
    assert len(seen) == n < 15, "the thread is gone"


def test_a_secret_already_read_is_never_let_go(pipe, monkeypatch):
    """The constitution's only block: Omna read a secret in the file and then could not finish."""
    def half(data, mask, same_size=False):
        mask(f"key {KEY}")
        raise ZeroDivisionError
    monkeypatch.setattr(office, "mask_office", half)
    with pytest.raises(office.SecretNotHidden):
        pipe.mask_file(word_file("nothing"), "")


@mac
def test_two_files_at_once_right_after_a_start():
    """macOS names are looked up once, at the start (filecheck.load_names). A fresh program, eight at once."""
    code = f"""
import sys, threading
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, {str(Path(__file__).parents[1])!r})
from tests.test_file_limits import MAIL, page
from omna_plugin import ocr, pdf, picture
find = lambda t: [{{"start": t.find(MAIL), "end": t.find(MAIL) + len(MAIL), "entity": "EMAIL"}}] if MAIL in t else []
pages, together = page(300, 200), threading.Barrier(8)
def one(_):
    together.wait()
    return pdf.redact(pages, find)
with ThreadPoolExecutor(8) as pool:
    done = list(pool.map(one, range(8)))
sys.exit(any(d is None or not d[1] for d in done))
"""
    for _ in range(3):
        assert subprocess.run([sys.executable, "-c", code], timeout=60).returncode == 0


def test_a_finished_file_is_not_thrown_away_when_the_last_look_is_late():
    def work():
        filecheck.keep("masked")
        time.sleep(0.1)
        filecheck.step()
    assert filecheck.run(work, 0.05) == ("masked", None, False)


def test_a_late_pdf_still_has_the_size_the_website_was_told(pipe, monkeypatch):
    from omna_plugin import pdf
    raw = b"%PDF-1.4 " + b"x" * 500
    monkeypatch.setattr(filecheck, "SECONDS", 0.05)
    monkeypatch.setattr(pdf, "page_texts", lambda data: [""])
    monkeypatch.setattr(pdf, "redact", lambda *a: (b"%PDF" + b"y" * 296, []))

    def late(*a):
        time.sleep(0.1)
        filecheck.step()
    monkeypatch.setattr(pdf, "not_read", late)
    out, _ = pipe.mask_file_same_size(raw, "application/pdf")
    assert out.startswith(b"%PDFy") and len(out) == len(raw)
