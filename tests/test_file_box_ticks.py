"""Omna for Chrome's box for files: the person unticks a value, it stays readable;
everything else in the same PDF or picture stays hidden. Fake data only."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from omna_plugin import ocr, pdf, receipts

from tests.test_release_1_10 import _pdf_call, home  # noqa: F401 (home = the fixture)

REVIEW = (Path(__file__).parent / "fixtures" / "fake-review.pdf").read_bytes()
B64 = base64.b64encode(REVIEW).decode()
mac = pytest.mark.skipif(not pdf.available(), reason="needs macOS PDFKit")


@mac
async def test_an_unticked_value_stays_readable_and_nothing_else(home):  # noqa: F811
    first = (await _pdf_call(home, {"content_b64": B64})).json()
    found = first["found"]
    assert sum(n for _, _, n, _ in found) == sum(f["n"] for f in first["finds"]), "the box counts what the record counts"
    kind, value, n, _ = next(f for f in found if f[0] == "EMAIL")
    again = (await _pdf_call(home, {"content_b64": B64, "keep": [value]})).json()
    # The page goes back in as a picture, so look at it: only the unticked value can be read.
    seen = " ".join(line["text"] for line in ocr.recognize(pdf.render_page_png(base64.b64decode(again["content_b64"]), 0))["lines"])
    assert value in seen
    for other_kind, other, _, _ in found:
        if other != value:
            assert other not in seen, f"a ticked {other_kind} can be read"
    assert sum(f["n"] for f in again["finds"]) == sum(f["n"] for f in first["finds"]) - n, "only hidden values are counted"
    assert again["found"] == found and receipts.valid_finds(again["finds"])


@mac
@pytest.mark.parametrize("keep", ["a@b.example", [1], {"a": 1}])
async def test_keep_is_a_list_of_words(home, keep):  # noqa: F811
    assert (await _pdf_call(home, {"content_b64": B64, "keep": keep})).status_code == 400


@mac
async def test_a_pdf_with_too_many_pages_says_so(home, monkeypatch):  # noqa: F811
    monkeypatch.setattr(pdf, "SURE_PAGES", 0)
    monkeypatch.setattr("omna_plugin.proxy.PDF_MAX_OUT", 1000)      # the blacked-out copy is too big for Chrome
    assert (await _pdf_call(home, {"content_b64": B64})).json() == {"available": False, "too_long": True, "big_page": False}
    monkeypatch.setattr(pdf, "MAX_PAGES", 0)
    assert (await _pdf_call(home, {"content_b64": B64})).json() == {"available": False, "too_long": True, "big_page": False}
    broken = base64.b64encode(b"%PDF-1.4 nothing here").decode()
    assert (await _pdf_call(home, {"content_b64": broken})).json() == {"available": False, "too_long": False, "big_page": False}


@pytest.mark.skipif(not (pdf.available() and ocr.available()), reason="needs Apple Vision")
def test_a_picture_tells_where_each_word_is():
    lines = [line for line in ocr.recognize(pdf.render_page_png(REVIEW, 0))["lines"] if " " in line["text"]]
    assert lines
    for line in lines:
        assert [line["text"][a:b] for a, b, _, _ in line["words"]] == line["text"].split()
        xs = [x for _, _, x, _ in line["words"]]
        assert xs == sorted(xs) and xs[0] >= line["x"] - 5
        assert line["words"][-1][2] + line["words"][-1][3] <= line["x"] + line["w"] + 5
