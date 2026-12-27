"""An email split over two lines of a picture is blacked out on both; nothing else gets a new box."""

from __future__ import annotations

import io

import pytest

from omna_plugin import ocr, picture
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

AT = "@"


@pytest.fixture
def pipe(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return Pipeline(MaskingSession())


def rows(*texts: str, x: float = 30, width: float = 13) -> list[dict]:
    return [{"text": t, "x": float(x), "y": 30.0 + 42 * i, "w": width * len(t), "h": 30.0} for i, t in enumerate(texts) if t]


def hidden(pipe, lines: list[dict]) -> list[str]:
    boxes, _ = picture.find(lines, pipe._detect)
    return [ln["text"] for ln in lines if (ln["x"], ln["y"], ln["w"], ln["h"]) in boxes]


@pytest.mark.parametrize("first, second", [
    ("Write to ana.lopez.test" + AT, "example-mail.com today"),       # right after the @
    ("Or maria.garcia.test" + AT + "example-", "mail.com for billing"),   # where a browser breaks a line
    ("maria.garcia.test" + AT + "example.", "com"),
    ("maria.garcia.test" + AT + "example", ".com"),
    ("maria.garcia.test" + AT + "exam", "ple-mail.com"),               # the letters ran out of room
    ("ana.lopez.test", AT + "example.com"),
    ("(maria.garcia" + AT + "example-", "mail.com)"),
])
def test_both_lines_of_a_split_email_are_hidden(pipe, first, second):
    lines = rows("Plan: review the launch", first, second, "2026 budget")
    assert hidden(pipe, lines) == [first, second]
    assert picture.find(lines, pipe._detect)[1]["counts"] == {"EMAIL": 1}


def test_an_email_over_three_lines(pipe):
    parts = ["ana.lopez" + AT + "exam", "ple-mail", ".com"]
    assert hidden(pipe, rows("Contact", *parts, "Notes")) == parts


@pytest.mark.parametrize("first, second, already", [
    ("Please reply to me.", "ana.lopez.test" + AT + "example-mail.com", 1),    # a sentence ends above a whole address
    ("Questions? Contact support.", "ana.lopez" + AT + "example.com", 1),
    ("Support", "help.desk" + AT + "example.com", 1),
    ("Thank you.", "Quarterly numbers", 0),
    ("Upgrade to 192.", "168.1.20 later", 0),
    ("Total-", "2024 budget", 0),
    ("Follow us " + AT, "example.com for news", 0),
    ("Follow Jane", AT + "jane.bsky.social", 0),
    ("Follow Jane", AT + "example.com", 0),
    ("I wrote to ana.lopez" + AT + "example.com.", "names and numbers follow", 1),
    ("jane99", AT + "jane.bsky.social", 0),                              # a name and its handle
    ("maria.garcia" + AT + "exam", "bob.smith" + AT + "examp", 0),           # a narrow column cuts both addresses
    ("npm install left-pad", AT + "types/node", 0),
    ("root" + AT + "server1", "Last login: Mon", 0),
    ("ssh deploy" + AT + "host", "example.com is up and running fine", 0),
    ("mail ana" + AT + "localhost.", "It was late", 0),
    ("ana.lopez" + AT + "example.com", "example.org", 1),
])
def test_ordinary_lines_get_no_new_box(pipe, first, second, already):
    lines = rows("Plan: review the launch", first, second, "2026 budget")
    assert len(hidden(pipe, lines)) == already
    assert ocr.split_emails(lines) == []


def test_only_the_line_right_below_in_the_same_column_and_size(pipe):
    first, second = "ana.lopez.test" + AT, "example-mail.com"
    a, b = rows(first, second)
    assert len(ocr.split_emails([a, {**rows("Other column", x=600)[0], "y": 72.0}, b])) == 1     # the reader goes across columns
    for change in ({"x": 600.0}, {"y": 400.0}, {"h": 60.0}):
        assert ocr.split_emails([a, {**b, **change}]) == []


def test_a_word_the_person_never_hides_stays(pipe):
    lines = rows("ana.lopez.test" + AT, "example-mail.com")
    assert picture.find(lines, lambda text: [])[0] == []


@pytest.mark.skipif(not ocr.available(), reason="needs macOS + Apple Vision")
def test_a_real_picture_with_split_emails(pipe):
    from PIL import Image, ImageDraw, ImageFont
    font = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 30)
    im = Image.new("RGB", (520, 480), "white")
    draw = ImageDraw.Draw(im)
    for i, t in enumerate(["Plan line: review the launch", "Write to ana.lopez.test" + AT, "example-mail.com today", "",
                           "Or maria.garcia.test" + AT + "example-", "mail.com for billing", "", "Total-", "2024 budget"]):
        draw.text((30, 30 + i * 42), t, fill="black", font=font)
    buf = io.BytesIO()
    im.save(buf, "PNG")
    out, stats = pipe.mask_file(buf.getvalue(), "image/png")
    after = " | ".join(ln["text"] for ln in ocr.recognize(out)["lines"])
    for gone in ("ana.lopez", "example-mail", "maria.garcia", "mail.com"):
        assert gone not in after, after
    for kept in ("Plan line: review the launch", "Total-", "2024 budget"):
        assert kept in after, after
    assert stats.counts == {"EMAIL": 2}
