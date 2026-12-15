"""Bug 10 (2026-12-15 real-user test): Claude Code's Read tool puts a line
number and a tab in front of every line. A secret wrapped over two lines was
split by those numbers and went out unmasked; the same file sent as a chat
upload was masked."""
import pathlib

import pytest

from omna_plugin.body import mask_body, restore_body
from omna_plugin.engine import MaskingSession

FILE = (pathlib.Path(__file__).parent / "fixtures" / "read_tool_wrapped.txt").read_text()
LINES = FILE.splitlines()
# The two values that leaked: the second half of a wrapped key, a password
# on the line after the sentence that names it.
LEAKED = [LINES[2].strip(), LINES[10].strip()]


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return MaskingSession()


def numbered(text: str, start: int = 1, sep: str = "\t") -> str:
    return "\n".join(f"{n:>6}{sep}{line}" for n, line in enumerate(text.splitlines(), start))


def body(result) -> dict:
    return {"model": "claude-haiku", "messages": [
        {"role": "user", "content": "Read the file"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "/x/notes.txt"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": result}]},
    ]}


def sent(out) -> str:
    c = out["messages"][2]["content"][0]["content"]
    return c if isinstance(c, str) else c[0]["text"]


@pytest.mark.parametrize("sep", ["\t", "→"])
def test_wrapped_secret_in_read_output_is_masked(session, sep):
    out, _, _ = mask_body(session, body(numbered(FILE, sep=sep)))
    text = sent(out)
    for value in LEAKED:
        assert value not in text


def test_line_numbers_are_kept_and_plain_lines_untouched(session):
    result = numbered(FILE, start=40) + "\n\n<system-reminder>\nnote\n</system-reminder>\n"
    out, _, _ = mask_body(session, body([{"type": "text", "text": result}]))
    text = sent(out)
    got = text.split("\n")
    assert len(got) == len(result.split("\n"))
    for n in range(40, 40 + len(LINES)):
        assert got[n - 40].startswith(f"{n:>6}\t")
    assert got[0] == result.split("\n")[0]            # "config notes" as it was
    assert text.endswith("\n\n<system-reminder>\nnote\n</system-reminder>\n")


def test_masked_read_output_restores(session):
    result = numbered(FILE)
    out, _, _ = mask_body(session, body(result))
    back = restore_body(session, {"content": [{"type": "text", "text": sent(out)}]})
    for value in LEAKED:
        assert value in back["content"][0]["text"]


def test_text_that_is_not_read_output_is_left_alone(session):
    # A user's own message with numbers and tabs is not Read output: masked as before.
    msg = "1\tapples\n2\tpears"
    out, _, _ = mask_body(session, {"messages": [{"role": "user", "content": msg}]})
    assert out["messages"][0]["content"] == msg


def test_a_line_after_a_long_value_keeps_its_own_number(session):
    # Fresh review 2026-12-15: a changed line right after a value that spans
    # many lines took the number of the value's second line.
    import base64, random
    rnd = random.Random(7)
    dash = "-" * 5
    body64 = base64.b64encode(bytes(rnd.randrange(256) for _ in range(640))).decode()
    key = "\n".join([dash + "BEGIN RSA PRIV" + "ATE KEY" + dash]
                     + [body64[k:k + 64] for k in range(0, 832, 64)] + [dash + "END RSA PRIV" + "ATE KEY" + dash])
    owner = "owner: " + "jane.roe" + "@" + "example.com"
    text = "\n".join(["header", key, owner, "end"])
    out, _, _ = mask_body(session, body(numbered(text)))
    got = sent(out).split("\n")
    assert len(got) == len(text.split("\n"))
    by_number = {int(line.split("\t", 1)[0]): line.split("\t", 1)[1] for line in got}
    assert by_number[1] == "header" and by_number[18] == "end"
    assert by_number[17].startswith("owner: ") and "jane.roe" not in by_number[17]
    assert "BEGIN" not in sent(out)


def test_putting_numbers_back_is_fast_on_a_big_file():
    # Security review 2026-12-15: a character-by-character comparison took
    # 16.6 s on a 2,000-line file where one stand-in replaced 25 lines.
    import time

    from omna_plugin.body import _read_lines, _renumber

    plain_lines = [f"line {n} of the notes" for n in range(1, 2001)]
    plain_lines[1026] = "owner: " + "jane.roe" + "@" + "example.com"   # file line 1027
    numbered_text = numbered("\n".join(plain_lines))
    prefixes, plain = _read_lines(numbered_text)
    masked_lines = plain_lines[:999] + ["key: [SECRET_PRIVATE_KEY_1]"] + plain_lines[1024:]
    masked_lines[1002] = "owner: [EMAIL_1]"          # file line 1027, masked
    t = time.perf_counter()
    out = _renumber(prefixes, plain, "\n".join(masked_lines)).split("\n")
    assert time.perf_counter() - t < 1.0
    assert len(out) == 2000
    assert out[999].endswith("\tkey: [SECRET_PRIVATE_KEY_1]") and out[999].startswith("  1000\t")
    assert out[1000] == "  1001\t" and out[1023] == "  1024\t"
    assert out[1026] == "  1027\towner: [EMAIL_1]"
    assert out[1999] == "  2000\tline 2000 of the notes"
