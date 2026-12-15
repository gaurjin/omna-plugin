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
