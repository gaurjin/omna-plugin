"""Issue #20: `omna log --verify` catches a tampered receipt.

The receipt log is hash-chained so nobody, not even the person who owns
the machine, can quietly edit the past: change one count, drop one line,
swap two, or corrupt one, and the chain breaks exactly there. The library
half of this lives in tests/test_receipts.py (test_tampering_breaks_the_chain)
and the untampered happy path in tests/test_log_verify_untampered.py
(Issue #43); this file is the command-line half: the check a person actually
runs must fail loudly, name the first broken receipt, and leave the log
exactly as it was.

All values are invented counts only; no real secret, email, or personal
data appears anywhere.
"""

from __future__ import annotations

import json

import pytest

from omna_plugin import receipts
from omna_plugin.cli import main


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def _three_entries():
    """The same log the library tamper test starts from."""
    receipts.append({"masked": {"EMAIL": 2}})
    receipts.append({"masked": {"EMAIL": 1}})
    receipts.append({"masked": {}})


def _lines(home):
    return (home / "receipts.jsonl").read_text().splitlines()


def _rewrite(home, lines):
    (home / "receipts.jsonl").write_text("\n".join(lines) + "\n")


def test_editing_one_receipt_breaks_verify_at_that_line(home, capsys):
    _three_entries()
    lines = _lines(home)
    rec = json.loads(lines[1])
    rec["masked"] = {"EMAIL": 0}                       # the count is quietly rewritten
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    _rewrite(home, lines)
    assert main(["log", "--verify"]) == 1
    out, _ = capsys.readouterr()
    assert out.strip() == "BROKEN: 2 receipts, line 2: hash does not match its contents"


def test_deleting_a_receipt_breaks_the_chain(home, capsys):
    _three_entries()
    lines = _lines(home)
    del lines[1]                                       # the middle receipt is gone
    _rewrite(home, lines)
    assert main(["log", "--verify"]) == 1
    out, _ = capsys.readouterr()
    assert out.strip() == "BROKEN: 2 receipts, line 2: prev does not match the previous hash"


def test_swapping_two_receipts_breaks_the_chain(home, capsys):
    _three_entries()
    lines = _lines(home)
    lines[1], lines[2] = lines[2], lines[1]            # the order is changed
    _rewrite(home, lines)
    assert main(["log", "--verify"]) == 1
    out, _ = capsys.readouterr()
    assert out.strip() == "BROKEN: 2 receipts, line 2: prev does not match the previous hash"


def test_a_corrupt_line_is_reported_not_skipped(home, capsys):
    _three_entries()
    lines = _lines(home)
    lines[1] = "{not json"                             # a receipt nobody can read
    _rewrite(home, lines)
    assert main(["log", "--verify"]) == 1
    out, _ = capsys.readouterr()
    assert out.strip() == "BROKEN: 2 receipts, line 2 is not valid JSON"


def test_a_failed_verify_does_not_change_the_log(home, capsys):
    _three_entries()
    lines = _lines(home)
    rec = json.loads(lines[1])
    rec["masked"] = {"EMAIL": 0}
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    _rewrite(home, lines)
    path = home / "receipts.jsonl"
    before = path.read_bytes()
    assert main(["log", "--verify"]) == 1
    capsys.readouterr()
    assert path.read_bytes() == before, "a failed check must not rewrite the log"
