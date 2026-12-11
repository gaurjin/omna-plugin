"""Issue #20: `log --verify` fails on a tampered receipt.

The CLI failure path to go with the happy path in
tests/test_log_verify_untampered.py (issue #43): same setup, same three
entries, but the second receipt is edited after it was written. Its
stored hash no longer matches its contents, so the check must fail,
name the broken line, and exit non-zero — and running the check must
not rewrite the log.

All example values are invented counts only; no real secret, email, or
personal data appears anywhere.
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
    """The same log the untampered test starts from, before it is changed."""
    receipts.append({"masked": {"EMAIL": 2}})
    receipts.append({"masked": {"EMAIL": 1}})
    receipts.append({"masked": {}})


def _edit_second_receipt(path):
    """Change one receipt in place, the way a tampered log would look."""
    lines = path.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["masked"] = {"EMAIL": 0}
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")


def test_log_verify_fails_on_a_tampered_receipt(home, capsys):
    _three_entries()
    _edit_second_receipt(home / "receipts.jsonl")
    assert main(["log", "--verify"]) == 1
    out, _ = capsys.readouterr()
    assert out.strip() == "BROKEN: 2 receipts, line 2: hash does not match its contents"
    assert receipts.verify() == (False, 2, "line 2: hash does not match its contents")


def test_log_verify_does_not_change_a_tampered_log(home, capsys):
    _three_entries()
    path = home / "receipts.jsonl"
    _edit_second_receipt(path)
    before = path.read_bytes()
    assert main(["log", "--verify"]) == 1
    capsys.readouterr()
    assert path.read_bytes() == before, "running the check must not rewrite the log"
    # The log still fails afterwards, on the same line, with all three entries.
    assert receipts.verify() == (False, 2, "line 2: hash does not match its contents")
    assert receipts.count() == 3
