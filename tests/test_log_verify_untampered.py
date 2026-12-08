"""Issue #43: `log --verify` passes on an untampered log.

The companion to the existing tamper test in tests/test_receipts.py
(`test_tampering_breaks_the_chain`): same setup, same three entries, but
nothing is changed — the check must pass, and running it must not change
the log. A tamper check is only trustworthy if the happy path is tested
too: without this, a bug that makes verification always fail would look
like the tamper test working.

All example values are invented counts only; no real secret, email, or
personal data appears anywhere.
"""

from __future__ import annotations

import pytest

from omna_plugin import receipts
from omna_plugin.cli import main


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def _three_untampered_entries():
    """The same log the tamper test starts from, before it changes a line."""
    receipts.append({"masked": {"EMAIL": 2}})
    receipts.append({"masked": {"EMAIL": 1}})
    receipts.append({"masked": {}})


def test_log_verify_passes_on_an_untampered_log(home, capsys):
    _three_untampered_entries()
    assert main(["log", "--verify"]) == 0
    out, _ = capsys.readouterr()
    assert out.strip() == "OK: 3 receipts, chain intact"
    assert receipts.verify() == (True, 3, "chain intact")


def test_log_verify_does_not_change_the_log(home, capsys):
    _three_untampered_entries()
    path = home / "receipts.jsonl"
    before = path.read_bytes()
    assert main(["log", "--verify"]) == 0
    capsys.readouterr()
    assert path.read_bytes() == before, "running the check must not rewrite the log"
    # The log still verifies afterwards, with the same three entries.
    assert receipts.verify() == (True, 3, "chain intact")
    assert receipts.count() == 3
