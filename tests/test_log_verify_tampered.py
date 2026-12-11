"""Issue #20: `omna log --verify` catches a tampered receipt."""

from __future__ import annotations

import json

import pytest

from omna_plugin import receipts
from omna_plugin.cli import main


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def test_log_verify_catches_tampered_receipt(home):
    receipts.append({"masked": {"EMAIL": 2}})
    receipts.append({"masked": {"EMAIL": 1}})
    receipts.append({"masked": {}})

    path = home / "receipts.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["masked"] = {"EMAIL": 99}
    lines[1] = json.dumps(entry)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert main(["log", "--verify"]) != 0
    ok, _, _ = receipts.verify()
    assert ok is False
