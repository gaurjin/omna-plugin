"""Issue #20: `omna log --verify` catches a tampered receipt."""

from __future__ import annotations

import pytest

from omna_plugin import config, receipts
from omna_plugin.cli import main


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_log_verify_catches_a_tampered_receipt(home):
    receipts.append(
        {
            "route": "/v1/messages",
            "upstream": "api.anthropic.com",
            "status": 200,
            "masked": {"EMAIL": 1},
            "secrets": 0,
            "pii": 1,
            "ms": 12,
            "mask_ms": 2,
            "tokens": ["EMAIL_1"],
        }
    )
    receipts.append(
        {
            "route": "/v1/messages",
            "upstream": "api.anthropic.com",
            "status": 200,
            "masked": {"PHONE": 1},
            "secrets": 0,
            "pii": 1,
            "ms": 15,
            "mask_ms": 3,
            "tokens": ["PHONE_1"],
        }
    )
    assert main(["log", "--verify"]) == 0

    log_file = config.receipts_path()
    lines = log_file.read_text(encoding="utf-8").splitlines()
    original = lines[0]
    lines[0] = original[:-2] + ("0" if original[-2] != "0" else "1") + original[-1]
    assert lines[0] != original
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert main(["log", "--verify"]) != 0
