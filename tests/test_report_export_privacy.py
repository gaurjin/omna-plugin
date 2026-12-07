"""Issue #21: `omna report --export` contains counts only."""

from __future__ import annotations

import json

import pytest

from omna_plugin import receipts
from omna_plugin.cli import main
from omna_plugin.engine import MaskingSession


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_report_export_contains_counts_only(tmp_path, capsys):
    session = MaskingSession()
    fake_email = "priya@example.com"
    fake_prompt = f"Send /Users/alice/secret.txt from Cursor to {fake_email}"
    result = session.mask_text(fake_prompt)
    receipts.append(
        {
            "route": "/v1/messages",
            "upstream": "api.anthropic.com",
            "status": 200,
            "masked": result.counts,
            "secrets": result.secrets,
            "pii": result.pii,
            "ms": 10,
            "mask_ms": 2,
            "tokens": ["EMAIL_1"],
            "app": "Cursor",
        }
    )

    assert main(["enroll", "--org", "Acme Test", "--dept", "engineering"]) == 0
    out_file = tmp_path / "export.json"
    assert main(["report", "--export", str(out_file)]) == 0

    raw = out_file.read_text(encoding="utf-8")
    payload = json.loads(raw)
    assert payload["format"] == "omna-share-1"
    assert payload["by_kind"] == {"EMAIL": 1}
    assert payload["pii_caught"] == 1

    for forbidden in (fake_email, "secret.txt", "/Users/alice", "Cursor", "Send "):
        assert forbidden not in raw
