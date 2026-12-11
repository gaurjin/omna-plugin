"""Issue #21: `omna report --export` contains counts only."""

from __future__ import annotations

import json

import pytest

from omna_plugin import receipts
from omna_plugin.cli import main


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def test_report_export_contains_counts_only(home, tmp_path):
    receipts.append(
        {
            "route": "/v1/messages",
            "upstream": "api.anthropic.com",
            "status": 200,
            "door": "system",
            "app": "ExampleApp",
            "masked": {"EMAIL": 2, "AWS_KEY": 1},
            "secrets": 1,
            "pii": 2,
            "tokens": ["EMAIL_1", "EMAIL_2", "SECRET_AWS_KEY_1"],
            "session": "s1",
        }
    )
    out_file = tmp_path / "export.json"
    assert main(["report", "--export", str(out_file)]) == 0
    raw = out_file.read_text(encoding="utf-8")
    data = json.loads(raw)
    assert isinstance(data, dict)
    assert "ExampleApp" not in raw
    assert str(home) not in raw
    assert "EMAIL_1" not in raw
    assert "SECRET_AWS_KEY_1" not in raw
