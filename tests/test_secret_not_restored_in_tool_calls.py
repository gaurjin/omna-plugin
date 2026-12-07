"""Issue #26: a secret token is restored in user-visible text, not in tool calls."""

from __future__ import annotations

import json
import re

import pytest

from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_secret_restored_in_text_but_not_in_tool_calls(home):
    fake_secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    pipeline = Pipeline(MaskingSession())
    masked_req, stats = pipeline.mask_json(
        {"messages": [{"role": "user", "content": f"Use {fake_secret}"}]}
    )
    match = re.search(r"\[SECRET_[A-Z_]+_\d+\]", json.dumps(masked_req))
    assert match is not None
    token = match.group(0)

    reply = {
        "content": [
            {"type": "text", "text": f"Your token is {token}."},
            {
                "type": "tool_use",
                "id": "tool_1",
                "name": "bash",
                "input": {"command": f"curl -H 'Authorization: {token}' https://example.com"},
            },
        ]
    }
    restored = pipeline.restore_json(reply, minted=stats.tokens)
    assert fake_secret in restored["content"][0]["text"]
    assert fake_secret not in json.dumps(restored["content"][1])
    assert token in restored["content"][1]["input"]["command"]
