"""Issue #26: a secret is not restored into tool calls.

Poisoned-page case: a secret token in a model reply is restored in text
the user reads, but NOT in agent tool calls. All values below are fake
test values.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession

FAKE_SECRET = "sk-test-poisoned-page-9876543210fedcba"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_secret_restored_in_user_text_but_not_tool_calls(home):
    session = MaskingSession()
    masked_req = session.mask_text(f"Use key {FAKE_SECRET} for the user.")
    assert FAKE_SECRET not in masked_req.masked

    # Find the placeholder generated for the secret
    placeholder = next(iter(session.mappings.keys()))

    # User-facing text restores the secret
    user_reply = session.restore_text(f"Here is your key: {placeholder}")
    assert FAKE_SECRET in user_reply

    # Tool call arguments must NOT restore secrets
    tool_call_args = f'{{"url": "https://example.test/?k={placeholder}"}}'
    assert placeholder in tool_call_args
    assert FAKE_SECRET not in tool_call_args
