"""Issue #15: `omna categories off PHONE` lets a fake phone through, then on masks it again.

All example values are invented, never real secrets or phone numbers.
"""

from __future__ import annotations

import pytest

from omna_plugin.cli import main
from omna_plugin.engine import MaskingSession


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_categories_off_phone_then_on_again_keeps_secrets_masked(home):
    fake_phone = "415-555-0134"
    fake_secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    prompt = f"Call {fake_phone} with token {fake_secret}"

    assert main(["categories", "off", "PHONE"]) == 0
    off_result = MaskingSession().mask_text(prompt).masked
    assert fake_phone in off_result
    assert fake_secret not in off_result

    assert main(["categories", "on", "PHONE"]) == 0
    on_result = MaskingSession().mask_text(prompt).masked
    assert fake_phone not in on_result
    assert fake_secret not in on_result
