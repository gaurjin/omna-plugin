"""Issue #16: a broad allowlist pattern must never spare a secret.

All example values are invented, never real secrets or personal data.
"""

from __future__ import annotations

import pytest

from omna_plugin.cli import main
from omna_plugin.engine import MaskingSession


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_broad_allowlist_pattern_never_spares_a_secret(home):
    fake_secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    assert main(["allow", "ghp_.*"]) == 0
    result = MaskingSession().mask_text(f"Token is {fake_secret} here.")
    assert fake_secret not in result.masked


def test_exact_allow_entry_spares_only_that_harmless_value(home):
    allowed_email = "support@example.com"
    other_email = "priya@example.com"
    assert main(["allow", allowed_email]) == 0
    result = MaskingSession().mask_text(
        f"Send to {allowed_email}, not {other_email}."
    )
    assert allowed_email in result.masked
    assert other_email not in result.masked
