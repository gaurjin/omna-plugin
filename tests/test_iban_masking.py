"""Issue #19: IBAN masking uses the mod-97 checksum.

All example IBANs are fictional test values, never real accounts.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_checksum_valid_fake_iban_is_masked(home):
    session = MaskingSession()
    valid_iban = "DE89370400440532013000"
    result = session.mask_text(f"Send test payout to {valid_iban} today.")
    assert valid_iban not in result.masked
    assert "IBAN" in result.counts


def test_checksum_invalid_iban_lookalike_is_not_treated_as_iban(home):
    session = MaskingSession()
    invalid_iban = "DE89370400440532013001"
    result = session.mask_text(f"Reference code {invalid_iban} today.")
    assert "IBAN" not in result.counts
