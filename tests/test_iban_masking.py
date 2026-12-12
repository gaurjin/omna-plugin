"""Issue #19: IBAN masking validates the MOD-97 checksum.

All IBANs below are synthetic test values, never a real person's or
organization's account number.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession

# Synthetic test values: DE89370400440532013000 is the standard ISO 13616
# example IBAN (MOD-97 == 1); changing the final digit breaks the checksum.
VALID_IBAN = "DE89370400440532013000"
INVALID_IBAN = "DE89370400440532013001"


def _iban_mod97(iban: str) -> int:
    """Compute the ISO 13616 MOD-97 remainder for an IBAN string."""
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric) % 97


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_synthetic_iban_checksums():
    assert _iban_mod97(VALID_IBAN) == 1
    assert _iban_mod97(INVALID_IBAN) != 1


def test_checksum_valid_synthetic_iban_is_masked(home):
    session = MaskingSession()
    result = session.mask_text(f"Transfer to {VALID_IBAN} please.")
    assert VALID_IBAN not in result.masked
    assert "[FINANCIAL_1]" in result.masked
    assert result.counts.get("IBAN") == 1
    assert result.validated == 1


def test_checksum_invalid_iban_lookalike_is_not_treated_as_iban(home):
    session = MaskingSession()
    result = session.mask_text(f"Reference {INVALID_IBAN} please.")
    # The underlying engine may still catch the digit run as an unvalidated
    # BANK_ACCOUNT, so verify specifically that it is not classified as IBAN
    # and is not marked checksum-validated.
    assert "IBAN" not in result.counts
    assert result.validated == 0
