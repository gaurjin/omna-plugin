"""Issue #19: IBAN masking uses the checksum.

Every IBAN below is a standard fake/test value, never a real person's
account number. A checksum-valid IBAN (mod 97 == 1) is masked, while a
checksum-invalid look-alike is not treated as an IBAN.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession

# Standard fake test IBAN (mod 97 == 1) and a checksum-invalid look-alike.
VALID_IBAN = "DE89370400440532013000"
INVALID_IBAN = "DE00370400440532013000"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_checksum_valid_fake_iban_is_masked(home):
    session = MaskingSession()
    result = session.mask_text(f"Transfer to {VALID_IBAN} please.")
    assert VALID_IBAN not in result.masked
    assert result.masked != f"Transfer to {VALID_IBAN} please."


def test_checksum_invalid_lookalike_is_not_masked_as_iban(home):
    session = MaskingSession()
    text = f"Reference {INVALID_IBAN} is not valid."
    result = session.mask_text(text)
    assert INVALID_IBAN in result.masked
    assert result.counts.get("IBAN", 0) == 0
