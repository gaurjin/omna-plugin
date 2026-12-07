"""Issue #17: Aadhaar masking uses the Verhoeff checksum.

All example numbers are invented, never a real person's Aadhaar.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_checksum_valid_fake_aadhaar_is_masked(home):
    session = MaskingSession()
    result = session.mask_text("Applicant Aadhaar 2341 2341 2346 submitted.")
    assert "2341 2341 2346" not in result.masked
    assert "NATIONAL_ID" in result.counts


def test_checksum_invalid_aadhaar_lookalike_is_not_treated_as_aadhaar(home):
    session = MaskingSession()
    result = session.mask_text("Reference id 2341 2341 2347 submitted.")
    assert "NATIONAL_ID" not in result.counts
    assert "2341 2341 2347" in result.masked
