"""Issue #18: Indian PAN and GSTIN formats are masked.

All example values are invented, never real personal or business identifiers.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_fake_indian_pan_is_masked(home):
    session = MaskingSession()
    pan = "ABCPK1234F"
    result = session.mask_text(f"Vendor PAN {pan} is on file.")
    assert pan not in result.masked
    assert "Vendor PAN " in result.masked
    assert " is on file." in result.masked


def test_fake_indian_gstin_is_masked(home):
    session = MaskingSession()
    gstin = "27ABCPK1234F1Z5"
    result = session.mask_text(f"Invoice GSTIN {gstin} attached.")
    assert gstin not in result.masked
    assert "Invoice GSTIN " in result.masked
    assert " attached." in result.masked
