"""Issue #18: PAN and GSTIN masking examples.

All example values are invented, never a real person's PAN or GSTIN.

The built-in detector already masks a PAN as TAX_ID. It has no GSTIN
rule yet, so the GSTIN cases use a custom ruleset rule - the supported
way to declare an extra pattern - and show the format is masked once
declared, while lookalikes are still left alone.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession
from omna_plugin import ruleset as ruleset_file

# Fake values, invented for these tests.
PAN = "ABCPK1234F"
GSTIN = "22ABCPK1234F1Z5"

GSTIN_PATTERN = r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_pan_is_masked(home):
    session = MaskingSession()
    result = session.mask_text(f"My PAN is {PAN} for the invoice.")
    assert PAN not in result.masked
    assert "TAX_ID" in result.counts


def test_pan_lookalike_is_left_alone(home):
    session = MaskingSession()
    # One digit too many: not a PAN, must not be treated as one.
    result = session.mask_text("Code ABCPK12345F is internal only.")
    assert "TAX_ID" not in result.counts
    assert "ABCPK12345F" in result.masked


def test_gstin_is_masked_with_a_custom_rule(home):
    session = MaskingSession()
    ruleset_file.write({"allowlist": [], "custom_rules": [{"pattern": GSTIN_PATTERN, "label": "GOV_ID"}]})
    session._cache.clear()
    result = session.mask_text(f"GSTIN {GSTIN} on the bill.")
    assert GSTIN not in result.masked


def test_gstin_lookalikes_are_left_alone(home):
    session = MaskingSession()
    ruleset_file.write({"allowlist": [], "custom_rules": [{"pattern": GSTIN_PATTERN, "label": "GOV_ID"}]})
    session._cache.clear()
    # Too long, and the mandatory Z missing: neither is a GSTIN.
    result = session.mask_text("References 22ABCPK1234F1Z599 and 22ABCPK1234F1A5 are internal.")
    assert "22ABCPK1234F1Z599" in result.masked
    assert "22ABCPK1234F1A5" in result.masked
