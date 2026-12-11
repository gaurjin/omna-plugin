"""Issue #18: PAN and GSTIN masking examples.

Every PAN and GSTIN below is invented for these tests, never a real
person's number. The GSTIN carries a genuine mod-36 checksum digit, so
it is format-valid end to end while still being fake; the engine's
TAX_ID detector checks that digit before masking, which the wrong
check digit case below pins down.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession

# Fake values, invented for these tests.
PAN = "ABCPK1234F"
PAN_OTHER = "CDEFG5678H"
GSTIN_BASE = "22ABCPK1234F1Z"

# GSTIN check digit: mod 36 over the first 14 characters, alternating
# factors 1 and 2, summing quotient and remainder of each product.
_CHECKSUM_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _gstin_check_digit(first14: str) -> str:
    total = 0
    for i, ch in enumerate(first14):
        product = _CHECKSUM_CHARS.index(ch) * (1 if i % 2 == 0 else 2)
        total += product // 36 + product % 36
    return _CHECKSUM_CHARS[(36 - total % 36) % 36]


GSTIN = GSTIN_BASE + _gstin_check_digit(GSTIN_BASE)


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_the_fake_gstin_carries_a_valid_check_digit():
    assert _gstin_check_digit(GSTIN_BASE) == GSTIN[-1]
    assert len(GSTIN) == 15


def test_pan_is_masked(home):
    session = MaskingSession()
    result = session.mask_text(f"My PAN is {PAN} for the invoice.")
    assert PAN not in result.masked
    assert "[GOV_ID_1]" in result.masked
    assert result.counts.get("TAX_ID") == 1


def test_pan_is_masked_without_context_words(home):
    session = MaskingSession()
    result = session.mask_text(PAN)
    assert result.masked == "[GOV_ID_1]"


def test_a_pan_keeps_the_same_token_wherever_it_repeats(home):
    session = MaskingSession()
    result = session.mask_text(f"{PAN} and again {PAN}")
    assert result.masked == "[GOV_ID_1] and again [GOV_ID_1]"


def test_two_pans_get_distinct_tokens(home):
    session = MaskingSession()
    result = session.mask_text(f"PAN {PAN} and {PAN_OTHER} both")
    assert result.masked == "PAN [GOV_ID_1] and [GOV_ID_2] both"
    assert result.counts.get("TAX_ID") == 2


@pytest.mark.parametrize(
    "lookalike",
    [
        "ABC1234FK",      # three letters, not five
        "ABCPQK1234F",    # six letters
        "ABCPK123F",      # three digits, not four
        "ABCPK12345F",    # five digits
        "ABCPK12345",     # digit where the last letter belongs
        "abcpk1234f",     # real PANs are uppercase
        "XABCPK1234FY",   # embedded in a longer word
    ],
)
def test_pan_lookalikes_are_left_alone(home, lookalike):
    session = MaskingSession()
    result = session.mask_text(f"Reference {lookalike} is internal only.")
    assert lookalike in result.masked
    assert "TAX_ID" not in result.counts


def test_gstin_is_masked(home):
    session = MaskingSession()
    result = session.mask_text(f"GSTIN {GSTIN} on the bill.")
    assert GSTIN not in result.masked
    assert "[GOV_ID_1]" in result.masked
    assert result.counts.get("TAX_ID") == 1


def test_gstin_is_masked_without_context_words(home):
    session = MaskingSession()
    result = session.mask_text(GSTIN)
    assert result.masked == "[GOV_ID_1]"


def test_a_gstin_keeps_the_same_token_wherever_it_repeats(home):
    session = MaskingSession()
    result = session.mask_text(f"{GSTIN} then {GSTIN}")
    assert result.masked == "[GOV_ID_1] then [GOV_ID_1]"


def test_a_gstin_with_a_wrong_check_digit_is_left_alone(home):
    session = MaskingSession()
    good = _CHECKSUM_CHARS.index(GSTIN[-1])
    wrong = GSTIN_BASE + _CHECKSUM_CHARS[(good + 1) % 36]
    result = session.mask_text(f"GSTIN {wrong} on the bill.")
    assert wrong in result.masked
    assert "TAX_ID" not in result.counts


@pytest.mark.parametrize(
    "lookalike",
    [
        "22ABCPK1234F0ZF",  # entity code must be 1-9 or A-Z, not 0
        "22ABCPK1234F1AF",  # the mandatory Z missing
        "22ABCPK1234F1ZFF", # sixteen characters, not fifteen
        "22ABCPK1234F1Z",   # check digit missing
        "22abcpk1234f1zf",  # lowercase
        "X22ABCPK1234F1ZFY",  # embedded in a longer word
    ],
)
def test_gstin_lookalikes_are_left_alone(home, lookalike):
    session = MaskingSession()
    result = session.mask_text(f"Reference {lookalike} is internal only.")
    assert lookalike in result.masked
    assert "TAX_ID" not in result.counts


def test_pan_and_gstin_together_are_both_masked(home):
    session = MaskingSession()
    result = session.mask_text(f"Vendor PAN {PAN} and GSTIN {GSTIN} on invoice.")
    assert PAN not in result.masked
    assert GSTIN not in result.masked
    assert result.counts.get("TAX_ID", 0) >= 2
