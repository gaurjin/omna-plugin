"""UPI IDs are masked as FINANCIAL, independently of EMAIL (issue #167).

A UPI ID (name@okaxis, 9876500000@ybl) looks like an email address but is a
payment handle. These tests pin down that Omna treats it as FINANCIAL, so
switching EMAIL off can never let a UPI ID through, and the reverse.

Every UPI ID, email and handle below is invented.
"""

import json

import omna_pii_mask
import pytest

from omna_plugin.engine import MaskingSession

HANDLE_UPI = "alexexample@okaxis"
PHONE_UPI = "9876500000@ybl"
EMAIL = "alex@example.com"


@pytest.mark.parametrize(
    "kind,upi",
    [
        ("handle-style", HANDLE_UPI),
        ("phone-number-style", PHONE_UPI),
    ],
)
def test_upi_id_is_masked_as_financial(kind: str, upi: str) -> None:
    prompt = f"Pay the vendor at {upi} before noon."
    result = MaskingSession().mask_text(prompt)

    assert upi not in result.masked, f"{kind} UPI ID was not masked"
    assert "[FINANCIAL_" in result.masked
    assert result.masked.startswith("Pay the vendor at ")
    assert result.masked.endswith(" before noon.")


def test_upi_id_mid_sentence_keeps_the_words_around_it() -> None:
    prompt = f"The refund to {HANDLE_UPI} was sent on Monday, please confirm it arrived."
    result = MaskingSession().mask_text(prompt)

    before, _, after = prompt.partition(HANDLE_UPI)
    assert HANDLE_UPI not in result.masked
    assert result.masked.startswith(before)
    assert result.masked.endswith(after)


def test_upi_id_and_email_get_different_categories() -> None:
    prompt = f"Pay {HANDLE_UPI} or write to {EMAIL} for the invoice."
    result = MaskingSession().mask_text(prompt)

    assert HANDLE_UPI not in result.masked and EMAIL not in result.masked
    assert "[FINANCIAL_" in result.masked
    assert "[EMAIL_" in result.masked


@pytest.mark.parametrize(
    "switched_off,still_masked,let_through",
    [
        ("EMAIL", HANDLE_UPI, EMAIL),
        ("FINANCIAL", EMAIL, HANDLE_UPI),
    ],
)
def test_switching_one_category_off_does_not_expose_the_other(
    tmp_path, switched_off: str, still_masked: str, let_through: str
) -> None:
    ruleset = tmp_path / "ruleset.json"
    ruleset.write_text(json.dumps({"allowlist": [], "custom_rules": [], "mask_off": [switched_off]}))
    text = f"Pay {HANDLE_UPI} or write to {EMAIL} for the invoice."

    masked = omna_pii_mask.mask(text, ruleset=str(ruleset))["masked"]

    assert still_masked not in masked, f"turning {switched_off} off exposed {still_masked}"
    assert let_through in masked, f"{switched_off} was switched off but still masked"


def test_bare_social_handle_is_left_alone() -> None:
    prompt = "Follow @okaxis on the forum for updates."
    result = MaskingSession().mask_text(prompt)

    assert result.masked == prompt
