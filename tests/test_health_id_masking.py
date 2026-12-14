"""ABHA numbers, ABHA addresses and medical record numbers are masked as HEALTH (issue #188).

Every ID, address and email below is invented.
"""

import json

import omna_pii_mask
import pytest

from omna_plugin.engine import MaskingSession


@pytest.mark.parametrize("abha", ["12-3456-7890-1234", "12345678901234"])
def test_abha_number_is_masked(abha: str) -> None:
    prompt = f"ABHA number {abha} for the patient, please file the claim."
    result = MaskingSession().mask_text(prompt)

    assert abha not in result.masked, f"ABHA number {abha!r} was not masked"
    assert "[HEALTH_" in result.masked
    assert result.masked.startswith("ABHA number ")
    assert result.masked.endswith(" for the patient, please file the claim.")


def test_abha_address_is_masked_as_health_not_email() -> None:
    prompt = "ABHA address alexexample@abdm is verified."
    result = MaskingSession().mask_text(prompt)

    assert "alexexample@abdm" not in result.masked
    assert "[HEALTH_" in result.masked
    assert "[EMAIL_" not in result.masked


def test_labelled_medical_record_number_is_masked() -> None:
    prompt = "Patient MRN: 00456712 admitted to ward 3."
    result = MaskingSession().mask_text(prompt)

    assert "00456712" not in result.masked
    assert "[HEALTH_" in result.masked
    assert result.masked.startswith("Patient MRN: ")
    assert result.masked.endswith(" admitted to ward 3.")


@pytest.mark.parametrize(
    "prompt",
    [
        "Order 12-3456-7890-1234 shipped.",
        "Version 12-3456 released.",
        "Ticket MRN-12 closed.",
    ],
)
def test_health_id_lookalikes_are_left_alone(prompt: str) -> None:
    result = MaskingSession().mask_text(prompt)

    assert result.masked == prompt


def test_health_off_lets_abha_through_but_not_email(tmp_path) -> None:
    ruleset = tmp_path / "ruleset.json"
    ruleset.write_text(json.dumps({"allowlist": [], "custom_rules": [], "mask_off": ["HEALTH"]}))
    text = "ABHA number 12-3456-7890-1234, mail alex@example.com"

    masked = omna_pii_mask.mask(text, ruleset=str(ruleset))["masked"]

    assert "12-3456-7890-1234" in masked
    assert "alex@example.com" not in masked
