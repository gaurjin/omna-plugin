"""Indian UAN (EPFO Universal Account Number) is masked as EMPLOYMENT.

The README lists UAN among the Indian IDs fast masking finds. A UAN is twelve
digits and is only treated as one when the message names it, so a bare
twelve-digit number is left alone.

Every UAN here is invented, never a real person's.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession

# Fake values, invented for these tests.
UAN = "100123456789"
UAN_OTHER = "101234567890"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


@pytest.mark.parametrize(
    "prompt",
    [
        f"UAN {UAN} on the payslip.",
        f"UAN: {UAN}",
        f"PF UAN {UAN}",
        f"uan {UAN}",
        f"My UAN is {UAN}, please check the contribution.",
    ],
)
def test_uan_is_masked(home, prompt):
    result = MaskingSession().mask_text(prompt)

    assert UAN not in result.masked
    assert "[EMPLOYMENT_1]" in result.masked
    assert result.counts.get("EMPLOYEE_ID") == 1


def test_a_uan_keeps_the_same_token_wherever_it_repeats(home):
    result = MaskingSession().mask_text(f"UAN {UAN} and again {UAN}.")

    assert result.masked == "UAN [EMPLOYMENT_1] and again [EMPLOYMENT_1]."


def test_two_uans_get_distinct_tokens(home):
    result = MaskingSession().mask_text(f"UAN {UAN} and UAN {UAN_OTHER}.")

    assert result.masked == "UAN [EMPLOYMENT_1] and UAN [EMPLOYMENT_2]."
    assert result.counts.get("EMPLOYEE_ID") == 2


@pytest.mark.parametrize(
    "prompt",
    [
        f"{UAN}",
        f"Reference {UAN} is internal.",
        "Ticket 100123456789 raised.",
        "UAN 10012345678",     # eleven digits
        "UAN 1001234567890",   # thirteen digits
        "UAN ABC123456789",    # a UAN is all digits
    ],
)
def test_uan_lookalikes_are_left_alone(home, prompt):
    result = MaskingSession().mask_text(prompt)

    assert result.masked == prompt
    assert "EMPLOYEE_ID" not in result.counts
