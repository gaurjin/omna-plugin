"""Issue #112: passport numbers are masked while non-passport codes stay readable.

Every passport number, booking code, and traveler detail below is invented.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


@pytest.mark.parametrize(
    "prefix,passport_number,suffix",
    [
        ("My passport number is ", "C79460132", " for the flight."),
        ("Please check passport ", "Z90123456", " before boarding."),
    ],
)
def test_passport_number_in_prompt_is_masked(
    prefix: str, passport_number: str, suffix: str
) -> None:
    session = MaskingSession()
    prompt = f"{prefix}{passport_number}{suffix}"
    result = session.mask_text(prompt)

    assert passport_number not in result.masked, "passport number was not masked"
    assert "[GOV_ID_1]" in result.masked
    assert prefix in result.masked
    assert suffix in result.masked


def test_passport_number_in_travel_booking_line_keeps_rest_readable() -> None:
    session = MaskingSession()
    passport_number = "C79460132"
    prefix = "PNR ABC123 | Traveler Alex Example | Flight AI-202 | Passport: "
    suffix = " | Seat 14A"
    booking_line = f"{prefix}{passport_number}{suffix}"

    result = session.mask_text(booking_line)

    assert passport_number not in result.masked
    assert result.masked == f"{prefix}[GOV_ID_1]{suffix}"


@pytest.mark.parametrize(
    "prompt",
    [
        "Flight booking reference ABC123 confirmed for Friday.",
        "Ticket code XYZ789 is linked to order 4501.",
        "Booking PNR KLM456 for seat 14A.",
    ],
)
def test_non_passport_codes_are_left_alone(prompt: str) -> None:
    session = MaskingSession()
    result = session.mask_text(prompt)

    assert result.masked == prompt
