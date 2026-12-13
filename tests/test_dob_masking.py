"""Dates of birth are masked; ordinary dates are not (issue #113).

Boundary, as Omna behaves today: a date is masked only when birth context
sits next to it ("Date of birth:", "DOB:"). A date with no birth context is
left alone, even when it is the same calendar date as a masked birth date.
So Omna does NOT mask all dates.

All dates and names below are invented.
"""

import pytest

from omna_plugin.engine import MaskingSession


@pytest.mark.parametrize(
    "label,birth_date",
    [
        ("Date of birth: ", "14 March 1987"),
        ("DOB: ", "1987-03-14"),
    ],
)
def test_labelled_birth_date_is_masked(label: str, birth_date: str) -> None:
    prompt = f"Applicant Alex Example, {label}{birth_date}, wants to renew the policy."
    result = MaskingSession().mask_text(prompt)

    assert birth_date not in result.masked, f"{label!r} date was not masked"
    # The label and the rest of the sentence stay readable for the AI.
    assert f"Applicant Alex Example, {label}" in result.masked
    assert ", wants to renew the policy." in result.masked


@pytest.mark.parametrize(
    "prompt",
    [
        "Meeting on 12 December 2026 in room 4.",
        "Deploy on 2026-12-12 at noon.",
        # Same calendar date as the masked DOB above, but no birth context.
        "The invoice is dated 1987-03-14.",
    ],
)
def test_ordinary_date_is_left_alone(prompt: str) -> None:
    result = MaskingSession().mask_text(prompt)

    assert result.masked == prompt
