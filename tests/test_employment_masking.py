"""Employee IDs and salaries are masked as EMPLOYMENT; ordinary IDs and amounts are not (issue #177).

Every ID, amount and email below is invented.
"""

import json

import omna_pii_mask
import pytest

from omna_plugin.engine import MaskingSession


def test_labelled_employee_id_is_masked() -> None:
    prompt = "Employee ID: EMP-204871 joined the payroll team."
    result = MaskingSession().mask_text(prompt)

    assert "EMP-204871" not in result.masked
    assert "[EMPLOYMENT_" in result.masked
    assert result.masked.startswith("Employee ID: ")
    assert result.masked.endswith(" joined the payroll team.")


@pytest.mark.parametrize(
    "prompt,salary",
    [
        ("Her annual salary is Rs 18,40,000 per year.", "18,40,000"),
        ("Salary: $96,500 a year, reviewed in March.", "96,500"),
    ],
)
def test_salary_is_masked(prompt: str, salary: str) -> None:
    result = MaskingSession().mask_text(prompt)

    assert salary not in result.masked, f"salary in {prompt!r} was not masked"
    assert "[EMPLOYMENT_" in result.masked


@pytest.mark.parametrize(
    "prompt",
    [
        "Release ticket EMP-1 is done.",
        "The build has 18,40,000 lines of logs.",
        "We spent $96,500 on cloud last quarter.",
    ],
)
def test_ordinary_ids_and_amounts_are_left_alone(prompt: str) -> None:
    result = MaskingSession().mask_text(prompt)

    assert result.masked == prompt


def test_employment_off_lets_id_and_salary_through_but_not_email(tmp_path) -> None:
    ruleset = tmp_path / "ruleset.json"
    ruleset.write_text(json.dumps({"allowlist": [], "custom_rules": [], "mask_off": ["EMPLOYMENT"]}))
    text = "Employee ID: EMP-204871, salary Rs 18,40,000, mail alex@example.com"

    masked = omna_pii_mask.mask(text, ruleset=str(ruleset))["masked"]

    assert "EMP-204871" in masked and "18,40,000" in masked
    assert "alex@example.com" not in masked
