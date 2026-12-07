import pytest

from omna_plugin.engine import MaskingSession


@pytest.mark.parametrize(
    "label,phone",
    [
        ("us_parens", "+1 (212) 555-0199"),
        ("us_dashes", "212-555-0199"),
        ("uk_intl", "+44 20 7946 0958"),
        ("us_ext", "212-555-0142 ext. 404"),
    ],
)
def test_phone_number_formats_are_masked(label: str, phone: str) -> None:
    session = MaskingSession()
    prompt = f"Call {label} support at {phone} before Friday."
    result = session.mask_text(prompt)
    assert "555-0199" not in result.masked and "7946 0958" not in result.masked and "555-0142" not in result.masked, (
        f"{label} phone number was not masked: {result.masked}"
    )
    assert f"Call {label} support at " in result.masked
    assert " before Friday." in result.masked
