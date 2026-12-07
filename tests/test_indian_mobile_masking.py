from omna_plugin.engine import MaskingSession


def test_indian_mobile_with_and_without_country_code_is_masked() -> None:
    session = MaskingSession()
    for number in ("+91 98765 43210", "9876543210"):
        prompt = f"Reach the demo contact at {number} for details."
        result = session.mask_text(prompt)
        assert number not in result.masked
        assert "Reach the demo contact at " in result.masked
        assert " for details." in result.masked


def test_short_non_mobile_number_is_left_alone() -> None:
    session = MaskingSession()
    short_num = "98765"
    prompt = f"Ticket number {short_num} is open."
    result = session.mask_text(prompt)
    assert short_num in result.masked
