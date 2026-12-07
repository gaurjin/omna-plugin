from omna_plugin.engine import MaskingSession


def test_valid_luhn_card_with_and_without_spaces_is_masked() -> None:
    session = MaskingSession()
    for card in ("4111 1111 1111 1111", "4111111111111111"):
        prompt = f"Charge test card {card} for the sandbox order."
        result = session.mask_text(prompt)
        assert card not in result.masked
        assert "Charge test card " in result.masked
        assert " for the sandbox order." in result.masked


def test_short_non_card_number_is_left_alone() -> None:
    session = MaskingSession()
    short_num = "4111 1111"
    prompt = f"Reference number {short_num} is not a card."
    result = session.mask_text(prompt)
    assert short_num in result.masked
