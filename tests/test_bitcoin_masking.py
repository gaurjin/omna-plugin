import pytest

from omna_plugin.engine import MaskingSession


@pytest.mark.parametrize(
    "label,address",
    [
        ("legacy", "1A2b3C4d5E6f7G8h9JkL1m2N3o4P5q6R7sT"),
        ("bech32", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
    ],
)
def test_bitcoin_addresses_are_masked(label: str, address: str) -> None:
    session = MaskingSession()
    prompt = f"Please send the {label} payment to {address} before Friday."
    result = session.mask_text(prompt)
    assert address not in result.masked, f"{label} Bitcoin address was not masked"
    assert f"Please send the {label} payment to " in result.masked
    assert " before Friday." in result.masked


def test_bitcoin_address_in_a_pasted_transaction_line_is_masked() -> None:
    session = MaskingSession()
    address = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
    prompt = f"tx 9f2c sent 0.01 BTC to {address} with a fee of 200 sat"
    result = session.mask_text(prompt)
    assert address not in result.masked
    assert "tx 9f2c sent 0.01 BTC to " in result.masked
    assert " with a fee of 200 sat" in result.masked


def test_ticket_code_that_looks_like_an_address_is_left_alone() -> None:
    session = MaskingSession()
    prompt = "Please see ticket BTC-1234 for the full details."
    result = session.mask_text(prompt)
    assert result.masked == prompt
