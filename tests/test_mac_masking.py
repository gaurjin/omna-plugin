import pytest

from omna_plugin.engine import MaskingSession


@pytest.mark.parametrize(
    "label,mac",
    [
        ("colon", "AA:BB:CC:11:22:33"),
        ("hyphen", "AA-BB-CC-11-22-33"),
    ],
)
def test_mac_addresses_are_masked(label: str, mac: str) -> None:
    session = MaskingSession()
    prompt = f"The {label} device address is {mac} on the office network."
    result = session.mask_text(prompt)
    assert mac not in result.masked, f"{label} MAC address was not masked"
    assert f"The {label} device address is " in result.masked
    assert " on the office network." in result.masked


def test_timestamp_lookalike_is_left_alone() -> None:
    session = MaskingSession()
    prompt = "The backup finished at 12:34:56 yesterday."
    result = session.mask_text(prompt)
    assert result.masked == prompt
