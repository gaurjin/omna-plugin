"""Indian vehicle number plates are masked as GOV_ID (issue #181).

Every plate below is invented.
"""

import pytest

from omna_plugin.engine import MaskingSession


@pytest.mark.parametrize(
    "plate",
    [
        "KA 01 AB 1234",
        "TN 09 BX 4567",
        "KA-01-AB-1234",
        "DL3CAB1234",
        "22 BH 1234 AA",  # Bharat (BH) series
    ],
)
def test_vehicle_plate_is_masked(plate: str) -> None:
    prompt = f"The car {plate} was towed from the lot."
    result = MaskingSession().mask_text(prompt)

    assert plate not in result.masked, f"plate {plate!r} was not masked"
    assert "[GOV_ID_" in result.masked
    assert result.masked.startswith("The car ")
    assert result.masked.endswith(" was towed from the lot.")


@pytest.mark.parametrize(
    "prompt",
    [
        "Room KA 01 is on floor 2.",
        "Use model AB1234 for the test.",
        "Build MH12 passed.",
    ],
)
def test_plate_lookalikes_are_left_alone(prompt: str) -> None:
    result = MaskingSession().mask_text(prompt)

    assert result.masked == prompt


@pytest.mark.xfail(
    reason="engine misses a Delhi plate written with spaces; DL3CAB1234 without spaces is masked (#181)",
    strict=True,
)
@pytest.mark.parametrize("plate", ["DL 3C AB 1234", "DL 1C AA 1111"])
def test_spaced_delhi_plate_is_masked(plate: str) -> None:
    result = MaskingSession().mask_text(f"The car {plate} was towed from the lot.")

    assert plate not in result.masked
