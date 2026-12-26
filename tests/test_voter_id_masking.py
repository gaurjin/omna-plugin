"""Indian Voter ID (EPIC) numbers are masked as GOV_ID.

The README lists Voter ID among the Indian government IDs fast masking finds.
An EPIC number is three letters followed by seven digits, and the engine only
treats it as one when the message says what it is ("Voter ID", "EPIC", "voter
card"), which is why the bare lookalikes below are left alone.

Every EPIC number here is invented, never a real person's.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession

# Fake values, invented for these tests.
EPIC = "ABC1234567"
EPIC_OTHER = "XYZ7654321"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


@pytest.mark.parametrize(
    "prompt",
    [
        f"Voter ID {EPIC} on the form.",
        f"EPIC No: {EPIC}",
        f"EPIC {EPIC}",
        f"My voter card number is {EPIC}.",
        f"Election card {EPIC}, please update it.",
        f"my voter id is {EPIC}, please update it.",
    ],
)
def test_voter_id_is_masked(home, prompt):
    result = MaskingSession().mask_text(prompt)

    assert EPIC not in result.masked
    assert "[GOV_ID_1]" in result.masked
    assert result.counts.get("NATIONAL_ID") == 1


def test_a_voter_id_keeps_the_same_token_wherever_it_repeats(home):
    result = MaskingSession().mask_text(f"Voter ID {EPIC} and again {EPIC}.")

    assert result.masked == "Voter ID [GOV_ID_1] and again [GOV_ID_1]."


def test_two_voter_ids_get_distinct_tokens(home):
    result = MaskingSession().mask_text(f"Voter ID {EPIC} and voter ID {EPIC_OTHER}.")

    assert result.masked == "Voter ID [GOV_ID_1] and voter ID [GOV_ID_2]."
    assert result.counts.get("NATIONAL_ID") == 2


@pytest.mark.parametrize(
    "prompt",
    [
        "Ticket ABC1234567 is open.",
        "Order ABC1234567 shipped.",
        "Reference ABC1234567 is internal only.",
        "Voter ID ABC123456",    # six digits, not seven
        "Voter ID AB12345678",   # two letters, not three
        "Voter ID ABCD1234567",  # four letters
        "Voter ID ABC12345678",  # eight digits
        "voter id abc1234567",   # a real EPIC is uppercase
    ],
)
def test_voter_id_lookalikes_are_left_alone(home, prompt):
    result = MaskingSession().mask_text(prompt)

    assert result.masked == prompt
    assert "NATIONAL_ID" not in result.counts


@pytest.mark.xfail(
    reason="engine needs the three letters and seven digits together; a spaced or hyphenated EPIC is missed",
    strict=True,
)
@pytest.mark.parametrize("written", ["ABC 1234567", "ABC-1234567"])
def test_a_spaced_or_hyphenated_voter_id_is_masked(home, written):
    result = MaskingSession().mask_text(f"Voter ID {written} on the form.")

    assert written not in result.masked
