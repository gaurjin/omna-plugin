"""Issue #44: email addresses are masked while the message stays readable.

All example addresses are invented, never a real person's email.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_an_email_in_a_sentence_is_masked_and_the_rest_stays_readable(home):
    masked = MaskingSession().mask_text("Contact priya@example.com for help").masked
    assert masked == "Contact [EMAIL_1] for help"
    assert "priya@example.com" not in masked


def test_more_than_one_email_in_the_same_message_is_masked(home):
    masked = MaskingSession().mask_text(
        "Mail priya@example.com and ravi@example.org today"
    ).masked
    assert masked == "Mail [EMAIL_1] and [EMAIL_2] today"
    assert "priya@example.com" not in masked
    assert "ravi@example.org" not in masked


def test_the_same_email_twice_gets_the_same_stand_in(home):
    masked = MaskingSession().mask_text(
        "priya@example.com wrote to priya@example.com"
    ).masked
    assert masked == "[EMAIL_1] wrote to [EMAIL_1]"


def test_a_word_with_an_at_sign_that_is_not_an_email_is_left_alone(home):
    session = MaskingSession()
    assert session.mask_text("Meet me at 5 @ the cafe").masked == "Meet me at 5 @ the cafe"
    assert session.mask_text("user@ is not an email").masked == "user@ is not an email"
    assert session.mask_text("email me at a@b").masked == "email me at a@b"
    assert session.mask_text("Contact me @john about this").masked == "Contact me @john about this"


def test_a_masked_email_can_be_restored(home):
    session = MaskingSession()
    masked = session.mask_text("Contact priya@example.com for help").masked
    assert session.restore_text(masked) == "Contact priya@example.com for help"


@pytest.mark.xfail(
    reason="Omna 1.23 leaves part of the email address unmasked (#99)",
    strict=True,
    raises=AssertionError,
)
@pytest.mark.parametrize(
    "address",
    [
        "lab=team@example.com",
        "student/notes@example.com",
        "first&last@example.com",
        "o'neil@example.com",
    ],
    ids=["equals", "slash", "ampersand", "apostrophe"],
)
def test_email_with_special_character_is_fully_masked(address):
    session = MaskingSession()
    result = session.mask_text(f"Contact {address} for help")
    assert result.masked == "Contact [EMAIL_1] for help"
