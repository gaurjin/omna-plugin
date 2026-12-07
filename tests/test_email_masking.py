"""Email addresses are masked, and the rest of the message stays readable.

All addresses are invented (example.com / example.org are reserved for
documentation). No real person's email is used.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def test_an_email_address_in_a_sentence_is_masked(home):
    r = MaskingSession().mask_text("Please email priya@example.com about the invoice.")
    assert "priya@example.com" not in r.masked
    assert "[EMAIL_1]" in r.masked
    assert r.counts == {"EMAIL": 1}


def test_more_than_one_address_in_a_message_is_masked(home):
    r = MaskingSession().mask_text("Contact priya@example.com or rahul.k@example.org today.")
    assert "priya@example.com" not in r.masked
    assert "rahul.k@example.org" not in r.masked
    assert r.counts == {"EMAIL": 2}


def test_different_addresses_get_different_stand_ins(home):
    r = MaskingSession().mask_text("Contact priya@example.com or rahul.k@example.org today.")
    assert "[EMAIL_1]" in r.masked
    assert "[EMAIL_2]" in r.masked


def test_the_message_around_the_address_stays_readable(home):
    r = MaskingSession().mask_text("Please email priya@example.com about the invoice.")
    assert r.masked == "Please email [EMAIL_1] about the invoice."


def test_masked_addresses_are_put_back_for_the_user(home):
    s = MaskingSession()
    text = "Please email priya@example.com about the invoice."
    r = s.mask_text(text)
    assert s.restore_text(r.masked) == text


def test_words_with_an_at_sign_that_are_not_addresses_are_left_alone(home):
    text = "Ping @priya on the team chat, not an address: priya@ or user@@x"
    r = MaskingSession().mask_text(text)
    assert r.masked == text
    assert r.counts == {}
