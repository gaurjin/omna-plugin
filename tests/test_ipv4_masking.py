"""IPv4 addresses are masked, and look-alike numbers are left alone.

All addresses are invented: 203.0.113.0/24 is the TEST-NET-3 documentation
range, and 192.168.0.0/16 is a private range. No real server is used.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def test_a_public_ipv4_address_is_masked(home):
    r = MaskingSession().mask_text("Server 203.0.113.10 is down.")
    assert "203.0.113.10" not in r.masked
    assert r.counts == {"IP_ADDRESS": 1}


def test_a_private_ipv4_address_is_masked(home):
    r = MaskingSession().mask_text("Host 192.168.1.10 refused the connection.")
    assert "192.168.1.10" not in r.masked
    assert r.counts == {"IP_ADDRESS": 1}


def test_only_the_address_is_replaced(home):
    r = MaskingSession().mask_text("Server 203.0.113.10 is down.")
    assert r.masked.startswith("Server ")
    assert r.masked.endswith(" is down.")


def test_two_addresses_in_one_message_are_both_masked(home):
    r = MaskingSession().mask_text("Copy from 203.0.113.10 to 192.168.1.10 now.")
    assert "203.0.113.10" not in r.masked
    assert "192.168.1.10" not in r.masked
    assert r.counts == {"IP_ADDRESS": 2}


def test_masked_addresses_are_put_back_for_the_user(home):
    s = MaskingSession()
    text = "Server 203.0.113.10 is down."
    r = s.mask_text(text)
    assert s.restore_text(r.masked) == text


@pytest.mark.parametrize(
    "text",
    [
        "Bad address 999.1.1.1 in the config.",  # first octet above 255
        "Bad address 256.256.256.256 in the config.",  # every octet above 255
        "Built with version 10.2.3 today.",  # only three groups
    ],
)
def test_numbers_that_are_not_valid_ipv4_addresses_are_left_alone(home, text):
    r = MaskingSession().mask_text(text)
    assert r.masked == text
    assert r.counts == {}
