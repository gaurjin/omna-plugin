"""IPv4 addresses are masked correctly (issue 42).

Addresses turn up in logs and error messages pasted into prompts, and they
identify the machine they name, so both public and private ones must become
stand-ins. Numbers that merely look like an address stay untouched, or version
strings and build numbers from the same pasted log would be eaten too.

Every address below is an invented one from a reserved range — TEST-NET-3
(RFC 5737) for the public case, RFC 1918 for the private one — never a real
server's or a person's address.
"""

import pytest

from omna_plugin.engine import MaskingSession


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def test_a_public_ipv4_address_is_masked(home):
    s = MaskingSession()
    r = s.mask_text("the server at 203.0.113.10 stopped answering")
    assert r.masked == "the server at [DIGITAL_1] stopped answering"
    assert r.counts == {"IP_ADDRESS": 1}
    assert s.restore_text(r.masked) == "the server at 203.0.113.10 stopped answering"


def test_a_private_ipv4_address_is_masked(home):
    """A LAN address names the person's own home or office network just as
    much as a public one does, so RFC 1918 addresses are masked too."""
    s = MaskingSession()
    r = s.mask_text("restart the router on 192.168.1.10 after lunch")
    assert r.masked == "restart the router on [DIGITAL_1] after lunch"
    assert r.counts == {"IP_ADDRESS": 1}
    assert s.restore_text(r.masked) == "restart the router on 192.168.1.10 after lunch"


def test_only_the_addresses_are_replaced_and_the_words_stay_in_place(home):
    """With two addresses in one sentence each gets its own stand-in and every
    surrounding word stays readable and in place, so the AI still sees the
    sentence it was asked about."""
    s = MaskingSession()
    r = s.mask_text("copy from 203.0.113.10 to 192.168.1.10 before the demo")
    assert r.masked == "copy from [DIGITAL_1] to [DIGITAL_2] before the demo"
    assert r.counts == {"IP_ADDRESS": 2}
    assert s.restore_text(r.masked) == "copy from 203.0.113.10 to 192.168.1.10 before the demo"


def test_an_octet_above_255_is_not_an_address_and_is_left_alone(home):
    """A dotted quad with an octet above 255 cannot be an IPv4 address, so it
    is left as it is — the same pasted log often carries version numbers and
    build numbers, and an over-eager rule would eat those too."""
    s = MaskingSession()
    r = s.mask_text("the build 999.1.1.1 is broken")
    assert r.masked == "the build 999.1.1.1 is broken"
    assert r.counts == {}
    assert s.mask_text("upgraded to version 1.2.3, no errors").masked == \
        "upgraded to version 1.2.3, no errors"
