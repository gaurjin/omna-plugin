"""Owner 2026-12-15: a gentle reminder, at most once a day, offering the two
switches that stay opt-in: smart masking and the privacy filter."""
from __future__ import annotations

import pytest

from omna_plugin import daemon
from omna_plugin.policy import Policy


@pytest.fixture
def shown(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.delenv("OMNA_NO_NOTIFY", raising=False)
    monkeypatch.setattr(daemon.sys, "platform", "darwin")
    monkeypatch.setenv("OMNA_RAM_GB", "32")
    out = []
    monkeypatch.setattr(daemon, "_notify", out.append)
    return out


def test_it_offers_both_switches_once_a_day(shown):
    daemon.daily_reminder("2026-12-15")
    assert len(shown) == 1
    assert "omna smart on" in shown[0] and "omna privacy-filter on" in shown[0]
    assert "legal, health, HR, clients" in shown[0]
    daemon.daily_reminder("2026-12-15")
    assert len(shown) == 1                       # the same day: nothing more
    daemon.daily_reminder("2026-12-16")
    assert len(shown) == 2                       # the next day: once again


def test_it_names_only_the_switch_that_is_still_off(shown):
    pol = Policy.load(); pol.smart = "on"; pol.save()
    daemon.daily_reminder("2026-12-15")
    assert "omna smart on" not in shown[0] and "omna privacy-filter on" in shown[0]


def test_it_says_nothing_when_both_are_on_or_notices_are_silenced(shown, monkeypatch):
    pol = Policy.load(); pol.smart = "on"; pol.privacy_filter = "on"; pol.save()
    daemon.daily_reminder("2026-12-15")
    assert shown == []
    pol.privacy_filter = "off"; pol.save()
    monkeypatch.setenv("OMNA_NO_NOTIFY", "1")
    daemon.daily_reminder("2026-12-15")
    assert shown == []


def test_a_small_mac_is_never_offered_the_privacy_filter(shown, monkeypatch):
    monkeypatch.setenv("OMNA_RAM_GB", "8")       # it cannot run there (code review)
    daemon.daily_reminder("2026-12-15")
    assert "omna smart on" in shown[0] and "privacy-filter" not in shown[0]
