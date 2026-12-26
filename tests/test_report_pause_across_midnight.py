"""#212: a pause that crosses the start of the report's period.

Paused 23:55, back on 00:05: Today's report said "masking was never paused",
because the pause line was written yesterday and Today only read today's
lines. The report now pairs each time protection went off with its "back on"
across the whole log, then keeps the part that falls inside the period.
"""

from __future__ import annotations

import json
import os
import time
from contextlib import contextmanager
from datetime import datetime

import pytest

from omna_plugin import pause, receipts, report


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


@contextmanager
def _local_tz(spec: str):
    prev = os.environ.get("TZ")
    os.environ["TZ"] = spec
    time.tzset()
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = prev
        time.tzset()


def _freeze_now(monkeypatch, fixed_now: datetime) -> None:
    real_dt = datetime

    class FrozenDatetime(real_dt):
        @classmethod
        def now(cls, tz=None):
            return fixed_now if tz is None else fixed_now.astimezone(tz)

    monkeypatch.setattr(report, "datetime", FrozenDatetime)


def _control(note: str, ts: str, **extra) -> None:
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "control", "route": "pause",
                     "host": "", "status": 0, "finds": [], "note": note, "ts": ts, **extra})


def _still_off_since(ts: str, by: str) -> None:
    """The note Omna keeps while protection is off (pause.begin writes it)."""
    since = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z").timestamp()
    pause.path().write_text(json.dumps({"since": since, "until": 0, "by": by}))


def _today_at_0010(monkeypatch, days: int = 1) -> dict:
    _freeze_now(monkeypatch, datetime(2026, 12, 18, 0, 10).astimezone())
    return report.build(days)


def test_today_shows_the_part_of_a_pause_that_began_before_midnight(monkeypatch):
    with _local_tz("IST-5:30"):
        _control("protection-paused", "2026-12-17T23:55:00+0530", auto_end_seconds=900)
        _control("protection-resumed", "2026-12-18T00:05:00+0530", off_seconds=600, why="menubar")
        d = _today_at_0010(monkeypatch)
        text, page = report.render_text(d), report.render_html(d)
    assert d["protection_off_times"] == 1
    assert d["protection_off_seconds"] == 5 * 60, "only 00:00 to 00:05 is in today"
    assert d["pauses"] == [{"start": "2026-12-18 00:00", "end": "2026-12-18 00:05", "seconds": 300,
                            "how": "Paused", "began": "2026-12-17 23:55"}]
    assert "never paused" not in text.lower()
    assert "PROTECTION OFF: paused or stopped 1 time, about 5 minutes in total" in " ".join(text.split())
    assert "began 2026-12-17 23:55" in " ".join(text.split())
    assert "Protection was off" in page and "Omna was paused or stopped 1 time, about 5 minutes in total." in page
    assert report.export_dict(d)["protection_was_off"] == d["pauses"]


def test_today_shows_a_pause_from_before_midnight_that_is_still_going_on(monkeypatch):
    with _local_tz("IST-5:30"):
        _control("protection-stopped", "2026-12-17T23:55:00+0530")
        _still_off_since("2026-12-17T23:55:00+0530", by="cli")
        d = _today_at_0010(monkeypatch)
        text, page = report.render_text(d), report.render_html(d)
    assert d["protection_off_times"] == 1
    assert d["protection_off_seconds"] == 10 * 60, "00:00 until the report was made at 00:10"
    assert d["pauses"] == [{"start": "2026-12-18 00:00", "end": None, "seconds": 600,
                            "how": "Stopped", "began": "2026-12-17 23:55"}]
    assert "never paused" not in text.lower()
    assert "not back on in this time, 10 minutes so far" in " ".join(text.split())
    assert "not back on in this period" in page and "10 minutes so far" in page


def test_a_pause_that_ended_before_midnight_is_not_in_today(monkeypatch):
    with _local_tz("IST-5:30"):
        _control("protection-paused", "2026-12-17T23:40:00+0530", auto_end_seconds=900)
        _control("protection-resumed", "2026-12-17T23:50:00+0530", off_seconds=600, why="menubar")
        d = _today_at_0010(monkeypatch)
        text = report.render_text(d)
    assert d["protection_off_times"] == 0 and d["protection_off_seconds"] == 0 and d["pauses"] == []
    assert "Masking was never paused or stopped in this time" in text


def test_a_pause_still_going_on_counts_its_time_so_far(monkeypatch):
    with _local_tz("IST-5:30"):
        _control("protection-paused", "2026-12-18T00:02:00+0530", auto_end_seconds=900)
        _still_off_since("2026-12-18T00:02:00+0530", by="menubar")
        d = _today_at_0010(monkeypatch)
    assert d["protection_off_times"] == 1 and d["protection_off_seconds"] == 8 * 60
    assert d["pauses"] == [{"start": "2026-12-18 00:02", "end": None, "seconds": 480, "how": "Paused"}]


def test_a_longer_period_shows_the_whole_pause(monkeypatch):
    with _local_tz("IST-5:30"):
        _control("protection-paused", "2026-12-17T23:55:00+0530", auto_end_seconds=900)
        _control("protection-resumed", "2026-12-18T00:05:00+0530", off_seconds=600, why="menubar")
        d = _today_at_0010(monkeypatch, days=7)
    assert d["protection_off_times"] == 1 and d["protection_off_seconds"] == 600
    assert d["pauses"] == [{"start": "2026-12-17 23:55", "end": "2026-12-18 00:05", "seconds": 600, "how": "Paused"}]


def test_the_times_and_the_total_come_from_the_same_list(monkeypatch):
    """Before: "zero pauses but 600 seconds off". Two pauses, one crossing
    midnight and one inside today: the count and the total are those of the
    listed rows."""
    with _local_tz("IST-5:30"):
        _control("protection-paused", "2026-12-17T23:55:00+0530", auto_end_seconds=900)
        _control("protection-resumed", "2026-12-18T00:05:00+0530", off_seconds=600, why="menubar")
        _control("protection-stopped", "2026-12-18T00:06:00+0530")
        _control("protection-resumed", "2026-12-18T00:08:00+0530", off_seconds=120, why="start")
        d = _today_at_0010(monkeypatch)
    assert [p["seconds"] for p in d["pauses"]] == [300, 120]
    assert d["protection_off_times"] == len(d["pauses"]) == 2
    assert d["protection_off_seconds"] == sum(p["seconds"] for p in d["pauses"]) == 420


def test_omna_stop_during_a_pause_is_one_time_off(monkeypatch):
    """`omna stop` while paused keeps protection off without a break
    (pause._pause_becomes_stop keeps the pause's start): one row, begun as a
    Pause, not a pause that never ended plus a stop."""
    with _local_tz("IST-5:30"):
        _control("protection-paused", "2026-12-17T23:55:00+0530", auto_end_seconds=900)
        _control("protection-stopped", "2026-12-17T23:58:00+0530")
        _control("protection-resumed", "2026-12-18T00:05:00+0530", off_seconds=600, why="start")
        d = _today_at_0010(monkeypatch, days=7)
    assert d["protection_off_times"] == 1 and d["protection_off_seconds"] == 600
    assert d["pauses"] == [{"start": "2026-12-17 23:55", "end": "2026-12-18 00:05", "seconds": 600, "how": "Paused"}]


def test_an_old_stop_whose_back_on_line_was_never_written_is_not_still_off_today(monkeypatch):
    """No "back on" line and Omna is not off now (the line was skipped, e.g.
    Local Reports were off): it must not show in every later Today report as
    still going on."""
    with _local_tz("IST-5:30"):
        _control("protection-stopped", "2026-12-10T09:00:00+0530")
        today = _today_at_0010(monkeypatch)
        week = report.build(30)
    assert today["pauses"] == [] and today["protection_off_times"] == 0
    assert week["pauses"] == [{"start": "2026-12-10 09:00", "end": None, "seconds": 0, "how": "Stopped"}]
    assert week["protection_off_times"] == 1 and week["protection_off_seconds"] == 0


def test_a_timed_pause_that_already_ended_is_not_still_going_on(monkeypatch):
    """Review 2026-12-20: a 15-minute menu-bar Pause whose note stayed behind
    (the menu bar was quit, no chat ran `omna ensure`) ended at its own end
    time. The report must not say "not back on, still off"."""
    with _local_tz("IST-5:30"):
        _control("protection-paused", "2026-12-17T23:50:00+0530", auto_end_seconds=900)
        since = datetime.strptime("2026-12-17T23:50:00+0530", "%Y-%m-%dT%H:%M:%S%z").timestamp()
        pause.path().write_text(json.dumps({"since": since, "until": since + 900, "by": "menubar"}))
        d = _today_at_0010(monkeypatch)
    assert d["pauses"] == [{"start": "2026-12-18 00:00", "end": "2026-12-18 00:05", "seconds": 300,
                            "how": "Paused", "began": "2026-12-17 23:50"}]
    assert d["protection_off_times"] == 1 and d["protection_off_seconds"] == 300
