"""A new receipts file each month (owner's yes, 2026-12-22): same folder, each
locked to the one before, nothing moved, changed or deleted."""

import os
import time
from datetime import date

import pytest

from omna_plugin import config, receipts


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setenv("OMNA_REGISTRY_ENCRYPTION", "off")
    return tmp_path


def write(monkeypatch, day, n=1, **more):
    """``n`` receipts written on ``day``, the file's own time included."""
    at = time.mktime(time.strptime(day + " 12:00", "%Y-%m-%d %H:%M"))
    monkeypatch.setattr(receipts, "_month", lambda: day[:7])
    for i in range(n):
        receipts.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(at + i)), "route": f"/{day}/{i}", **more})
        os.utime(receipts.files()[-1], (at + i, at + i))


def names(home):
    return sorted(p.name for p in home.glob("receipts*.jsonl"))


def test_each_month_has_its_file_and_the_old_ones_stay_as_they_are(home, monkeypatch):
    write(monkeypatch, "2026-12-30", 3)
    december = (home / "receipts.jsonl").read_bytes()
    write(monkeypatch, "2027-01-01", 2)
    write(monkeypatch, "2027-02-10", 2)
    assert names(home) == ["receipts-2027-01.jsonl", "receipts-2027-02.jsonl", "receipts.jsonl"]
    assert (home / "receipts.jsonl").read_bytes() == december
    assert receipts.verify() == (True, 7, "chain intact")
    assert [r["route"] for r in receipts.tail(0)] == ["/2026-12-30/0", "/2026-12-30/1", "/2026-12-30/2", "/2027-01-01/0",
                                                      "/2027-01-01/1", "/2027-02-10/0", "/2027-02-10/1"]
    assert [r["route"] for r in receipts.tail(3)] == ["/2027-01-01/1", "/2027-02-10/0", "/2027-02-10/1"]
    assert receipts.count() == 7 and receipts.bad_receipts() == (7, [])


def test_each_file_is_locked_to_the_one_before(home, monkeypatch):
    write(monkeypatch, "2026-12-30", 3)
    write(monkeypatch, "2027-01-01", 2)
    write(monkeypatch, "2027-02-10", 2)
    jan = home / "receipts-2027-01.jsonl"
    whole = jan.read_text()
    jan.write_text(whole.splitlines(True)[0])            # the last receipt of a closed month taken out
    assert not receipts.verify()[0]
    jan.unlink()                                         # a whole month taken out
    assert not receipts.verify()[0]
    jan.write_text(whole)
    assert receipts.verify()[0]


def test_a_period_reads_only_the_files_it_needs(home, monkeypatch):
    write(monkeypatch, "2026-12-30", 3)
    write(monkeypatch, "2027-01-15", 2)
    write(monkeypatch, "2027-02-10", 2)
    opened = []
    real = receipts._iter
    monkeypatch.setattr(receipts, "_iter", lambda p, *a: opened.append(p.name) or real(p, *a))
    assert len(receipts.tail(0, since=date(2027, 2, 10))) == 2
    assert opened == ["receipts-2027-02.jsonl"]
    assert len(receipts.tail(0, since=date(2027, 1, 1), until=date(2027, 1, 31))) == 2


def test_the_clock_set_back_never_writes_into_a_closed_file(home, monkeypatch):
    write(monkeypatch, "2026-12-30")
    write(monkeypatch, "2027-02-10")
    write(monkeypatch, "2027-01-05")
    assert names(home) == ["receipts-2027-02.jsonl", "receipts.jsonl"] and receipts.verify() == (True, 3, "chain intact")


def test_the_live_page_follows_into_the_new_month(home, monkeypatch):
    follower, got, restarts = receipts.Follower(), [], []
    read = lambda: follower.catch_up(lambda r: got.append(r["route"]), lambda: (restarts.append(1), got.clear()))  # noqa: E731
    write(monkeypatch, "2026-12-30", 2)
    read()
    seen = len(restarts)
    before = receipts.stamp()
    write(monkeypatch, "2026-12-31")
    write(monkeypatch, "2027-01-01", 2)
    read()
    assert len(got) == 5 and len(restarts) == seen, "only the new lines are read"
    assert follower.verify() == receipts.verify() == (True, 5, "chain intact") and receipts.stamp() != before
    old = home / "receipts.jsonl"
    old.write_text("".join(old.read_text().splitlines(True)[1:]))
    read()
    assert len(restarts) == seen + 1 and len(got) == 4 and not follower.verify()[0]


def test_a_crash_in_the_last_line_of_a_month(home, monkeypatch):
    """The half line is reported once; the new month still reads on (#171)."""
    write(monkeypatch, "2026-12-30", 2)
    with open(home / "receipts.jsonl", "a") as f:
        f.write('{"half":')
    os.utime(home / "receipts.jsonl", (time.mktime(time.strptime("2026-12-30", "%Y-%m-%d")),) * 2)
    write(monkeypatch, "2027-01-01", 2)
    assert receipts.bad_receipts()[0] == 5 and len(receipts.bad_receipts()[1]) == 1
    f, got = receipts.Follower(), []
    f.catch_up(got.append, lambda: None)
    assert len(got) == 5


def test_two_programs_at_the_turn_of_the_month(home, monkeypatch):
    """One still thinks it is December: both hold the same lock and see the newest file."""
    write(monkeypatch, "2026-12-31")
    write(monkeypatch, "2027-01-01")
    monkeypatch.setattr(receipts, "_month", lambda: "2026-12")
    receipts.append({"route": "/late"})
    assert receipts.verify() == (True, 3, "chain intact") and names(home) == ["receipts-2027-01.jsonl", "receipts.jsonl"]


def test_other_files_in_the_folder_are_not_receipts(home, monkeypatch):
    write(monkeypatch, "2026-12-30")
    (home / "receipts-old copy.jsonl").write_text("x\n")
    (home / "receipts-2027-1.jsonl").write_text("x\n")
    assert receipts.verify() == (True, 1, "chain intact")
    assert config.receipts_path().name == "receipts.jsonl"


def test_two_writers_at_the_last_moment_of_a_month(home, monkeypatch):
    """Another program writes right after this one gave the lock back."""
    write(monkeypatch, "2026-12-31")
    real, other = os.close, []

    def close(fd):
        real(fd)
        if not other:
            other.append(1)
            head = dict(receipts._HEAD)
            receipts._HEAD.clear()
            lock, receipts._LOCK = receipts._LOCK, receipts.threading.Lock()
            receipts.append({"route": "/other"})          # a process of its own: other memory, other thread lock
            receipts._LOCK = lock
            receipts._HEAD.clear(), receipts._HEAD.update(head)
    monkeypatch.setattr(receipts.os, "close", close)
    receipts.append({"route": "/mine"})
    monkeypatch.setattr(receipts.os, "close", real)
    monkeypatch.setattr(receipts, "_month", lambda: "2099-01")
    receipts.append({"route": "/next-month"})
    assert receipts.verify() == (True, 4, "chain intact")
