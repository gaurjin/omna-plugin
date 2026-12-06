"""Issue 18 (owner 2026-12-05/06): the "private details hidden" and message
counts must say what really happened.

1. Omna for Chrome counted 0 messages when Chrome's traffic did not pass this
   computer's door (a Pause — since issue 17 Chrome goes straight to the AI —
   Chrome not routed on this network, the door off). It now sends a "sent"
   record per message; it counts only when no browser message reached the door
   at that moment, so a send is never counted twice.
2. `omna uninstall` kept a copy of the receipts that could never be opened:
   they are sealed with a Keychain key that uninstall deletes."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from omna_plugin import cli, receipts, proxy
from tests.test_vault import fake_keychain  # noqa: F401 — fixture


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def _ts(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t))


def _chrome_sent(t):
    return {"door": "chrome", "kind": "sent", "route": "sent", "host": "claude.ai", "status": 200, "finds": [], "ts": _ts(t)}


def _door_msg(t, app="Google Chrome"):
    return {"door": "system", "app": app, "host": "claude.ai", "route": "/api/organizations/x/completion",
            "status": 200, "bytes_in": 500, "finds": [], "ts": _ts(t)}


def test_the_curl_command_accepts_a_sent_record():
    assert "sent" in proxy.CHROME_RECORD_KINDS


def test_a_chrome_send_that_never_reached_the_door_counts_once(home, monkeypatch):
    now = time.time()
    monkeypatch.setattr(receipts, "tail", lambda n=20: [_chrome_sent(now - 100), _chrome_sent(now - 50)])
    assert cli.today_counts()[0] == 2


def test_a_chrome_send_the_door_also_saw_is_not_counted_twice(home, monkeypatch):
    now = time.time()
    recs = [_chrome_sent(now - 100), _door_msg(now - 99),          # routed: the door's receipt counts it
            _chrome_sent(now - 10)]                                # paused: only the record says it
    monkeypatch.setattr(receipts, "tail", lambda n=20: recs)
    assert cli.today_counts()[0] == 2


def test_another_apps_message_does_not_hide_a_chrome_send(home, monkeypatch):
    now = time.time()
    recs = [_chrome_sent(now - 100), _door_msg(now - 99, app="claude")]   # Claude Code, not a browser
    monkeypatch.setattr(receipts, "tail", lambda n=20: recs)
    assert cli.today_counts()[0] == 2


def test_the_uninstall_copy_of_sealed_receipts_can_be_read_after_the_key_is_gone(home, monkeypatch, fake_keychain):
    receipts.append({"route": "/v1/messages", "status": 200, "door": "api", "finds": []})
    receipts.append({"route": "/v1/messages", "status": 200, "door": "api", "finds": []})
    assert "enc" in (home / "receipts.jsonl").read_text()           # sealed on disk
    cli._save_receipts_before_uninstall()
    fake_keychain.clear()                                           # uninstall deletes the key
    copies = list(Path.home().glob("omna-receipts-*.jsonl"))
    assert len(copies) == 1
    recs = [json.loads(l) for l in copies[0].read_text().splitlines()]
    assert [r["route"] for r in recs] == ["/v1/messages", "/v1/messages"]
    assert recs[1]["prev"] == recs[0]["hash"] and recs[1]["hash"] == receipts._hash(recs[0]["hash"], recs[1])


def test_a_long_reply_does_not_make_one_send_count_twice(home, monkeypatch):
    # Reviewer 2026-12-06: the door's receipt is written when the reply ENDS.
    now = time.time()
    door = _door_msg(now - 60)
    door["ms"] = 45_000                                      # sent at now-105, answered for 45 s
    monkeypatch.setattr(receipts, "tail", lambda n=20: [_chrome_sent(now - 105), door])
    assert cli.today_counts()[0] == 1


def test_the_report_does_not_count_a_sent_note_as_a_request(home, monkeypatch):
    from omna_plugin import report

    now = time.time()
    monkeypatch.setattr(receipts, "tail", lambda n=20: [_chrome_sent(now - 100), _door_msg(now - 99)])
    r = report.build(1)
    assert r["requests"] == 1, r["requests"]
