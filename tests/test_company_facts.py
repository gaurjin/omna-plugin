"""Open item 85: the fuller facts a computer can send its company, so the team
report shows what the one-person report shows. On since the owner's yes of 2026-12-30.
All names and values below are made up."""

from __future__ import annotations

import json
import time as t

import httpx
import pytest

from omna_plugin import company, receipts, report
from omna_plugin.cli import main

URL, PUBLIC = "https://example.supabase.co", "sb_publishable_test"
JOIN = ["enroll", "--key", "ACME-ABCD-EFGH", "--team", "Sales", "--service", URL, "--service-key", PUBLIC]
H = 495_000             # an hour number (hours since 1970, UTC)


@pytest.fixture
def service(monkeypatch, tmp_path):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / "omna"))
    calls = []

    def post(url, **kw):
        calls.append((url, kw["json"]))
        body = ({"token": "t" * 64, "company_name": "Acme", "team": "Sales", "check_minutes": 5, "rules": None}
                if url.endswith("omna_join") else {"ok": True})
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(company.httpx, "post", post)
    monkeypatch.setattr(company.time, "time", lambda: H * 3600.0)
    main(JOIN)
    return calls


def _record(hour, minute=5, **more):
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "api", "route": "/v1/messages", "host": "api.anthropic.com",
                     "status": 200, "ts": t.strftime("%Y-%m-%dT%H:%M:%S%z", t.localtime(hour * 3600 + minute * 60)),
                     "finds": [], **more})


def _sent(entity, n):
    return [{"entity": entity, "layer": "L1", "n": n}]


def _made_up_day():
    _record(H, sent=_sent("EMAIL", 2), files=1)
    _record(H, 20, door="system", app="Google Chrome", host="chatgpt.com", route="/backend-api/f/conversation",
            sent=_sent("PHONE", 1))
    _record(H, 30, door="system", app="my-secret-project-cli", host="internal.secret.example", route="/secret-path",
            note="file-not-masked:pdf", files_unread=1)
    _record(H + 1, 10, door="control", note="protection-paused")
    _record(H + 1, 25, door="control", note="protection-resumed", off_seconds=900)
    _record(H + 1, 40, sent=_sent("EMAIL", 4))


def _batches(calls):
    return [json.loads(c[1]["p_batch"]) for c in calls if c[0].endswith("omna_counts")]


def test_switched_off_nothing_new_is_sent(service, monkeypatch):
    assert company.MORE_FACTS is True               # on since the owner's yes of 2026-12-30
    monkeypatch.setattr(company, "MORE_FACTS", False)
    _made_up_day()
    assert not company.more_facts()
    assert company.send_counts((H + 3) * 3600 + 600) == 2
    for batch in _batches(service):
        assert set(batch) == {"hour", "seq", "rules_version", "counts", "blocked", "pauses"}


def test_switched_on_the_hours_add_up_to_the_persons_own_report(service, monkeypatch):
    monkeypatch.setattr(company, "MORE_FACTS", True)
    _made_up_day()
    assert company.send_counts((H + 3) * 3600 + 600) == 2
    batches = _batches(service)
    assert all(set(b) == {"hour", "seq", "rules_version", "counts", "blocked", "pauses", "facts"} for b in batches)
    facts = [b["facts"] for b in batches]
    assert all(set(f) == {"messages", "uploads", "off_seconds", "secrets", "as_is", "apps"} for f in facts)

    recs = [r for r in receipts.tail(0) if r.get("door") != "control"]
    own = report.plain(recs, (True, 0))                      # what this person's own report says
    assert sum(f["messages"] for f in facts) == own["messages_checked"] == 4
    assert sum(f["uploads"] for f in facts) == own["uploads_protected"] == 1
    assert sum(sum(f["as_is"].values()) for f in facts) == own["sent_as_is"] == 1
    assert sum(a["fields"] for f in facts for a in f["apps"]) == own["fields_masked"] == 7
    assert sum(sum(b["counts"].values()) for b in batches) == own["fields_masked"]
    assert [f["off_seconds"] for f in facts] == [0, 900]
    assert facts[0]["as_is"] == {"a PDF": 1}
    apps = [a for f in facts for a in f["apps"]]
    assert [(a["messages"], a["by"]) for a in apps if a["tool"] == "ChatGPT in Chrome"] == [(1, "mac")]
    assert sum(a["fields"] for a in apps if a["tool"] == "Claude Code") == 6


def test_switched_on_it_still_holds_no_address_file_or_program_name(service, monkeypatch):
    monkeypatch.setattr(company, "MORE_FACTS", True)
    _made_up_day()
    company.send_counts((H + 3) * 3600 + 600)
    sent = " ".join(c[1]["p_batch"] for c in service if c[0].endswith("omna_counts"))
    for private in ("secret-", "secret.", "internal", "anthropic.com", "chatgpt.com", "/v1/", "http"):
        assert private not in sent, private
    assert "an AI service in an app on this Mac" in sent        # named only by what Omna knows itself


def test_an_hour_that_was_only_off_is_sent_too(service, monkeypatch):
    monkeypatch.setattr(company, "MORE_FACTS", True)
    _record(H, 50, door="control", note="protection-stopped")
    _record(H + 2, 10, door="control", note="protection-resumed", off_seconds=4800)
    company.send_counts((H + 4) * 3600 + 600)
    assert [(b["seq"], b["facts"]["off_seconds"]) for b in _batches(service)] == [(H, 600), (H + 1, 3600), (H + 2, 600)]


def test_the_employees_screen_says_what_is_sent(service, monkeypatch, capsys):
    monkeypatch.setattr(company, "MORE_FACTS", False)
    main(["enroll"])
    before = capsys.readouterr().out
    assert "which AI apps were used" not in before
    monkeypatch.setattr(company, "MORE_FACTS", True)
    main(["enroll"])
    after = " ".join(capsys.readouterr().out.split())
    assert "which AI apps were used" in after and "how long Omna was off" in after


def test_active_pause_crossing_midnight_counts_off_seconds_for_next_day_hour(service, monkeypatch):
    from datetime import datetime
    from omna_plugin import pause

    monkeypatch.setattr(pause, "_mac_wide", lambda step: None)
    monkeypatch.setattr(pause, "_claude_code", lambda step: None)
    local_tz = datetime.now().astimezone().tzinfo
    t_pause = datetime(2026, 12, 28, 23, 55, 0, tzinfo=local_tz)
    t_next = datetime(2026, 12, 29, 0, 45, 0, tzinfo=local_tz)
    h_next = int(t_next.timestamp() // 3600)

    pause.begin("menubar", now=t_pause.timestamp(), seconds=None)
    for f in receipts.files():
        f.unlink(missing_ok=True)
    receipts._HEAD.clear()
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "control", "note": "protection-paused",
                     "ts": t_pause.strftime("%Y-%m-%dT%H:%M:%S%z"), "finds": []})

    got = company.hour_counts(h_next, h_next, 0)
    assert got[h_next]["pauses"] == 0
    assert got[h_next]["facts"]["off_seconds"] == 3600


def test_timed_pause_crossing_midnight_counts_exact_remaining_off_seconds(service, monkeypatch):
    from datetime import datetime, timedelta
    from omna_plugin import pause

    monkeypatch.setattr(pause, "_mac_wide", lambda step: None)
    monkeypatch.setattr(pause, "_claude_code", lambda step: None)
    local_tz = datetime.now().astimezone().tzinfo
    t_pause = datetime(2026, 12, 28, 23, 55, 0, tzinfo=local_tz)
    t_next = datetime(2026, 12, 29, 0, 45, 0, tzinfo=local_tz)
    h_next = int(t_next.timestamp() // 3600)

    pause.begin("menubar", now=t_pause.timestamp(), seconds=3600)
    for f in receipts.files():
        f.unlink(missing_ok=True)
    receipts._HEAD.clear()
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "control", "note": "protection-paused",
                     "ts": t_pause.strftime("%Y-%m-%dT%H:%M:%S%z"), "finds": []})

    got = company.hour_counts(h_next, h_next, 0)
    expected = int((t_pause + timedelta(seconds=3600)).timestamp() - h_next * 3600)
    assert got[h_next]["pauses"] == 0
    assert got[h_next]["facts"]["off_seconds"] == expected


def test_a_pause_until_resumed_keeps_counting_its_time_off_after_three_days(service, monkeypatch):
    """Open item 103: "Until resumed" on Monday morning; an hour on Thursday is still a whole hour off."""
    from datetime import datetime
    from omna_plugin import pause

    monkeypatch.setattr(pause, "_mac_wide", lambda step: None)
    monkeypatch.setattr(pause, "_claude_code", lambda step: None)
    local_tz = datetime.now().astimezone().tzinfo
    t_pause = datetime(2026, 8, 3, 10, 0, 0, tzinfo=local_tz)
    h_later = int(datetime(2026, 8, 6, 15, 0, 0, tzinfo=local_tz).timestamp() // 3600)

    pause.begin("menubar", now=t_pause.timestamp(), seconds=None)
    for f in receipts.files():
        f.unlink(missing_ok=True)
    receipts._HEAD.clear()
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "control", "note": "protection-paused",
                     "ts": t_pause.strftime("%Y-%m-%dT%H:%M:%S%z"), "finds": []})

    got = company.hour_counts(h_later, h_later, 0)
    assert got[h_later]["pauses"] == 0
    assert got[h_later]["facts"]["off_seconds"] == 3600
