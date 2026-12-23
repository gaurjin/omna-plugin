"""Issue 16 (2026-12-03): a menu-bar Pause keeps Omna running and masks
nothing, so a Claude Code chat that is already open keeps working. It used to
stop the proxy, which cut every open chat off (it keeps its proxy address).
Live check: scripts/live/open_chat_during_pause.py."""

from __future__ import annotations

import httpx
import pytest

from omna_plugin import menubar, pause, receipts
from omna_plugin.cli import main
from tests.test_proxy import EMAIL as API_EMAIL
from tests.test_proxy import env  # noqa: F401 — fixture
from tests.test_system_door import EMAIL, TOK
from tests.test_system_door import door  # noqa: F401 — fixture

SELF = __import__("omna_plugin.config", fromlist=["x"]).self_command()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def cli_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(menubar.subprocess, "run", lambda cmd, **k: calls.append(cmd))
    return calls


def test_only_a_running_menu_bar_pause_switches_masking_off(monkeypatch):
    assert pause.masking_off() is False
    st = pause.begin("menubar")
    assert pause.masking_off() is True
    # Its 15 minutes are over: masking is back even if nobody ended the pause.
    assert pause.masking_off(now=st["until"] + 1) is False
    pause.end("test")
    pause.begin("stop")          # `omna stop` stops Omna; a leftover note never switches masking off
    assert pause.masking_off() is False


def test_pause_from_the_menu_bar_does_not_stop_omna(cli_calls):
    state = {"paused": False}
    menubar._toggle_masking({"ok": True}, state)
    assert cli_calls == [] and state["paused"] is True and pause.masking_off()
    assert menubar.menu_view({"ok": True})["panel"][0] == ("Omna is paused — nothing is hidden", "alert")
    # Clicking again while Omna is running and paused resumes it.
    menubar._toggle_masking({"ok": True}, state)
    assert cli_calls == [SELF + ["start", "-d"]] and state["paused"] is False and not pause.masking_off()


def test_omna_is_kept_running_during_a_pause_but_not_after_a_stop(cli_calls):
    pause.begin("menubar")
    menubar._ensure_daemon({"paused": True})
    assert cli_calls == [SELF + ["ensure"]]
    pause.end("test")
    pause.begin("stop")
    menubar._ensure_daemon({"paused": False})
    assert cli_calls == [SELF + ["ensure"]]          # nothing new: a stop stays stopped


def test_omna_start_ends_a_pause_while_omna_is_running(monkeypatch):
    from omna_plugin import cli

    monkeypatch.setattr(cli, "_who_answers", lambda port: "omna")
    pause.begin("menubar")
    assert main(["start", "-d"]) == 0
    assert pause.state() is None and [r.get("note") for r in receipts.tail(0)][-1] == "protection-resumed"


async def test_the_mac_wide_door_forwards_as_is_while_paused(door):  # noqa: F811
    up, port, ctx, _ = door
    url = f"https://127.0.0.1:{up.port}/backend-api/conversation/stream"
    body = {"messages": [{"content": {"parts": [f"hi, {EMAIL}"]}}]}
    pause.begin("menubar")
    # Issue 17: passed through untouched — the client meets the site's OWN
    # certificate (the fake upstream's), not Omna's, so Omna's is not enough.
    async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{port}", verify=ctx) as c:
        with pytest.raises(httpx.ConnectError):
            await c.post(url, json=body)
    async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{port}", verify=False) as c:
        r = await c.post(url, json=body)
    assert r.status_code == 200 and EMAIL.encode() in up.last_body and TOK.encode() not in up.last_body
    assert receipts.tail(1)[0]["note"] == "protection-paused"   # the Pause itself is written down
    pause.end("test")
    async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{port}", verify=ctx) as c:
        await c.post(url, json=body)
    assert EMAIL.encode() not in up.last_body          # masked again after Resume


@pytest.mark.anyio
async def test_the_api_door_forwards_as_is_while_paused(env):  # noqa: F811
    up, _session, client = env
    pause.begin("menubar")
    r = await client.post("/v1/messages", json={"model": "m", "messages": [{"role": "user", "content": f"mail {API_EMAIL}"}]},
                          headers={"anthropic-version": "2023-06-01"})
    assert r.status_code == 200 and API_EMAIL in up.calls[-1]["raw"]
    # The routing file stays the same: a "go direct" one could be kept by a
    # browser long after Resume (reviewer 2026-12-03). Omna forwards as-is instead.
    assert "PROXY 127.0.0.1:" in (await client.get("/omna/proxy.pac")).text
    assert (await client.get("/omna/health")).json()["paused"] is True
    pause.end("test")
    assert (await client.get("/omna/health")).json()["paused"] is False


def test_omna_stop_during_a_pause_stays_stopped(cli_calls):
    pause.begin("menubar")
    assert pause.begin("stop")["by"] == "stop"     # what `omna stop` does
    assert pause.state()["until"] == 0 and not pause.masking_off()
    menubar._ensure_daemon({"paused": True})
    assert cli_calls == []                            # crash recovery leaves a stop alone
    assert [r.get("note") for r in receipts.tail(0)] == ["protection-paused", "protection-stopped"]


def test_a_pause_leaves_claude_code_settings_alone(monkeypatch):
    from omna_plugin import claude_code

    calls = []
    monkeypatch.setattr(claude_code, "pause_wiring", lambda *a: calls.append("blank"))
    pause.begin("menubar")
    assert calls == []          # Omna keeps running: nothing to route around
    pause.begin("stop")
    assert calls == ["blank"]   # a stop takes Omna away: new chats go direct


def test_a_new_claude_code_chat_ends_a_pause_that_ran_out(monkeypatch):
    from omna_plugin import cli

    monkeypatch.setattr(cli, "_who_answers", lambda port: "omna")
    st = pause.begin("menubar")
    monkeypatch.setattr(pause.time, "time", lambda: st["until"] + 1)
    assert main(["ensure"]) == 0                     # the SessionStart hook
    assert pause.state() is None


@pytest.mark.anyio
async def test_a_message_sent_while_paused_gets_no_record_at_all(env):  # noqa: F811
    """The numbers flowchart (owner 2026-12-08): paused = nothing is checked, so no
    record of the message is written. Only the pause's own start and end lines
    are (reviewer F01: a record said "not a prompt Omna can read")."""
    _up, _session, client = env
    pause.begin("menubar")
    r = await client.post("/v1/messages", json={"model": "m", "messages": [{"role": "user", "content": f"mail {API_EMAIL}"}]},
                          headers={"anthropic-version": "2023-06-01"})
    assert r.status_code == 200
    assert [x.get("note") for x in receipts.tail(0)] == ["protection-paused"]


@pytest.mark.anyio
async def test_one_period_one_set_of_numbers_in_every_view_of_the_report(env):  # noqa: F811
    """Reviewer F02 (2026-12-12): the same report said 'Sent as-is 0' in one place and 1 in another,
    and different detail counts in three places. Real messages through the real door (a paused one
    included), then every view of the report must agree."""
    import csv
    import io
    import json
    import re

    from omna_plugin import report

    _up, _session, client = env
    hdr = {"anthropic-version": "2023-06-01"}
    for text in (f"mail {API_EMAIL}", f"again {API_EMAIL} and call 212 555 0182", "nothing private here at all"):
        await client.post("/v1/messages", json={"model": "m", "messages": [{"role": "user", "content": text}]}, headers=hdr)
    receipts.append({"v": 1, "product": "chrome", "door": "chrome", "kind": "not_read", "route": "not_read", "host": "claude.ai",
                     "upstream": "claude.ai", "status": 200, "finds": [], "note": "file-not-masked:zip"})
    pause.begin("menubar")
    await client.post("/v1/messages", json={"model": "m", "messages": [{"role": "user", "content": f"paused {API_EMAIL}"}]}, headers=hdr)
    pause.end("test")
    receipts.append({"v": 1, "product": "chrome", "door": "chrome", "kind": "sent_as_is", "route": "sent_as_is",
                     "host": "claude.ai", "upstream": "claude.ai", "status": 200, "finds": []})

    d = report.build(days=7)
    p = d["plain"]
    exported = report.export_dict(d)["summary"]
    rows = list(csv.reader(io.StringIO(report.to_csv(d))))
    csv_sent = next(r[1] for r in rows if r and r[0] == "Sent as-is" and r[1].isdigit())
    page = report.render_html(d)
    card = lambda label: int(re.search(rf"{label}</div><div class=\"?k-big[^>]*>(\d+)<", page).group(1))  # noqa: E731
    assert p["sent_as_is"] == sum(t["sent_as_is"] for t in p["tools"]) == sum(u["count"] for u in p["sent_as_is_detail"]) >= 2
    assert p["fields_masked"] == sum(t["fields_masked"] for t in p["tools"]) == sum(k["fields_masked"] for k in p["kinds"])
    assert p["fields_masked"] == p["secrets"] + p["personal_details"]
    assert card("Sent as-is") == p["sent_as_is"] == exported["sent_as_is"] == int(csv_sent)
    assert card("Fields masked") == p["fields_masked"] == exported["fields_masked"]
    assert json.loads(report.to_export_json(d))["summary"]["uploads_protected"] == p["uploads_protected"] == card("Uploads protected")
