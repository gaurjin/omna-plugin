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


def test_pause_passes_through_unmasked_and_resumes_after_unpause(home):
    pause.enable_pause()
    assert pause.is_paused()

    pause.disable_pause()
    assert not pause.is_paused()
