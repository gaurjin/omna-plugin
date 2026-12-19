"""Issue 16 (owner 2026-12-02): Pause must not cut Claude Code off.

Pause stops the proxy. Browsers fall back to going direct (the PAC's DIRECT),
but Claude Code's settings.json still pointed at the stopped proxy, so the
chat could not send until Resume. While protection is off on purpose, Omna's
own values are blanked (an open chat takes a blank as "no proxy"), and put
back when protection comes on again.

Since 2026-12-03 (issue 16, try 2) only `omna stop` blanks them: a menu-bar Pause
keeps Omna running and forwarding as-is (tests/test_pause_keeps_running.py).
"""

from __future__ import annotations

import json

import pytest

import omna_plugin.claude_code as cc
from omna_plugin import config, pause


@pytest.fixture(autouse=True)
def homes(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / "omna"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(cc, "OPEN_CHAT_WAIT_S", 0)
    return tmp_path


def _env():
    return json.loads(cc.settings_file().read_text())["env"]


def test_pause_blanks_the_system_door_and_resume_puts_it_back():
    cc.init(cc.settings_file(), system=True)
    ca = _env()[cc.CA_KEY]
    pause.begin("stop")   
    assert _env()[cc.PROXY_KEY] == ""            # open chats go direct
    assert _env()[cc.CA_KEY] == ca               # an extra trusted certificate is harmless
    assert cc.status(cc.settings_file())["wired"] is True
    assert cc.status(cc.settings_file())["paused"] is True
    pause.end("start")
    assert _env()[cc.PROXY_KEY] == cc._door_url()
    assert cc.status(cc.settings_file())["paused"] is False
    assert not (config.home() / "claude-paused.json").exists()


def test_stop_blanks_the_api_door_too():
    cc.init(cc.settings_file(), system=False)
    url = _env()[cc.ENV_KEY]
    pause.begin("stop")
    assert _env()[cc.ENV_KEY] == ""
    pause.end("start")
    assert _env()[cc.ENV_KEY] == url


def test_a_second_begin_keeps_the_real_value():
    cc.init(cc.settings_file(), system=True)
    pause.begin("stop")   
    pause.begin("stop")                            # already paused: nothing more
    cc.pause_wiring()                              # even called directly: a blank is not ours
    pause.end("start")
    assert _env()[cc.PROXY_KEY] == cc._door_url()


def test_the_persons_own_values_are_never_touched():
    p = cc.settings_file()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"env": {cc.PROXY_KEY: "http://corp-proxy:3128", "FOO": "bar"}}))
    pause.begin("stop")   
    assert _env() == {cc.PROXY_KEY: "http://corp-proxy:3128", "FOO": "bar"}
    pause.end("start")
    assert _env() == {cc.PROXY_KEY: "http://corp-proxy:3128", "FOO": "bar"}


def test_a_change_made_during_the_pause_wins():
    cc.init(cc.settings_file(), system=True)
    pause.begin("stop")   
    data = json.loads(cc.settings_file().read_text())
    data["env"][cc.PROXY_KEY] = "http://corp-proxy:3128"
    cc.settings_file().write_text(json.dumps(data))
    pause.end("start")
    assert _env()[cc.PROXY_KEY] == "http://corp-proxy:3128"


def test_uninstall_during_a_pause_leaves_no_blank_behind():
    cc.settings_file().parent.mkdir(parents=True, exist_ok=True)
    cc.settings_file().write_text(json.dumps({"env": {"FOO": "bar"}}))
    cc.init(cc.settings_file(), system=True)
    pause.begin("stop")   
    cc.uninstall(cc.settings_file())
    assert json.loads(cc.settings_file().read_text()) == {"env": {"FOO": "bar"}}
    assert not (config.home() / "claude-paused.json").exists()
    pause.end("start")                             # nothing to put back
    assert json.loads(cc.settings_file().read_text()) == {"env": {"FOO": "bar"}}


def test_init_during_a_pause_does_not_take_our_blank_for_the_persons_proxy():
    cc.init(cc.settings_file(), system=True)
    pause.begin("stop")   
    cc.init(cc.settings_file(), system=True)
    assert _env()[cc.PROXY_KEY] == cc._door_url()
    assert cc.ENV_KEY not in _env()


def test_a_broken_settings_file_never_blocks_a_pause():
    cc.settings_file().parent.mkdir(parents=True, exist_ok=True)
    cc.settings_file().write_text("{not json")
    assert pause.begin("menubar")["by"] == "menubar"
    assert pause.end("start") is True
    assert cc.settings_file().read_text() == "{not json"


def test_status_line_says_claude_code_goes_direct():
    pause.begin("menubar")
    assert "Claude Code" in pause.status_line()


# Fresh reviewer 2026-12-03.
def test_resume_keeps_the_note_when_the_file_cannot_be_read():
    cc.init(cc.settings_file(), system=True)
    pause.begin("stop")   
    good = cc.settings_file().read_text()
    cc.settings_file().write_text("{half written")
    pause.end("start")                             # unreadable: nothing put back yet...
    cc.settings_file().write_text(good)
    cc.resume_wiring()                             # ...but the next try still can
    assert _env()[cc.PROXY_KEY] == cc._door_url()


def test_a_resume_that_lands_mid_pause_is_not_undone(monkeypatch):
    cc.init(cc.settings_file(), system=True)
    real = cc.pause_wiring

    def late(path=None):                           # the resume wins the race
        pause.end("start")
        return real(path)

    monkeypatch.setattr(cc, "pause_wiring", late)
    pause.begin("stop")   
    assert pause.state() is None
    assert _env()[cc.PROXY_KEY] == cc._door_url()


def test_the_persons_own_local_gateway_is_never_blanked():
    p = cc.settings_file()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"env": {cc.ENV_KEY: "http://127.0.0.1:4000"}}))
    pause.begin("stop")
    assert _env() == {cc.ENV_KEY: "http://127.0.0.1:4000"}


def _hook_starts_omna(monkeypatch) -> list:
    """Run Claude Code's SessionStart hook (`omna ensure`) with Omna down; what it started."""
    from omna_plugin import cli

    started = []
    monkeypatch.setattr(cli.sys, "platform", "linux")            # no Mac app to repair here
    monkeypatch.setattr(cli, "_who_answers", lambda port: "nobody")
    monkeypatch.setattr(cli, "_pair_chrome", lambda **k: None)
    monkeypatch.setattr(cli, "_spawn", lambda *a: started.append("spawn"))
    monkeypatch.setattr(cli, "_wait_healthy", lambda port, s: {"ok": True})
    cli.main(["ensure"])
    return started


def test_after_quit_or_omna_stop_a_new_claude_code_chat_does_not_start_omna_again(monkeypatch):
    """Row 38 (1.18 review): Quit / `omna stop` was undone by the next Claude Code chat."""
    cc.init(cc.settings_file(), system=True)
    pause.begin("stop")                                          # what Quit and `omna stop` write
    assert _hook_starts_omna(monkeypatch) == []
    assert pause.state()["by"] == "stop"                         # still off until the person starts it


def test_a_chat_still_pointed_at_omna_after_a_stop_is_never_left_stranded(monkeypatch):
    """If the stop could not blank Claude Code's settings, the new chat needs Omna: start it."""
    cc.init(cc.settings_file(), system=True)
    pause.begin("stop")
    cc.resume_wiring()                                           # settings point at Omna again
    assert _hook_starts_omna(monkeypatch) == ["spawn"]
