"""Open item 77: Omna reconnects a browser that was open before Omna went on. Where that
fails, every screen names the browser, with one button."""
import json
import os
import signal
import subprocess
import sys
from importlib.resources import files

import pytest

from omna_plugin import cli, config, menubar, menupanel, pause
from omna_plugin.mac import browsers, netproxy

ON = {"ok": True, "plugin": "1.24", "doors": {"system": True, "api": True}, "door_ready": True}
REAL_PROGRAM, REAL_PIDS = browsers._program, getattr(browsers, "_pids", None)
HELPER = "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
SAID = "Safari was open while Omna was off. Messages there may not be hidden."


@pytest.fixture(autouse=True)
def mac(tmp_path, monkeypatch):
    """``mac``: pid -> (program, the app it works for)."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setattr(pause, "_mac_wide", lambda step: None)
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(config, "plugin_version", lambda: "1.24")
    programs = {10: (HELPER, "Safari"), 11: (HELPER, "omna-menubar"), 12: (HELPER, "Mail"), 13: ("/usr/bin/ssh", "Safari")}

    monkeypatch.setattr(browsers, "_pids", lambda: list(programs))
    monkeypatch.setattr(browsers, "_program", lambda pid: programs.get(pid, ("", ""))[0])
    monkeypatch.setattr(browsers, "_owner", lambda pid: programs[pid][1])
    return programs


def _panel(h=ON):
    return menupanel.state(h is not None, login=lambda: False, health=h, around=browsers.around())["around"]


def test_only_a_browser_that_was_open_is_named(mac):
    assert browsers.around() == []                 # nothing noted yet
    browsers.note()
    assert browsers.around() == ["Safari"]
    mac[14] = (HELPER, "DuckDuckGo")               # opened after Omna went on
    assert browsers.around() == ["Safari"]


def test_every_screen_says_it_with_one_button(mac, monkeypatch, capsys):
    browsers.note()
    assert _panel() == {"text": SAID, "button": "Reconnect Safari"}
    view = menubar.menu_view(ON, (0, 0))
    assert (SAID, "alert") in view["panel"]
    assert ("item", "Reconnect Safari", "reconnect", None) in menubar.menu_rows(view)
    monkeypatch.setattr(cli, "_health", lambda port, **kw: ON)
    for more in ([], ["--details"]):
        capsys.readouterr()
        cli.main(["status", *more])
        out = capsys.readouterr().out
        assert "Messages there may not be hidden." in " ".join(out.split()) and "Reconnect Safari" in out
        assert max(len(x) for x in out.splitlines() if "Safari" in x) <= 80
    page = (files("omna_plugin") / "assets/menubar/panel.html").read_text()
    assert 'send("reconnect")' in page and "s.around.text" in page


def test_not_while_omna_is_off_or_paused(mac):
    browsers.note()
    assert _panel(None) is None
    pause.begin("menubar", seconds=900)
    assert _panel() is None and "around" not in {k for k, v in menubar.menu_view(ON, (0, 0)).items() if v}


def test_the_button_ends_only_the_old_helper_and_the_line_goes(mac, monkeypatch):
    mac[14] = (HELPER, "DuckDuckGo")
    browsers.note()
    assert browsers.said(browsers.around()) == "DuckDuckGo and Safari were open while Omna was off. Messages there may not be hidden."
    ended = []

    def kill(pid, sig):
        assert sig == signal.SIGKILL
        ended.append(pid)
        del mac[pid]
    monkeypatch.setattr(browsers.os, "kill", kill)
    assert browsers.reconnect() == ["DuckDuckGo", "Safari"]
    assert sorted(ended) == [10, 14]
    mac[20] = (HELPER, "Safari")                   # macOS starts a fresh one
    assert browsers.around() == [] and _panel() is None
    assert not (config.home() / "around.json").exists()      # nothing left to look at


@pytest.mark.parametrize("other", [("/usr/bin/vim", "Terminal"), (HELPER, "Mail")])
def test_a_number_that_now_belongs_to_another_program_is_never_ended(mac, monkeypatch, other):
    browsers.note()
    mac[10] = other
    monkeypatch.setattr(browsers.os, "kill", lambda *a: pytest.fail("ended a stranger"))
    assert browsers.reconnect() == [] and browsers.around() == []


@pytest.mark.parametrize("bad", ["", "[]", "{", '{"Safari": 3}', '{"Safari": ["x"]}'])
def test_a_damaged_note_is_no_problem(mac, bad):
    (config.home() / "around.json").write_text(bad)
    assert browsers.around() == []


@pytest.mark.parametrize("how", ["start", "resume"])
@pytest.mark.parametrize("allowed", [True, False])
def test_an_open_browser_is_reconnected_each_time_the_mac_wide_setting_goes_on(mac, monkeypatch, how, allowed):
    def kill(pid, sig):
        assert net["Wi-Fi"][1], "reconnected before the setting was on"
        if not allowed:
            raise PermissionError
        del mac[pid]
    monkeypatch.setattr(browsers.os, "kill", kill)
    pac = "http://127.0.0.1:7788" + netproxy.OMNA_PAC_PATH
    net = {"Wi-Fi": [pac, True]}
    monkeypatch.setattr(netproxy, "list_services", lambda **kw: list(net))
    monkeypatch.setattr(netproxy, "current_pac", lambda s: tuple(net[s]))

    def switch(s, state):
        net[s][1] = state == "on"
        return True
    monkeypatch.setattr(netproxy, "_set_state", switch)
    if how == "start":
        netproxy.call_apps_back(pac, sleep=lambda s: None)
    else:
        netproxy.step_aside()
        assert 10 in mac                           # a Pause itself reconnects nothing
        netproxy.come_back()
    assert (10 in mac, browsers.around()) == ((False, []) if allowed else (True, ["Safari"]))
    assert {11, 12, 13} <= set(mac)                # nobody else's


def test_a_failed_look_keeps_the_line_and_ends_nothing(mac, monkeypatch):
    browsers.note()
    monkeypatch.setattr(browsers, "_program", lambda pid: None)
    monkeypatch.setattr(browsers.os, "kill", lambda *a: pytest.fail("ended without looking"))
    assert browsers.around() == ["Safari"] and browsers.reconnect() == []


@pytest.mark.parametrize("apps, n", [({"Safari": [10]}, "1 thing is"), ({"Safari": [10], "DuckDuckGo": [20]}, "2 things are")])
def test_no_screen_calls_the_mac_protected_while_a_browser_goes_around(monkeypatch, capsys, apps, n):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(cli, "_mac_apps_route", lambda: ("Wi-Fi", True))
    monkeypatch.setattr(cli, "_health", lambda port, **k: ON | {"doors": {"api": True, "system": True}})
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": True, "hook": True, "file": "x"})
    monkeypatch.setattr(cli.claude_code, "unprotected_sessions", lambda **k: [])
    monkeypatch.setattr(cli.shutil, "which", lambda n: None)
    monkeypatch.setattr(cli.continue_dev, "detected", lambda: False)
    monkeypatch.setattr(browsers, "around", lambda: sorted(apps))
    cli.main(["status"])
    out = capsys.readouterr().out
    assert "whole Mac is protected" not in out and f"Omna is on, but {n} not protected." in out, out
    flat = " ".join(out.split())
    assert all(f"{a} Open since before Omna went on. Messages there may not be hidden." in flat for a in apps), out
    assert f'then "{browsers.button(sorted(apps))}"' in flat and flat.count("may not be hidden") == len(apps)
    assert menupanel.state(True, login=lambda: False, health=ON, around=sorted(apps))["status"] == ["warn", "Partly protected"]


def test_a_look_starts_no_program(mac, monkeypatch):
    """The menu looks every 10 seconds, also when nobody uses the Mac."""
    browsers.note()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("started a program"))
    assert browsers.around() == ["Safari"]
    browsers.note()                                # nor does the look when Omna goes on: a slow `ps` hid a browser


@pytest.mark.skipif(sys.platform != "darwin", reason="asks macOS")
def test_macos_names_a_program_and_says_when_it_is_gone():
    assert REAL_PROGRAM(os.getpid()).startswith("/") and {1, os.getpid()} <= set(REAL_PIDS())
    p = subprocess.Popen(["/usr/bin/true"])
    p.wait()
    assert REAL_PROGRAM(p.pid) == ""


def test_a_browser_opened_after_omna_went_on_is_left_alone(mac, monkeypatch):
    monkeypatch.setattr(netproxy, "_aside_path", lambda: config.home() / "none")
    monkeypatch.setattr(browsers.os, "kill", lambda *a: pytest.fail("cut a browser that was fine"))
    assert netproxy.come_back() == []              # asked every 5 seconds; nothing was switched


def test_a_note_that_cannot_be_saved_stops_nothing(mac, monkeypatch):
    def full(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(browsers.Path, "write_text", full)
    monkeypatch.setattr(browsers.os, "kill", lambda pid, sig: mac.pop(pid))
    browsers.bring_back()
    assert 10 not in mac


def test_it_waits_until_the_old_helper_is_gone(mac, monkeypatch):
    """`omna init` looks right after: a helper still on its way out is no reason to say "Quit Safari"."""
    naps = []
    monkeypatch.setattr(browsers.os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(browsers.time, "sleep", lambda s: naps.append(s) or (len(naps) == 3 and mac.pop(10)))
    browsers.bring_back()
    assert browsers.around() == [] and len(naps) == 3
    naps.append(0)                                 # one that never goes: not for ever
    mac[10] = (HELPER, "Safari")
    browsers.bring_back()
    assert browsers.around() == ["Safari"] and len(naps) < 60


@pytest.mark.parametrize("allowed", [True, False])
def test_init_reconnects_and_asks_only_when_that_failed(mac, monkeypatch, capsys, allowed):
    def kill(pid, sig):
        if not allowed:
            raise PermissionError
        del mac[pid]
    monkeypatch.setattr(browsers.os, "kill", kill)
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: {"sudo_rc": 0})
    monkeypatch.setattr(cli, "_system_door_on", lambda: None)
    assert cli.main(["init"]) == 0
    out = capsys.readouterr().out
    assert (10 in mac, "Quit Safari and reopen it." in out) == (not allowed, not allowed) and "Quit Chrome and reopen it." in out


def test_a_failed_password_step_reconnects_nothing(mac, monkeypatch):
    monkeypatch.setattr(browsers.os, "kill", lambda *a: pytest.fail("the setting is not on"))
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: {"sudo_rc": 1})
    monkeypatch.setattr(cli, "_system_door_on", lambda: None)
    monkeypatch.setattr(cli, "_mac_apps_route", lambda: None)
    assert cli.main(["init"]) == 1
