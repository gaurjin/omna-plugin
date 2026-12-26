"""Issue 17 (owner 2026-12-06): "Pause must mean NO traffic goes through Omna
at all — exactly like uninstalled". A Pause switches the Mac-wide auto-proxy
OFF on every service that points at Omna and the end of the Pause switches it
back ON. Live check (installed build): omna-workspace scripts, issue 17 bench."""

from __future__ import annotations

import asyncio
import subprocess
import types

import pytest

from omna_plugin import daemon, pause
from omna_plugin.mac import netproxy

PAC = "http://127.0.0.1:7788/omna/proxy.pac"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


REAL_MAC_WIDE = pause._mac_wide


@pytest.fixture
def mac(monkeypatch):
    """A fake Mac: services -> [url, on]; records every networksetup call."""
    net = {"Wi-Fi": [PAC, True], "iPhone USB": [PAC, True], "Ethernet": ["http://corp/proxy.pac", True],
           "Thunderbolt Bridge": ["", False]}
    calls = []

    def run(cmd, **k):
        calls.append(cmd)
        out = ""
        if cmd[1] == "-listallnetworkservices":
            out = "An asterisk (*) denotes that a network service is disabled.\n" + "\n".join(net) + "\n"
        elif cmd[1] == "-getautoproxyurl":
            url, on = net[cmd[2]]
            out = f"URL: {url}\nEnabled: {'Yes' if on else 'No'}\n"
        elif cmd[1] == "-setautoproxystate":
            net[cmd[2]][1] = cmd[3] == "on"
        return types.SimpleNamespace(returncode=0, stdout=out, stderr="")

    monkeypatch.setattr(netproxy, "subprocess", types.SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError))
    monkeypatch.setattr(pause.sys, "platform", "darwin")
    monkeypatch.setattr(pause, "_mac_wide", REAL_MAC_WIDE)   # conftest switches it off for every other test
    return types.SimpleNamespace(net=net, calls=calls)


def test_pause_takes_omna_out_of_the_mac_wide_setting_and_resume_puts_it_back(mac):
    pause.begin("menubar")
    assert mac.net["Wi-Fi"] == [PAC, False] and mac.net["iPhone USB"] == [PAC, False]
    # Only Omna's own setting is touched; the URL is never changed.
    assert mac.net["Ethernet"] == ["http://corp/proxy.pac", True]
    assert not any(c[1] == "-setautoproxyurl" for c in mac.calls)
    pause.end("test")
    assert mac.net["Wi-Fi"] == [PAC, True] and mac.net["iPhone USB"] == [PAC, True]
    assert mac.net["Thunderbolt Bridge"] == ["", False]
    assert netproxy.stepped_aside() == []


def test_omna_stop_leaves_the_mac_wide_setting_alone(mac):
    # A stop keeps the routing file's "; DIRECT" fallback (a Pause is the only off switch here).
    pause.begin("stop")
    assert mac.net["Wi-Fi"] == [PAC, True]


def test_a_pause_nobody_ended_comes_back_by_itself(mac, monkeypatch):
    st = pause.begin("menubar")
    assert mac.net["Wi-Fi"][1] is False
    pause.keep_mac_wide_in_step()                  # still paused: stays out of the way
    assert mac.net["Wi-Fi"][1] is False
    monkeypatch.setattr(pause.time, "time", lambda: st["until"] + 1)
    pause.keep_mac_wide_in_step()                  # 15 minutes over, no menu bar
    assert mac.net["Wi-Fi"] == [PAC, True] and pause.state() is None


def test_a_leftover_from_a_crashed_pause_is_switched_back_on(mac):
    pause.begin("menubar")
    pause.path().unlink()                          # the note is gone, the setting is still off
    pause.keep_mac_wide_in_step()
    assert mac.net["Wi-Fi"] == [PAC, True] and mac.net["iPhone USB"] == [PAC, True]


def test_resume_never_overrides_a_setting_the_person_changed(mac):
    pause.begin("menubar")
    mac.net["Wi-Fi"] = ["http://corp/proxy.pac", False]
    pause.end("test")
    assert mac.net["Wi-Fi"] == ["http://corp/proxy.pac", False]
    assert mac.net["iPhone USB"] == [PAC, True]


def test_daemon_watch_runs_until_stopped(monkeypatch):
    seen = []
    monkeypatch.setattr(pause, "keep_mac_wide_in_step", lambda: seen.append(1))

    async def go():
        stop = asyncio.Event()
        t = asyncio.create_task(daemon._pause_watch(stop, every=0.01))
        await asyncio.sleep(0.05)
        stop.set()
        await asyncio.wait_for(t, 1)

    asyncio.run(go())
    assert len(seen) >= 2


def test_a_pause_that_cannot_switch_the_setting_is_written_down(mac, monkeypatch):
    # Reviewer 2026-12-06: e.g. a Mac account without admin rights. Never silent.
    import json
    from omna_plugin import config

    real = netproxy.subprocess.run
    monkeypatch.setattr(netproxy.subprocess, "run", lambda cmd, **k: types.SimpleNamespace(returncode=1, stdout="", stderr="")
                        if cmd[1] == "-setautoproxystate" else real(cmd, **k))
    pause.begin("menubar")
    rec = [json.loads(l) for l in config.receipts_path().read_text().splitlines()][-1]
    assert rec["note"] == pause.NOTE_PAUSED and rec.get("mac_" + "wide_not_switched") == 2


def test_the_5_second_check_never_undoes_a_pause_that_just_began(mac):
    # Reviewer 2026-12-06: the daemon's check and a new Pause must not race.
    pause.begin("menubar")
    netproxy.come_back(unless=pause.masking_off)
    assert mac.net["Wi-Fi"] == [PAC, False] and netproxy.stepped_aside() == ["Wi-Fi", "iPhone USB"]


def test_the_menu_never_shows_an_old_not_covered_line_after_resume(monkeypatch):
    # Reviewer 2026-12-06 (must-fix): during a Pause the setting is off on
    # purpose; the menu used to save that and say "Not covered on Wi-Fi" for
    # 30 s after Resume.
    from omna_plugin import cli, menubar

    route = {"val": ("Wi-Fi", True)}
    monkeypatch.setattr(cli, "_mac_" + "apps_route", lambda: route["val"])
    monkeypatch.setattr(menubar.subprocess, "run", lambda *a, **k: None)
    menubar._route_cache.update(at=0.0, val=None)
    pause.begin("menubar")
    route["val"] = ("Wi-Fi", False)                  # what a Pause looks like
    assert getattr(menubar, "mac_" + "apps_route")() is None
    menubar._resume({"paused": True}, "click")
    route["val"] = ("Wi-Fi", True)                   # switched back on
    assert getattr(menubar, "mac_" + "apps_route")() == ("Wi-Fi", True)


def _watch_once(monkeypatch, port=7788):
    monkeypatch.setattr(daemon, "APPS_BACK_GAP_S", 0.01, raising=False)

    async def go():
        stop = asyncio.Event()
        t = asyncio.create_task(daemon._pause_watch(stop, every=0.01, api_port=port))
        await asyncio.sleep(0.3)
        stop.set()
        await asyncio.wait_for(t, 2)

    asyncio.run(go())


def _switches(mac):
    return [(c[2], c[3]) for c in mac.calls if c[1] == "-setautoproxystate"]


def test_every_start_calls_open_apps_back(mac, monkeypatch):
    # 2026-12-25: Omna was away for a second; the open Claude app went direct and
    # stayed direct after Omna was back. Only a changed setting makes it look again.
    _watch_once(monkeypatch)
    assert _switches(mac) == [("Wi-Fi", "off"), ("iPhone USB", "off"), ("Wi-Fi", "on"), ("iPhone USB", "on")]
    assert mac.net["Wi-Fi"] == [PAC, True] and mac.net["Ethernet"] == ["http://corp/proxy.pac", True]
    assert netproxy.stepped_aside() == []


def test_a_start_leaves_alone_what_is_off_paused_or_another_omnas(mac, monkeypatch):
    _watch_once(monkeypatch, port=7999)            # a second copy on another port
    assert _switches(mac) == []
    mac.net["Wi-Fi"][1] = mac.net["iPhone USB"][1] = False      # the person switched it off
    _watch_once(monkeypatch)
    assert _switches(mac) == []
    mac.net["Wi-Fi"][1] = True
    pause.begin("menubar")
    mac.calls.clear()
    _watch_once(monkeypatch)                       # started again during a Pause
    assert _switches(mac) == [] and mac.net["Wi-Fi"][1] is False


def test_a_start_that_dies_halfway_is_repaired_by_the_next(mac):
    class Died(Exception):
        pass

    def die(_s):
        raise Died

    with pytest.raises(Died):
        netproxy.call_apps_back(PAC, sleep=die)
    assert mac.net["Wi-Fi"][1] is False
    pause.keep_mac_wide_in_step()
    assert mac.net["Wi-Fi"] == [PAC, True] and mac.net["iPhone USB"] == [PAC, True]


def test_a_slow_mac_never_leaves_the_setting_off(mac, monkeypatch):
    # Review 2026-12-25: "off" worked but did not answer in time, so it counted
    # as failed and nobody switched it back on.
    real = netproxy.subprocess.run

    def run(cmd, **k):
        r = real(cmd, **k)
        if cmd[1:] == ["-setautoproxystate", "Wi-Fi", "off"]:
            raise subprocess.TimeoutExpired(cmd, 5)
        return r

    monkeypatch.setattr(netproxy.subprocess, "run", run)
    netproxy.call_apps_back(PAC, sleep=lambda s: None)
    pause.keep_mac_wide_in_step()
    assert mac.net["Wi-Fi"] == [PAC, True] and netproxy.stepped_aside() == []


@pytest.mark.parametrize("changed", [["http://corp/proxy.pac", False], ["", False]])
def test_a_setting_changed_or_uninstalled_meanwhile_is_left_alone(mac, changed):
    netproxy.call_apps_back(PAC, sleep=lambda s: mac.net.__setitem__("Wi-Fi", list(changed)))
    pause.keep_mac_wide_in_step()
    assert mac.net["Wi-Fi"] == changed and mac.net["iPhone USB"] == [PAC, True]
    assert netproxy.stepped_aside() == []


def test_a_copy_that_is_stopping_or_has_no_door_leaves_the_setting_alone(mac):
    import socket
    import time

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]

    async def go():
        stop = asyncio.Event()
        stop.set()
        t0 = time.monotonic()
        await daemon._pause_watch(stop, every=0.01, api_port=7788, door=closed)
        return time.monotonic() - t0

    assert asyncio.run(go()) < 2
    assert _switches(mac) == []


def test_status_waits_for_the_two_seconds_after_a_start(monkeypatch):
    from omna_plugin import cli

    answers = [(PAC, False), (PAC, True)]
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(netproxy, "current_pac", lambda s: answers.pop(0))
    monkeypatch.setattr(netproxy, "stepped_aside", lambda: ["Wi-Fi"])
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    out = {"route": "interface: en0\n", "networksetup": "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n"}
    monkeypatch.setattr(cli.subprocess, "run",
                        lambda cmd, **k: types.SimpleNamespace(returncode=0, stdout=out[cmd[0]], stderr=""))
    assert cli._mac_apps_route() == ("Wi-Fi", True)
