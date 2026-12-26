"""2026-12-25: `omna capture app Notes` on a Mac where the helper it needs is switched
off made Omna quit at every start, 84 times in a row, while `omna status` and
`omna start -d` said "Omna is on"."""
import asyncio
import os
import pwd
import time

import httpx
import pytest
from test_every_screen import machine  # noqa: F401  (a pretend Mac with Omna on)

from omna_plugin import cli, crashlog, daemon
from omna_plugin.cli import main
from omna_plugin.policy import Policy


def _out(capsys, line):
    rc = main(line.split())
    got = capsys.readouterr()
    return rc, " ".join((got.out + got.err).split())


@pytest.fixture
def helper_off(monkeypatch):
    """The capture helper cannot start; the real one is never touched."""
    import mitmproxy_rs

    async def refuse(*a):
        raise RuntimeError("helper is switched off")
    monkeypatch.setattr(mitmproxy_rs.local, "start_local_redirector", refuse)


async def test_a_capture_that_cannot_start_never_stops_omna(tmp_path, monkeypatch, unused_tcp_port_factory, helper_off):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    pol = Policy.load()
    pol.deep_apps, pol.doors["deep"] = ["Notes"], True
    pol.save()
    api, system = unused_tcp_port_factory(), unused_tcp_port_factory()
    stop = asyncio.Event()
    task = asyncio.create_task(daemon.serve(api_port=api, system_port=system, stop=stop))
    h = {}
    async with httpx.AsyncClient(trust_env=False) as web:
        for _ in range(60):
            assert not task.done(), "Omna quit"
            try:
                h = (await web.get(f"http://127.0.0.1:{api}/omna/health", timeout=0.5)).json()
            except httpx.HTTPError:
                h = {}
            if h.get("deep_error"):
                break
            await asyncio.sleep(0.1)
    assert "switched off" in h.get("deep_error", "") and h["door_ready"] is True
    assert h["doors"] == {"api": True, "system": True, "deep": False}
    r, w = await asyncio.open_connection("127.0.0.1", system)     # the browser door still answers
    w.close()
    stop.set()
    await asyncio.wait_for(task, 10)


def _quit_twice():
    for _ in range(2):
        crashlog.record(RuntimeError("Omna quit while starting"), where="daemon")


def test_a_quit_while_starting_is_written_down(monkeypatch):
    async def quits(**kw):
        raise SystemExit(1)
    monkeypatch.setattr(daemon, "serve", quits)
    with pytest.raises(SystemExit):
        daemon.run()
    assert crashlog.tail()[-1]["where"] == "daemon"


@pytest.mark.parametrize("line", ["status", "status --details"])
@pytest.mark.parametrize("answers", [True, False])
def test_status_says_omna_keeps_stopping(machine, monkeypatch, capsys, line, answers):  # noqa: F811
    _quit_twice()
    if not answers:
        monkeypatch.setattr(cli, "_health", lambda port, **k: None)
    said = _out(capsys, line)[1]
    assert "keeps stopping" in said
    assert "Omna is on." not in said and "Your whole Mac is protected" not in said and "Omna is running" not in said


def test_an_old_crash_is_not_a_broken_omna(machine, monkeypatch, capsys):  # noqa: F811
    _quit_twice()
    later = time.time() + 600
    monkeypatch.setattr(cli.time, "time", lambda: later)
    assert "keeps stopping" not in _out(capsys, "status")[1]


def test_status_says_the_browser_door_is_not_open(machine, monkeypatch, capsys):  # noqa: F811
    h = cli._health(7788)
    monkeypatch.setattr(cli, "_health", lambda port, **k: {**h, "door_ready": False})
    monkeypatch.setattr(cli, "READY_WAIT_S", 0.1)
    said = _out(capsys, "status")[1]
    assert "Your whole Mac is protected" not in said and "NOT protected" in said


@pytest.mark.parametrize("already_up", [True, False])
def test_start_never_says_on_when_the_browser_door_stays_shut(machine, monkeypatch, capsys, already_up):  # noqa: F811
    h = cli._health(7788)
    monkeypatch.setattr(cli, "_health", lambda port, **k: {**h, "door_ready": False})
    monkeypatch.setattr(cli, "_who_answers", lambda port: "omna" if already_up else "nobody")
    monkeypatch.setattr(cli, "_spawn", lambda *a, **k: 1)
    monkeypatch.setattr(cli, "_pair_chrome", lambda *a, **k: None)
    monkeypatch.setattr(cli, "START_WAIT_S", 0.3)
    rc, said = _out(capsys, "start -d")
    assert rc == 1 and "Omna is on." not in said


def test_status_names_the_app_it_could_not_add_and_the_way_out(machine, monkeypatch, capsys):  # noqa: F811
    _out(capsys, "capture app Notes")
    h = cli._health(7788)
    monkeypatch.setattr(cli, "_health", lambda port, **k: {**h, "deep_error": "helper is switched off"})
    said = _out(capsys, "status")[1]
    assert "Notes" in said and "omna capture app Notes --off" in said and "Your whole Mac is protected" not in said
    _out(capsys, "capture app Notes --off")
    pol = Policy.load()
    assert pol.deep_apps == [] and pol.doors["deep"] is False


def test_these_tests_never_run_on_the_real_omna(machine):  # noqa: F811
    from omna_plugin import config
    assert not str(config.home()).startswith(pwd.getpwuid(os.getuid()).pw_dir)
