"""Bug 3 (Omna 1.20, open item 47): an update left the OLD Omna running.

An AI agent ran the install line to update. The new files were installed, but
the service that was already running was never replaced: it stayed the old
version until a setting change or a restart, while `omna status` already
printed the new number (seen 2026-12-19 on the owner's Mac, 1.18 to 1.19).
On a Mac that was already set up, the install line also ended with exit code 1,
because the Mac password step cannot run without a terminal.

Fixed = after an update the running service is the new version, and the
install exits 0.

No test here starts a real Omna or stops a real process: the running service
is the small stand-in below, and stopping / starting it are recorded.
"""
import signal
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from omna_plugin import cli, config, extension_auth
from omna_plugin.cli import main
from omna_plugin.proxy import __version__ as INSTALLED

ROOT = Path(__file__).resolve().parent.parent
OLD_PID, NEW_PID = 4242, 4243


class _Service:
    """The Omna service answering on the port: its version, and whether it runs."""

    def __init__(self, version: str | None, proves_it_is_omna: bool = True):
        self.version, self.proves, self.alive, self.pid = version, proves_it_is_omna, True, OLD_PID
        self.stopped: list[int] = []
        self.started: list[int] = []

    def health(self, nonce: str | None) -> dict:
        h = {"ok": True, "engine": "x", "smart": False, "restore_secrets": True, "requests_this_run": 0,
             "extension_last_seen": time.time() - 5, "extension_version": "1.1.0",
             "doors": {"api": True, "system": True, "deep": False},
             "proof": extension_auth.proof(extension_auth.read_token(), nonce) if self.proves and nonce else None}
        if self.version is not None:
            h["plugin"] = self.version
        return h


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / ".omna"))
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda *a, **k: tmp_path / "no-such.plist")
    monkeypatch.setattr(cli, "_pair_chrome", lambda quiet=False: None)
    monkeypatch.setattr(cli.continue_dev, "detected", lambda: False)
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    monkeypatch.setattr(cli.claude_code, "init", lambda path, port=None, **k: {"backup": None})
    # A restart is handed to a helper process; here its steps run in this process.
    monkeypatch.setattr(cli, "_hand_off_restart", cli._restart_here)
    return tmp_path


@pytest.fixture
def running(monkeypatch):
    """running("1.18") = an Omna service of that version is answering on the port."""
    made: list[_Service] = []

    def get(url, params=None, **k):
        svc = made[0]
        if not svc.alive:
            raise httpx.ConnectError("refused")
        return httpx.Response(200, json=svc.health((params or {}).get("nonce")))

    def kill(pid, sig):
        svc = made[0]
        if pid != svc.pid:
            return                      # this test process itself (the restart note): alive
        if not svc.alive:
            raise ProcessLookupError
        if sig == signal.SIGTERM:
            svc.alive = False
            svc.stopped.append(pid)

    def spawn(port, smart, no_restore_secrets=False):
        # What a start does after an update: the copy that comes up is the installed version.
        svc = made[0]
        svc.version, svc.alive, svc.pid = INSTALLED, True, NEW_PID
        svc.started.append(port)
        config.pid_path().write_text(str(NEW_PID))
        return NEW_PID

    def make(version, **kw):
        made.append(_Service(version, **kw))
        config.ensure_home()
        config.pid_path().write_text(str(OLD_PID))
        monkeypatch.setattr(cli.httpx, "get", get)
        monkeypatch.setattr("os.kill", kill)
        monkeypatch.setattr(cli, "_spawn", spawn)
        return made[0]

    return make


# ---- the bug: the old version kept running ------------------------------------

@pytest.mark.parametrize("old", ["1.18", "1.9", "0.6.10"])
def test_after_an_update_the_running_service_is_the_new_version(running, capsys, old):
    """`omna ensure` is the last step of the install line (and of every new
    Claude Code chat): it must replace a running copy that is an older version."""
    svc = running(old)
    assert main(["ensure"]) == 0
    assert svc.version == INSTALLED, f"Omna {INSTALLED} is installed, but the running service is still Omna {svc.version}"
    assert svc.stopped == [OLD_PID] and svc.started == [config.DEFAULT_PORT]
    assert capsys.readouterr().out == ""        # the Claude Code hook: nothing printed on success


def test_omna_init_also_replaces_the_old_running_version(running):
    """The install line runs `omna init` first; when init cannot finish, it
    never reaches `omna ensure`. The old copy must not be left running then either."""
    svc = running("1.18")
    assert main(["init", "--no-system"]) == 0
    assert svc.version == INSTALLED, f"Omna {INSTALLED} is installed, but the running service is still Omna {svc.version}"
    assert svc.stopped == [OLD_PID] and len(svc.started) == 1


def test_status_does_not_show_only_the_new_number_while_the_old_version_runs(running, monkeypatch, capsys):
    """`omna status` printed "Omna <new>" while the old version was still the one
    masking. If the two ever differ, it says which one is running."""
    running("1.18")
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": True, "hook": True, "file": "x", "via_system": False, "base_url": None})
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert "Omna 1.18 is still running" in out and f"{INSTALLED} is installed" in out, out
    assert max(len(line) for line in out.splitlines()) <= 80


# ---- what must NOT restart Omna -----------------------------------------------

@pytest.mark.parametrize("same_or_newer_or_unknown", [INSTALLED, "999.0", "0.0.0+unknown", None])
def test_a_service_that_is_not_older_is_left_running(running, same_or_newer_or_unknown):
    """Every new Claude Code chat runs `omna ensure`: it must not restart Omna
    when there was no update. A newer running copy is never replaced by an
    older command either (two installs on one computer must not fight)."""
    svc = running(same_or_newer_or_unknown)
    assert main(["ensure"]) == 0
    assert main(["init", "--no-system"]) == 0
    assert svc.stopped == [] and svc.started == [] and svc.alive


def test_a_program_that_only_claims_to_be_an_old_omna_is_never_restarted(running):
    """Finding 6: whatever answers on the port must prove it is this computer's Omna."""
    svc = running("1.18", proves_it_is_omna=False)
    assert main(["ensure"]) == 1                 # as before: a stranger on the port
    assert svc.stopped == [] and svc.started == []


def test_status_says_nothing_extra_when_the_running_version_is_the_installed_one(running, monkeypatch, capsys):
    running(INSTALLED)
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": True, "hook": True, "file": "x", "via_system": False, "base_url": None})
    assert main(["status"]) == 0
    assert "still running" not in capsys.readouterr().out


def test_the_version_is_read_without_loading_the_masking_engine():
    """`omna ensure` runs at the start of every chat: it reads its own version
    the cheap way, and that must be the same number the service reports."""
    assert config.plugin_version() == INSTALLED


# ---- the bug: the install line ended with exit code 1 --------------------------

def _init_on_a_mac_without_a_terminal(monkeypatch, capsys, already_set_up: bool) -> tuple[int, str]:
    """`omna init` as an AI agent runs it on a Mac: sudo has no terminal to ask
    the password in, so the administrator step does not run."""
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: {"sudo_rc": 1})
    monkeypatch.setattr(cli, "_mac_apps_route", lambda: ("Wi-Fi", already_set_up))
    capsys.readouterr()
    rc = main(["init"])
    return rc, capsys.readouterr().out


def _install_line(tmp_path, init_out: str, init_rc: int) -> tuple[int, str, str]:
    """The real install.sh, with `omna init` printing exactly what the real
    `omna init` just printed and ending with the same exit code."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "calls.log"
    (tmp_path / "init.txt").write_text(init_out)
    (bin_dir / "curl").write_text("#!/bin/sh\nexit 0\n")
    (bin_dir / "uv").write_text("#!/bin/sh\necho 'Installed 1 executable: omna'\n")
    (bin_dir / "omna").write_text(f'#!/bin/sh\necho "omna $*" >> "{calls}"\n'
                                  f'if [ "$1" = init ]; then cat "{tmp_path}/init.txt"; exit {init_rc}; fi\nexit 0\n')
    (bin_dir / "uname").write_text("#!/bin/sh\necho Darwin\n")
    for p in bin_dir.iterdir():
        p.chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    r = subprocess.run(["sh", str(ROOT / "install.sh")], env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr, calls.read_text()


def test_the_install_line_exits_0_on_a_mac_that_is_already_set_up(running, monkeypatch, capsys, tmp_path):
    svc = running("1.18")
    init_rc, init_out = _init_on_a_mac_without_a_terminal(monkeypatch, capsys, already_set_up=True)
    rc, screen, calls = _install_line(tmp_path, init_out, init_rc)
    assert rc == 0, f"the install line ended with exit code {rc}:\n{screen}"
    assert "Omna stays as it was set up before" in screen
    assert "nothing is masked" not in screen
    assert "Open the Terminal app" not in screen          # nothing is left for the person to do
    assert calls.splitlines()[-3:] == ["omna init", "omna ensure", "omna welcome"]   # ends on the welcome screen
    assert svc.version == INSTALLED, f"the running service is still Omna {svc.version}"


def test_the_install_line_still_fails_on_a_mac_that_was_never_set_up(running, monkeypatch, capsys, tmp_path):
    """Not set up before and no terminal for the password: nothing is masked, so
    it must not show the welcome screen or exit 0."""
    running(INSTALLED)
    init_rc, init_out = _init_on_a_mac_without_a_terminal(monkeypatch, capsys, already_set_up=False)
    rc, screen, calls = _install_line(tmp_path, init_out, init_rc)
    assert rc == 1 and "omna welcome" not in calls
    assert "nothing is masked yet" in screen
    assert screen.count("Open the Terminal app, run `omna init`") == 1
    assert "omna ensure" not in calls
