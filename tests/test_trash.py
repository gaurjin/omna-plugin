"""Item 63 (owner 2026-12-09): dragging "Omna Plugin" to the Trash left every
tool Omna had wired pointing at Omna, and Claude Code stopped working.

Owner decision 2026-12-12: no timer. Omna looks only at moments that already
happen — Claude Code opening (its SessionStart hook runs `omna ensure`) and
the menu bar trying to bring Omna back — and when the app is in the Trash it
hands every hand-wired tool back to normal, once."""

import json
from pathlib import Path

import pytest

from omna_plugin import claude_code, cli, config, trash
from omna_plugin.mac import app_bundle

# Handing tools back runs launchctl: a Mac-only step (the app and its Trash are Mac-only too).
mac_only = pytest.mark.skipif(__import__("sys").platform != "darwin", reason="launchctl is macOS-only")


@pytest.fixture
def mac(tmp_path, monkeypatch):
    home = Path.home()                      # the suite's throwaway home folder
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / ".omna"))
    monkeypatch.setattr(trash.sys, "platform", "darwin")
    app = tmp_path / "Applications" / "Omna Plugin.app"
    monkeypatch.setattr(app_bundle, "APP_PATH", app)
    monkeypatch.setattr(claude_code, "OPEN_CHAT_WAIT_S", 0)
    told = []
    monkeypatch.setattr(trash, "_tell", lambda text: told.append(text))
    monkeypatch.setattr(app_bundle, "disable_login_item", lambda: None)
    claude_code.init(claude_code.settings_file("user"), system=True)
    (app / "Contents").mkdir(parents=True)
    config.ensure_home()
    (config.home() / trash.APP_INSTALLED).touch()
    return home, app, told


def _drag_to_trash(home: Path, app: Path) -> None:
    (home / ".Trash").mkdir(exist_ok=True)
    app.rename(home / ".Trash" / app.name)


def _claude_env(home: Path) -> dict:
    return json.loads((home / ".claude" / "settings.json").read_text()).get("env", {})


class _A:
    port, smart = 1, False


@mac_only
def test_claude_code_is_handed_back_when_the_app_is_in_the_trash(mac, monkeypatch):
    home, app, told = mac
    assert "HTTPS_PROXY" in _claude_env(home)
    _drag_to_trash(home, app)
    monkeypatch.setattr(cli, "_who_answers", lambda port: "omna")
    cli.cmd_ensure(_A())
    assert "HTTPS_PROXY" not in _claude_env(home)
    assert told and "omna uninstall" in told[0]


def test_nothing_changes_while_the_app_is_where_it_was(mac, monkeypatch):
    home, app, told = mac
    monkeypatch.setattr(cli, "_who_answers", lambda port: "omna")
    cli.cmd_ensure(_A())
    assert "HTTPS_PROXY" in _claude_env(home) and told == []


def test_a_machine_that_never_had_the_app_is_left_alone(mac, monkeypatch):
    """No app made by Omna (Linux, or set up without the Mac-wide part):
    a missing app means nothing."""
    home, app, told = mac
    (config.home() / trash.APP_INSTALLED).unlink()
    app.rename(app.with_name("elsewhere.app"))
    assert not trash.app_removed()


@mac_only
def test_it_happens_once(mac, monkeypatch):
    home, app, told = mac
    _drag_to_trash(home, app)
    assert trash.handle() is True
    assert trash.handle() is True and len(told) == 1


@mac_only
def test_setting_omna_up_again_clears_it(mac, monkeypatch):
    home, app, told = mac
    _drag_to_trash(home, app)
    trash.handle()
    app_bundle.install(Path("/usr/bin/true"), dest=app)
    assert not trash.app_removed()
