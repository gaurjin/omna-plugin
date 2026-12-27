"""Open item 68: the person closes Terminal at the Mac password question of an update. The new
files are installed, the old Omna keeps running, and the O menu said nothing."""
from importlib.resources import files
from types import SimpleNamespace

import pytest

from omna_plugin import cli, config, menubar, menupanel, pause, updatecheck

OLD = {"ok": True, "plugin": "1.24", "doors": {"system": True, "api": True}, "door_ready": True}
NEW = {**OLD, "plugin": "1.25"}
SAID = "Update not finished. Omna 1.24 is still running."
LINE = "curl -fsSL https://omna.dev/cli/install.sh | bash"
PYTHON = "/Users/sam/.local/share/uv/tools/omna-plugin/bin/python"


@pytest.fixture(autouse=True)
def computer(tmp_path, monkeypatch):
    """1.25 is installed. ``computer.programs`` = the command lines `ps` shows."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setattr(pause, "_mac_wide", lambda step: None)
    monkeypatch.setattr(config, "plugin_version", lambda: "1.25")
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": True, "hook": True, "file": "x", "via_system": False, "base_url": None})
    c = SimpleNamespace(programs=["/sbin/launchd", f"{PYTHON} -m omna_plugin.cli menubar"], looked=0)

    def ps(cmd, **kw):
        c.looked += 1
        assert cmd[0] == "ps"
        return SimpleNamespace(stdout="\n".join(c.programs) + "\n")
    monkeypatch.setattr(updatecheck, "subprocess", SimpleNamespace(run=ps, SubprocessError=Exception), raising=False)
    return c


def _menu(h) -> list[str]:
    return [text for text, _ in menubar.menu_view(h, (0, 0))["panel"]]


def _panel(h) -> dict:
    return menupanel.state(h is not None, login=lambda: False, health=h, unfinished=updatecheck.not_finished(h))


def _status(monkeypatch, capsys, h, *more) -> str:
    monkeypatch.setattr(cli, "_health", lambda port, **kw: h)
    capsys.readouterr()
    cli.main(["status", *more])
    return capsys.readouterr().out


def test_the_menu_the_panel_and_status_say_the_update_is_not_finished(monkeypatch, capsys):
    assert _panel(OLD)["unfinished"] == "1.24" and _panel(OLD)["version"] == "1.24"      # the footer too: the one running
    assert SAID in _menu(OLD)[-1]
    for more in ([], ["--details"]):
        out = _status(monkeypatch, capsys, OLD, *more)
        assert SAID in out and "Omna 1.25 is installed" in out and LINE in out
        assert max(len(x) for x in out.splitlines() if "Omna 1.2" in x or LINE in x) <= 80


def test_it_goes_away_by_itself_when_the_new_version_runs(computer, monkeypatch, capsys):
    assert _panel(NEW)["unfinished"] is None and not any("Update" in t for t in _menu(NEW))
    assert "not finished" not in _status(monkeypatch, capsys, NEW)
    assert computer.looked == 0             # nothing is searched for when the versions are the same


def test_it_takes_the_place_of_update_available(monkeypatch, capsys):
    config.ensure_home()
    updatecheck._path().write_text('{"latest": "1.26"}')
    assert _panel(OLD)["update"] is None and _panel(NEW)["update"] == "1.26"
    assert not any("Update available" in t for t in _menu(OLD)) and "Update available: Omna 1.26" in _menu(NEW)
    assert "Update available" not in _status(monkeypatch, capsys, OLD)


@pytest.mark.parametrize("busy", [
    "uv tool install --force --python 3.12 --refresh-package omna-plugin --refresh-package omna-pii-mask omna-plugin==1.25",
    f"{PYTHON} /Users/sam/.local/bin/omna init",
    f"{PYTHON} /usr/local/bin/omna init --details",
    "/opt/homebrew/bin/omna init",
])
def test_nothing_shows_while_an_update_is_on_its_way(computer, monkeypatch, capsys, busy):
    computer.programs.append(busy)
    assert _panel(OLD)["unfinished"] is None and not any("Update" in t for t in _menu(OLD))
    assert "still running" not in _status(monkeypatch, capsys, OLD)
    computer.programs.pop()                 # the person closes that Terminal window
    assert _panel(OLD)["unfinished"] == "1.24"


def test_a_program_that_only_mentions_the_setup_does_not_hide_the_notice(computer):
    computer.programs += ["vim notes about /omna init and more.txt", "sh -c echo uv tool install omna-plugin"]
    assert _panel(OLD)["unfinished"] == "1.24"


def test_paused_says_it_and_off_does_not(monkeypatch, capsys):
    """Off: no old version is running, and turning Omna on starts the new one."""
    assert _panel(None)["unfinished"] is None and not any("Update" in t for t in _menu(None))
    assert "not finished" not in _status(monkeypatch, capsys, None)
    pause.begin("menubar", seconds=900)
    assert _panel(OLD)["paused"] and _panel(OLD)["unfinished"] == "1.24"
    assert any(SAID in t for t in _menu(OLD))
    assert SAID in _status(monkeypatch, capsys, OLD)


@pytest.mark.parametrize("running", ["1.26", "0.0.0+unknown", None])
def test_a_newer_or_unknown_running_version_is_not_an_unfinished_update(running):
    assert _panel({**OLD, "plugin": running})["unfinished"] is None


def test_the_button_opens_a_terminal_window_with_the_line_that_finishes_it(monkeypatch):
    ran = []
    monkeypatch.setattr(menupanel, "subprocess", SimpleNamespace(run=lambda cmd, **kw: ran.append(cmd)))
    monkeypatch.setattr(menupanel.sys, "platform", "darwin")
    menupanel.finish_update()
    assert ran[0][0] == "osascript" and f'do script "{LINE}"' in ran[0][2]
    # Homebrew: `brew upgrade` does nothing the second time, so it is the setup that is left.
    monkeypatch.setattr(updatecheck.sys, "frozen", True, raising=False)
    menupanel.finish_update()
    assert 'do script "omna init"' in ran[1][2]


def test_the_plain_menu_has_the_button_too(monkeypatch):
    monkeypatch.setattr(menubar.sys, "platform", "darwin")
    rows = menubar.menu_rows(menubar.menu_view(OLD, (0, 0)))
    assert ("item", "Finish update", "finish", None) in rows
    assert "finish" in menubar._wiring({}, {}, 7788)[0]
    assert not any("Finish update" in r for r in menubar.menu_rows(menubar.menu_view(NEW, (0, 0))))


def test_the_panel_page_has_the_words_and_the_button():
    page = files("omna_plugin").joinpath("assets/menubar/panel.html").read_text(encoding="utf-8")
    assert '"Update not finished. Omna " + s.unfinished + " is still running."' in page
    assert '"Finish update"' in page and '"finish"' in page
    assert '"finish"' in files("omna_plugin").joinpath("menubar_mac.py").read_text(encoding="utf-8")


def test_a_homebrew_copy_reads_the_installed_version_from_the_cask_folder(tmp_path, monkeypatch):
    """The old program's own folder is gone after `brew upgrade`; the new one is beside it."""
    new = tmp_path / "Caskroom" / "omna" / "1.25" / "omna"
    new.mkdir(parents=True)
    (new / "omna").touch()
    (tmp_path / "Caskroom" / "omna" / ".metadata").mkdir()
    monkeypatch.setattr(config, "plugin_version", lambda: "0.0.0+unknown")
    monkeypatch.setattr(updatecheck.sys, "frozen", True, raising=False)
    monkeypatch.setattr(updatecheck.sys, "executable", str(tmp_path / "Caskroom" / "omna" / "1.24" / "omna" / "omna"))
    assert updatecheck.installed() == "1.25" and updatecheck.not_finished(OLD) == "1.24"


def test_an_old_program_never_restarts_omna_because_a_newer_one_is_on_disk(monkeypatch):
    """Homebrew: the old program can see the new folder, but what it would start is itself again."""
    monkeypatch.setattr(updatecheck, "installed", lambda: "1.25")
    monkeypatch.setattr(config, "plugin_version", lambda: "1.24")
    monkeypatch.setattr(cli, "_health", lambda port, **kw: OLD)
    monkeypatch.setattr(cli, "_who_answers", lambda port: "omna")
    monkeypatch.setattr(cli, "_restart_daemon", lambda *a, **kw: pytest.fail("restarted"))
    assert cli._replace_older_service(SimpleNamespace(port=7788)) is False
