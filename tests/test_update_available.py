"""Open item 55 (owner yes 2026-12-23): "Update available" in the O menu and in
`omna status`. The check only READS the newest version number; it sends
nothing about the person. On the newest version nothing shows; offline
nothing breaks."""
import json

import httpx
import pytest

from omna_plugin import cli, menubar, menupanel, updatecheck

INSTALL_SH = '#!/bin/sh\nset -eu\nOMNA_VERSION="1.99"\nmain() {\n  echo hi\n}\nmain "$@"\n'


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setattr(updatecheck, "installed", lambda: "1.21")
    return tmp_path


def _site(monkeypatch, answer):
    """The download answers ``answer`` (text, or an exception); returns the requests it got."""
    seen = []

    def get(url, **kw):
        seen.append((url, kw))
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(200, text=answer, request=httpx.Request("GET", url))
    monkeypatch.setattr(updatecheck.httpx, "get", get)
    return seen


def test_the_check_only_reads_and_sends_nothing_about_the_person(home, monkeypatch):
    monkeypatch.delenv("OMNA_NO_TELEMETRY", raising=False)
    seen = _site(monkeypatch, INSTALL_SH)
    assert updatecheck.check() == "1.99"
    (url, kw), = seen
    # The script the install line itself downloads and runs: the latest release's.
    assert url == "https://github.com/gaurjin/omna-plugin/releases/latest/download/install.sh"
    assert "?" not in url and not kw.get("params") and not kw.get("json") and not kw.get("data")
    assert kw["headers"] == {"user-agent": "omna"}                  # no version, no id, no computer details
    assert updatecheck.available() == "1.99"


def test_on_the_newest_version_nothing_shows(home, monkeypatch, capsys):
    monkeypatch.delenv("OMNA_NO_TELEMETRY", raising=False)
    _site(monkeypatch, INSTALL_SH.replace("1.99", "1.21"))
    updatecheck.check()
    assert updatecheck.available() is None
    monkeypatch.setattr(updatecheck, "installed", lambda: "1.100")      # newer than the site: 100 > 99
    _site(monkeypatch, INSTALL_SH)
    updatecheck.check()
    assert updatecheck.available() is None


@pytest.mark.parametrize("answer", [httpx.ConnectError("offline"), "<html>not the script</html>", ""])
def test_offline_or_a_strange_answer_breaks_nothing(home, monkeypatch, answer):
    monkeypatch.delenv("OMNA_NO_TELEMETRY", raising=False)
    _site(monkeypatch, answer)
    assert updatecheck.check() is None and updatecheck.available() is None


def test_a_person_who_turned_the_counts_off_gets_no_check(home, monkeypatch):
    monkeypatch.setenv("DO_NOT_TRACK", "1")
    seen = _site(monkeypatch, INSTALL_SH)
    assert updatecheck.check() is None and seen == []


def test_a_broken_saved_file_shows_nothing(home):
    (home / "update.json").write_text("{not json")
    assert updatecheck.available() is None
    (home / "update.json").write_text(json.dumps({"latest": "; rm -rf ~"}))
    assert updatecheck.available() is None
    (home / "update.json").write_text(json.dumps({"latest": "9" * 5000 + ".1"}))     # Python refuses such a number
    assert updatecheck.available() is None


def _status(monkeypatch, capsys) -> str:
    monkeypatch.setattr(cli, "_health", lambda port, **kw: None)        # Omna off: the short screen
    cli.main(["status"])
    return capsys.readouterr().out


def test_omna_status_says_update_available_with_the_one_line_to_run(home, monkeypatch, capsys):
    assert "Update available" not in _status(monkeypatch, capsys)
    (home / "update.json").write_text(json.dumps({"latest": "1.99"}))
    out = _status(monkeypatch, capsys)
    assert "  ! Update available: Omna 1.99\n" in out
    assert "      To update:  curl -fsSL https://omna.dev/cli/install.sh | bash\n" in out
    assert max(len(ln) for ln in out.splitlines()) <= 80


def test_the_o_menu_says_update_available(home):
    assert menupanel.state(False)["update"] is None
    assert not any("Update" in text for text, _ in menubar.menu_view(None)["panel"])
    (home / "update.json").write_text(json.dumps({"latest": "1.99"}))
    assert menupanel.state(False)["update"] == "1.99"
    assert ("Update available: Omna 1.99", "text") in menubar.menu_view(None)["panel"]


def test_one_click_runs_the_install_line_in_a_terminal_window(monkeypatch):
    ran = []
    monkeypatch.setattr(menupanel.subprocess, "run", lambda cmd, **kw: ran.append(cmd))
    monkeypatch.setattr(menupanel.sys, "platform", "darwin")
    menupanel.update_now()
    (cmd,) = ran
    assert cmd[:2] == ["osascript", "-e"] and "curl -fsSL https://omna.dev/cli/install.sh | bash" in cmd[2]


def test_the_panel_has_the_update_button():
    from importlib.resources import files
    page = files("omna_plugin").joinpath("assets/menubar/panel.html").read_text(encoding="utf-8")
    assert 'id="updatebox"' in page and 'send("update")' in page and "Update available: Omna " in page


def test_a_homebrew_install_is_told_to_update_with_homebrew(home, monkeypatch, capsys):
    # Code review 2026-12-25: the curl line would put a second copy beside the Homebrew one.
    monkeypatch.setattr(updatecheck.sys, "frozen", True, raising=False)
    (home / "update.json").write_text(json.dumps({"latest": "1.99"}))
    out = _status(monkeypatch, capsys)
    assert "      To update:  brew upgrade omna\n" in out and "curl" not in out
    ran = []
    monkeypatch.setattr(menupanel.subprocess, "run", lambda cmd, **kw: ran.append(cmd))
    monkeypatch.setattr(menupanel.sys, "platform", "darwin")
    menupanel.update_now()
    assert "brew upgrade omna" in ran[0][2] and "curl" not in ran[0][2]


def test_the_proof_report_names_the_version_check():
    from importlib.resources import files
    page = files("omna_plugin").joinpath("report.py").read_text(encoding="utf-8")
    assert "Only read, never sent" in page and "reads the newest version number from GitHub" in page
