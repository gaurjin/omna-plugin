"""`omna uninstall` removes the program too (owner, 2026-12-25).

It used to end with "To remove the program itself: `brew uninstall omna` ...
otherwise `uv tool uninstall omna-plugin`", and the `omna` command still
answered afterwards. One command now does all of it, and its last line names
no second command.
"""
import subprocess
import sys

import pytest

from omna_plugin import cli


@pytest.fixture
def off_a_mac(monkeypatch, tmp_path):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / "omna-home"))
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("omna_plugin.installping.send_uninstall", lambda: None)
    monkeypatch.setattr(cli, "_open_claude_code", lambda: 0)


def _curl_install(tmp_path, monkeypatch, name="omna-plugin"):
    """The shape `uv tool install` leaves (what the install line runs)."""
    prefix = tmp_path / "uv" / "tools" / "omna-plugin"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "bin" / "omna").write_text("#!/bin/sh\n")
    link = tmp_path / "bin" / "omna"
    link.parent.mkdir()
    link.symlink_to(prefix / "bin" / "omna")
    (prefix / "uv-receipt.toml").write_text(
        f'[tool]\nrequirements = [{{ name = "{name}", specifier = "==1.22" }}]\npython = "3.12"\n'
        f'entrypoints = [\n    {{ name = "omna", install-path = "{link}", from = "omna-plugin" }},\n]\n')
    monkeypatch.setattr(sys, "prefix", str(prefix))
    return prefix, link


def _last_line(capsys) -> tuple[str, str]:
    out = capsys.readouterr()[0]
    return out, " ".join(out.strip().split("\n\n")[-1].split())       # the last block, on one line


def test_uninstall_removes_the_program_the_install_line_put_there(off_a_mac, tmp_path, monkeypatch, capsys):
    prefix, link = _curl_install(tmp_path, monkeypatch)
    assert cli.main(["uninstall"]) == 0
    assert not prefix.exists() and not link.is_symlink()
    out, last = _last_line(capsys)
    assert "Omna is removed" in last
    assert "uv tool uninstall" not in out and "brew uninstall" not in out


def test_uninstall_leaves_a_copy_that_is_not_the_installed_program(off_a_mac, tmp_path, monkeypatch, capsys):
    # A developer's checkout, or another tool that merely uses omna-plugin.
    prefix, link = _curl_install(tmp_path, monkeypatch, name="some-other-tool")
    assert cli.main(["uninstall"]) == 0
    assert prefix.exists() and link.is_symlink()
    out, last = _last_line(capsys)
    assert "no longer masks anything" in last and str(prefix) in last and "The program removed" not in out
    assert "uv tool uninstall" not in out and "brew uninstall" not in out


def test_uninstall_keeps_the_program_when_a_step_failed(off_a_mac, tmp_path, monkeypatch, capsys):
    # Otherwise there would be no `omna uninstall` left to run again.
    prefix, _ = _curl_install(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "_remove_local_state", lambda: "disk is read-only")
    assert cli.main(["uninstall"]) == 1
    assert prefix.exists()
    _, last = _last_line(capsys)
    assert "NOT" in last and "omna uninstall" in last


def test_uninstall_with_homebrew_asks_homebrew_to_remove_the_program(off_a_mac, monkeypatch, capsys):
    ran = []
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr("shutil.which", lambda name: "/opt/homebrew/bin/brew" if name == "brew" else None)
    monkeypatch.setattr(subprocess, "run",
                        lambda cmd, **kw: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""))
    assert cli.main(["uninstall"]) == 0
    assert ran == [["/opt/homebrew/bin/brew", "uninstall", "omna"]]
    out, last = _last_line(capsys)
    assert "Omna is removed" in last and "brew uninstall" not in out


def test_uninstall_says_so_when_the_program_could_not_be_removed(off_a_mac, tmp_path, monkeypatch, capsys):
    prefix, _ = _curl_install(tmp_path, monkeypatch)

    def refuse(path, **kw):
        raise PermissionError("no permission")

    real = cli.shutil.rmtree
    monkeypatch.setattr(cli.shutil, "rmtree", lambda p, **kw: refuse(p) if str(p) == str(prefix) else real(p, **kw))
    assert cli.main(["uninstall"]) == 1
    _, last = _last_line(capsys)
    assert "WARNING" in last and str(prefix) in last and "is removed from" not in last


def test_the_command_link_goes_too_when_the_home_folder_sits_behind_a_link(off_a_mac, tmp_path, monkeypatch, capsys):
    # Code review 2026-12-25: the link was skipped and left dangling ("no such file", not "not found").
    (tmp_path / "real").mkdir()
    (tmp_path / "alias").symlink_to(tmp_path / "real")
    prefix, link = _curl_install(tmp_path / "alias", monkeypatch)
    assert cli.main(["uninstall"]) == 0
    assert not prefix.exists() and not link.is_symlink()
