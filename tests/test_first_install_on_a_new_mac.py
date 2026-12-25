"""Row 54 (2026-12-22): a friend's first install. No menu bar icon, and Terminal
did not know the word `omna` (issue #230)."""

import sys
import os
import subprocess
from pathlib import Path

import pytest

from omna_plugin.mac import app_bundle, setup
from test_install_script import SCRIPT

NEEDS_LIB = b"\xcf\xfa\xed\xfe" + b"\0" * 64 + b"@rpath/libpython3.12.dylib\0"
STANDS_ALONE = b"\xcf\xfa\xed\xfe" + b"\0" * 64


def _python(tmp_path, program: bytes) -> dict:
    home = tmp_path / "cpython"
    (home / "bin").mkdir(parents=True)
    (home / "lib").mkdir()
    py = home / "bin" / "python3.12"
    py.write_bytes(program)
    (home / "lib" / "libpython3.12.dylib").write_bytes(b"the library")     # both kinds of Python ship it
    tool = tmp_path / "tool"
    sp = tool / "site-packages"
    sp.mkdir(parents=True)
    (tool / "pyvenv.cfg").write_text("home = x\n")
    return {"python": py, "tool_prefix": tool, "site_packages": sp, "py_version": "3.12"}


def test_the_app_carries_the_library_its_python_needs(tmp_path):
    k = _python(tmp_path, NEEDS_LIB)
    app = app_bundle.install(Path("/x/omna"), dest=tmp_path / "A.app", **k)
    lib = app / "Contents" / "lib" / "libpython3.12.dylib"
    assert lib.read_bytes() == b"the library" and not lib.is_symlink()
    assert app_bundle.stale(app, **k) is False
    lib.unlink()                                    # an app made by 1.20 or older
    assert app_bundle.stale(app, **k) is True       # `omna ensure` rebuilds it


def test_a_python_that_stands_alone_gets_no_extra_copy(tmp_path):
    k = _python(tmp_path, STANDS_ALONE)
    app = app_bundle.install(Path("/x/omna"), dest=tmp_path / "A.app", **k)
    assert not list((app / "Contents" / "lib").glob("*.dylib"))
    assert app_bundle.stale(app, **k) is False


@pytest.fixture
def folders(tmp_path, monkeypatch):
    """The person's ~/.local/bin/omna and a stand-in for /usr/local/bin."""
    mine = Path(os.environ["HOME"]) / ".local" / "bin" / "omna"
    mine.parent.mkdir(parents=True)
    mine.write_text("#!/bin/sh\necho hello\n")
    mine.chmod(0o755)
    link = tmp_path / "usr local" / "bin" / "omna"
    monkeypatch.setattr(setup, "COMMAND_LINK", link)
    return mine, link


def _sh(lines):
    return subprocess.run(["sh", "-s"], input="set -e\n" + "\n".join(lines) + "\n", text=True, capture_output=True)


def test_omna_works_in_the_terminal_window_that_is_already_open(folders):
    mine, link = folders
    assert _sh(setup.command_link_lines()).returncode == 0
    r = subprocess.run(["omna"], env={"PATH": str(link.parent)}, capture_output=True, text=True)
    assert r.stdout.strip() == "hello"
    assert _sh(setup.command_link_lines()).returncode == 0      # a second install is fine
    assert _sh(setup.command_unlink_lines()).returncode == 0
    assert not link.is_symlink() and mine.exists()              # uninstall takes the link, not the program


def test_somebody_elses_omna_command_is_never_touched(folders):
    _, link = folders
    link.parent.mkdir(parents=True)
    link.write_text("not ours")
    assert _sh(setup.command_link_lines()).returncode == 0
    assert setup.command_unlink_lines() == [] and link.read_text() == "not ours"


def test_a_folder_that_cannot_be_written_never_stops_the_setup(folders):
    _, link = folders
    link.parent.parent.mkdir(parents=True)
    link.parent.write_text("a file where the folder should be")
    r = _sh(setup.command_link_lines() + ["echo the setup went on"])
    assert r.returncode == 0 and "the setup went on" in r.stdout


def test_no_link_without_a_local_bin_omna(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "COMMAND_LINK", tmp_path / "bin" / "omna")
    assert setup.command_link_lines() == []         # Homebrew puts the command on the PATH itself


def _install(tmp_path, omna_on_path: bool):
    tools = tmp_path / "tools"
    tools.mkdir()
    local = tmp_path / ".local" / "bin"
    local.mkdir(parents=True)
    log = tmp_path / "calls"
    (tools / "uv").write_text(f'#!/bin/sh\necho "uv $* python=$UV_PYTHON_PREFERENCE" >> "{log}"\n')
    (tools / "uname").write_text("#!/bin/sh\necho Darwin\n")
    # `omna welcome` goes to the real program: it prints the welcome screen.
    ((tools if omna_on_path else local) / "omna").write_text(
        f'#!/bin/sh\nif [ "$1" = welcome ]; then exec "{sys.executable}" -m omna_plugin "$@"; fi\nexit 0\n')
    for p in [*tools.iterdir(), *local.iterdir()]:
        p.chmod(0o755)
    r = subprocess.run(["sh", str(SCRIPT)], env={"PATH": f"{tools}:/usr/bin:/bin", "HOME": str(tmp_path)},
                       capture_output=True, text=True, check=True)
    return r.stdout, log.read_text()


def test_the_installer_always_uses_its_own_python(tmp_path):
    # A Python the Mac already has (python.org, Homebrew) hands over to another
    # program when it starts: macOS then shows no menu bar icon (#35).
    assert "python=only-managed" in _install(tmp_path, True)[1]


def test_new_terminal_window_is_said_only_when_it_is_needed(tmp_path):
    screen, calls = _install(tmp_path, True)
    assert "See this list again:  omna help" in screen and "new Terminal window" not in screen
    assert "update-shell" not in calls


def test_when_the_command_is_not_found_yet_the_next_window_is_set_up(tmp_path):
    screen, calls = _install(tmp_path, False)
    assert "new Terminal window" in screen and "uv tool update-shell" in calls
