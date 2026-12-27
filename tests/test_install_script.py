"""install.sh, the script `curl … | sh` runs (architecture review, MASTER #178)."""

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "install.sh"


# The fake `omna` hands `omna welcome` to the real program: the install line prints its welcome screen.
WELCOME = f'if [ "$1" = welcome ]; then exec "{sys.executable}" -m omna_plugin "$@"; fi\n'


def test_nothing_runs_until_the_whole_script_has_arrived():
    """A download cut off half-way must run nothing, not half an installer."""
    lines = [ln for ln in SCRIPT.read_text().splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    assert lines[-1] == 'main "$@"'
    # Before `main` is defined, only plain assignments and `set` are allowed.
    head = lines[: next(i for i, ln in enumerate(lines) if ln.startswith("main()"))]
    assert all(re.match(r"^(set -eu|[A-Z_]+=\"[^\"$`]*\")$", ln) for ln in head), head
    subprocess.run(["sh", "-n", str(SCRIPT)], check=True)


def test_the_installed_version_is_pinned_to_this_release():
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert f'OMNA_VERSION="{version}"' in SCRIPT.read_text()


def test_it_installs_the_pinned_version_and_passes_the_company_tags(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    for name in ("uv", "omna", "curl"):
        p = bin_dir / name
        p.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\n')
        p.chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path), "OMNA_NO_INIT": "1"}
    subprocess.run(["sh", str(SCRIPT), "--org", "Acme Inc", "--dept", "eng"], env=env, check=True,
                   capture_output=True)
    calls = log.read_text()
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    # A saved list of versions (uv keeps it 10 minutes) must not hide a release that just came out.
    assert ("uv tool install --force --python 3.12 --refresh-package omna-plugin --refresh-package omna-pii-mask "
            f"omna-plugin=={version}") in calls
    assert "omna enroll --org Acme Inc --dept eng" in calls
    assert "curl" not in calls            # uv already there: nothing fetched


def test_a_company_line_joins_and_a_refused_key_does_not_stop_the_install(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    for name in ("uv", "omna"):
        p = bin_dir / name
        p.write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\n[ "$1" != enroll ]\n')
        p.chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path), "OMNA_NO_INIT": "1"}
    subprocess.run(["bash", str(SCRIPT), "--key", "ACME-ABCD-EFGH", "--team", "Sales Team",
                    "--service", "https://x.example", "--service-key", "pub"], env=env, check=True, capture_output=True)
    calls = log.read_text()
    assert "omna enroll --key ACME-ABCD-EFGH --team Sales Team --service https://x.example --service-key pub" in calls
    assert "omna welcome" in calls


def test_the_uv_installer_is_pinned_too(tmp_path):
    text = SCRIPT.read_text()
    assert re.search(r"https://astral\.sh/uv/\$\{?UV_VERSION\}?/install\.sh", text)
    assert "https://astral.sh/uv/install.sh" not in text


def _run_installer(tmp_path, system: str):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("uv", "omna", "curl"):
        p = bin_dir / name
        p.write_text("#!/bin/sh\n" + (WELCOME if name == "omna" else "") + "exit 0\n")
        p.chmod(0o755)
    (bin_dir / "uname").write_text(f"#!/bin/sh\necho {system}\n")
    (bin_dir / "uname").chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    return subprocess.run(["sh", str(SCRIPT)], env=env, check=True, capture_output=True, text=True).stdout


def test_on_linux_the_welcome_does_not_talk_about_a_mac_or_apps_it_cannot_cover(tmp_path):
    """Reviewer B26 (2026-12-12): the Linux install said "this Mac" and listed desktop AI apps."""
    out = _run_installer(tmp_path, "Linux")
    # The install line's own part. The welcome screen is printed by the program, which
    # goes by the computer it really runs on: its Linux words are checked in
    # tests/test_welcome_screen.py (test_off_a_mac_it_says_only_what_is_true_there).
    before_welcome, _, welcome = out.partition("Welcome to Omna.")
    assert welcome and "Mac" not in before_welcome and "password" not in before_welcome


def test_on_a_mac_the_welcome_says_why_the_password_is_asked(tmp_path):
    out = _run_installer(tmp_path, "Darwin")
    # The list of what is protected comes from the program: tests/test_welcome_screen.py.
    assert "Mac will ask for your password" in out and "Welcome to Omna." in out


# Row 37 (1.18 review): the install screen hid what `omna init` prints. These are
# the real lines `omna init` prints on its short screen (cli.cmd_init).
INIT_OK = """omna: Omna needs your Mac password once, to set up your Mac (`omna init --details` shows exactly what it runs).
      ✓ Claude Code   ✓ Mac apps   ·  Chrome: quit and reopen it once
      The O icon in the menu bar shows what Omna hides.
      To remove Omna, type `omna uninstall` — not dragging the app to the Trash.
      Restart your open Claude Code windows (`claude --resume` keeps the chat): they don't know Omna's new certificate yet.
      Mac: WARNING — VS Code was NOT fully wired (settings.json unreadable); its AI chat may not be masked.
Omna is active. Everything you send to an AI from this Mac is masked. `omna status` any time."""

INIT_NO_TERMINAL = """sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper
sudo: a password is required
omna: Omna needs your Mac password once, to set up your Mac (`omna init --details` shows exactly what it runs).
omna: NOT finished — the Mac password step did not complete, so nothing is masked yet.
      Open the Terminal app, run `omna init`, and type your Mac password when asked."""


def _install_with_init_saying(tmp_path, init_out: str, init_rc: int):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (tmp_path / "init.txt").write_text(init_out + "\n")
    for name in ("curl",):
        (bin_dir / name).write_text("#!/bin/sh\nexit 0\n")
    (bin_dir / "uv").write_text("#!/bin/sh\necho ' + omna-plugin==1.18'\necho 'Installed 1 executable: omna'\n")
    (bin_dir / "omna").write_text(f'#!/bin/sh\nif [ "$1" = init ]; then cat "{tmp_path}/init.txt"; exit {init_rc}; fi\n' + WELCOME + "exit 0\n")
    (bin_dir / "uname").write_text("#!/bin/sh\necho Darwin\n")
    for p in bin_dir.iterdir():
        p.chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    r = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def test_the_install_screen_shows_what_init_asks_the_person_to_do(tmp_path):
    rc, screen = _install_with_init_saying(tmp_path, INIT_OK, 0)
    assert rc == 0 and "Welcome to Omna." in screen
    # Said once, by the welcome screen, under "Two things to do once".
    assert "Two things to do once" in screen
    assert screen.count("Restart your open Claude Code windows") == 1
    assert screen.count("Quit Chrome and open it again.") == 1 and "quit and reopen it once" not in screen
    assert "VS Code was NOT fully wired" in screen
    assert "Installed 1 executable" not in screen          # the technical lines stay in the log


def test_without_a_terminal_one_clear_line_says_open_terminal_and_run_omna_init(tmp_path):
    # A Mac that was never set up. On one that already was, `omna init` now ends
    # with exit code 0 (bug 3, 1.20: tests/test_update_runs_new_version.py).
    rc, screen = _install_with_init_saying(tmp_path, INIT_NO_TERMINAL, 1)
    assert rc == 1 and "Welcome to Omna" not in screen
    assert screen.count("Open the Terminal app, run `omna init`") == 1
    assert "nothing is masked yet" in screen
    assert "Run the install line again" not in screen      # it would fail again in the same shell
    assert "omna-plugin==" not in screen and "sudo:" not in screen
    assert "a terminal is required" in (tmp_path / ".omna" / "install.log").read_text()   # kept for us
    assert not (tmp_path / ".omna" / "init.out").exists()


def test_things_to_do_once_show_only_when_init_asked_for_them(tmp_path):
    # An update: the certificate did not change, so no Claude Code restart is asked.
    quiet = "\n".join(ln for ln in INIT_OK.splitlines() if "Restart your" not in ln)
    rc, screen = _install_with_init_saying(tmp_path, quiet, 0)
    assert rc == 0 and "One thing to do once" in screen and "Quit Chrome and open it again." in screen
    assert "Claude Code windows" not in screen


def test_an_init_crash_still_shows_the_log(tmp_path):
    rc, screen = _install_with_init_saying(tmp_path, "Traceback (most recent call last):\nOSError: boom", 1)
    assert rc == 1 and "setup did not finish" in screen and "OSError: boom" in screen


# --------------------------------------------- a computer Omna cannot run on (item 69)

def _on(tmp_path, system: str, uv: bool = True, **answers: str):
    """Run install.sh on a made-up computer: each answer is a fake command's shell lines."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "calls.log"
    fakes = {"uname": f"echo {system}", "getconf": "exit 1", "ldd": "exit 127", "sw_vers": "exit 127",
             "curl": f'echo "curl $*" >> "{calls}"', "omna": f'echo "omna $*" >> "{calls}"', **answers}
    if uv:
        fakes["uv"] = f'echo "uv $*" >> "{calls}"'
    for name, lines in fakes.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{lines}\n")
        (bin_dir / name).chmod(0o755)
    r = subprocess.run(["sh", str(SCRIPT)], env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path), "OMNA_NO_INIT": "1"},
                       capture_output=True, text=True)
    return r, calls.read_text() if calls.exists() else ""


INTEL = '[ "$1" = -m ] && echo x86_64 || echo Darwin'
UBUNTU_22_LDD = "echo 'ldd (Ubuntu GLIBC 2.35-0ubuntu3.8) 2.35'; echo 'Copyright (C) 2022'"
ALPINE_LDD = "echo 'musl libc (x86_64)' >&2; echo 'Version 1.2.5' >&2; exit 1"


@pytest.mark.parametrize("system, answers, why", [
    ("Linux", {"getconf": "echo glibc 2.35"}, "glibc 2.35"),                 # Ubuntu 22.04
    ("Linux", {"getconf": "echo glibc 2.36"}, "glibc 2.36"),                 # Debian 12
    ("Linux", {"ldd": UBUNTU_22_LDD}, "glibc 2.35"),                         # no getconf
    ("Linux", {"ldd": ALPINE_LDD}, "musl"),
    ("Darwin", {"sw_vers": "echo 12.7.6"}, "macOS 12.7.6"),
    ("Darwin", {"uname": INTEL, "sysctl": "exit 1", "sw_vers": "echo 13.0"}, "Intel"),
    ("MINGW64_NT-10.0-22631", {}, "WSL"),
])
def test_a_computer_omna_cannot_run_on_is_told_before_anything_is_installed(tmp_path, system, answers, why):
    r, calls = _on(tmp_path, system, **answers)
    assert r.returncode == 1 and calls == "" and not (tmp_path / ".omna").exists()
    assert why in r.stderr and "Nothing was changed" in r.stderr
    for works in ("Apple Silicon Mac with macOS 13 or newer", "Ubuntu 24.04 or newer", "glibc 2.38 or newer", "WSL"):
        assert works in r.stderr


@pytest.mark.parametrize("system, answers", [
    ("Linux", {"getconf": "echo glibc 2.39"}),                               # Ubuntu 24.04
    ("Linux", {"getconf": "echo glibc 2.38"}),
    ("Linux", {"getconf": "echo glibc 3.0"}),
    ("Linux", {"ldd": "echo 'ldd (Debian GLIBC 2.41-12) 2.41'"}),
    ("Darwin", {"sw_vers": "echo 13.0"}),
    ("Darwin", {"sw_vers": "echo 27.3"}),
    ("Darwin", {"uname": INTEL, "sysctl": "echo 1", "sw_vers": "echo 27.3"}),   # Apple Silicon, Terminal opened with Rosetta
    # What cannot be read never stops an install that may work.
    ("Linux", {}),
    ("Linux", {"getconf": "echo something else", "ldd": "echo no idea"}),
    ("Linux", {"getconf": "echo glibc unknown"}),
    ("Darwin", {}),
    ("Darwin", {"sw_vers": "echo 10.16"}),                                   # the answer a newer macOS gives to old programs
    ("FreeBSD", {}),
])
def test_a_computer_that_works_or_cannot_be_read_is_never_refused(tmp_path, system, answers):
    r, calls = _on(tmp_path, system, **answers)
    assert r.returncode == 0, r.stderr
    assert "uv tool install" in calls and "omna welcome" in calls


def test_the_readme_names_the_same_versions_as_the_installer():
    said = next(ln for ln in SCRIPT.read_text().splitlines() if "Omna works on" in ln)
    readme = (ROOT / "README.md").read_text()
    for works in ("Apple Silicon Mac with macOS 13 or newer", "Ubuntu 24.04 or newer", "glibc 2.38 or newer", "WSL"):
        assert works in said and works in readme


def test_without_internet_it_says_uv_could_not_be_installed(tmp_path):
    """Item 67: `curl | sh` ends well when curl fails, and the next step blamed Omna's own files."""
    r, calls = _on(tmp_path, "Darwin", uv=False, sw_vers="echo 15.0", curl="exit 6")
    assert r.returncode == 1 and "could not install uv" in r.stderr and "omna command" not in r.stderr
