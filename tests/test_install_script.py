"""install.sh, the script `curl … | sh` runs (architecture review, MASTER #178)."""

import os
import re
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "install.sh"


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
    assert f"uv tool install --force --python 3.12 omna-plugin=={version}" in calls
    assert "omna enroll --org Acme Inc --dept eng" in calls
    assert "curl" not in calls            # uv already there: nothing fetched


def test_the_uv_installer_is_pinned_too(tmp_path):
    text = SCRIPT.read_text()
    assert re.search(r"https://astral\.sh/uv/\$\{?UV_VERSION\}?/install\.sh", text)
    assert "https://astral.sh/uv/install.sh" not in text


def _run_installer(tmp_path, system: str):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("uv", "omna", "curl"):
        p = bin_dir / name
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o755)
    (bin_dir / "uname").write_text(f"#!/bin/sh\necho {system}\n")
    (bin_dir / "uname").chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    return subprocess.run(["sh", str(SCRIPT)], env=env, check=True, capture_output=True, text=True).stdout


def test_on_linux_the_welcome_does_not_talk_about_a_mac_or_apps_it_cannot_cover(tmp_path):
    """Reviewer B26 (2026-12-12): the Linux install said "this Mac" and listed desktop AI apps."""
    out = _run_installer(tmp_path, "Linux")
    assert "Omna is ON" in out
    assert "Mac" not in out and "desktop AI apps" not in out and "password" not in out


def test_on_a_mac_the_welcome_says_why_the_password_is_asked(tmp_path):
    out = _run_installer(tmp_path, "Darwin")
    assert "Mac will ask for your password" in out and "desktop AI apps" in out
