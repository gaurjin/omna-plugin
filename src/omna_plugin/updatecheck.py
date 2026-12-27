"""Is a newer Omna out? (open item 55, owner yes 2026-12-23)

Once a day, while Omna runs, it READS the install script of the latest
release (the public file on GitHub that the install line itself downloads
and runs) and takes the version number written in it: the version a fresh
install would get. Nothing is sent: no id, no version, no computer details,
no question in the address. (Like every download, the server sees an IP
address.)

The answer is kept in ``~/.omna/update.json``. `omna status` and the O menu
read only that small file, never the internet. Off, with everything else that
contacts Omna, by ``OMNA_NO_TELEMETRY=1`` or ``DO_NOT_TRACK=1``. A failed
check is silent: being offline must never break or slow anything.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

import httpx

from . import config, installping

# What omna.dev/cli/install.sh itself fetches and runs.
URL = "https://github.com/gaurjin/omna-plugin/releases/latest/download/install.sh"
TIMEOUT = 5.0
_PLAIN = re.compile(r"\d+(\.\d+){1,2}")


def _path():
    return config.home() / "update.json"


def update_line() -> str:
    """The one line that updates this copy. The Homebrew build is updated by
    Homebrew: the install line would put a second copy beside it."""
    return "brew upgrade omna" if getattr(sys, "frozen", False) else "curl -fsSL https://omna.dev/cli/install.sh | bash"


def finish_line() -> str:
    """The one line that finishes an update that stopped half-way (item 68). The install line
    also repairs files that were only partly copied. `brew upgrade` does nothing the
    second time; there only the setup is left."""
    return "omna init" if getattr(sys, "frozen", False) else update_line()


def installed() -> str:
    """The version on disk now, which after an update is not the one this program started as."""
    if getattr(sys, "frozen", False):
        # Homebrew: .../Caskroom/omna/1.24/omna/omna, one folder per version.
        there = Path(sys.executable).resolve().parents[2]
        found = [p.parent.parent.name for p in there.glob("*/omna/omna") if _numbers(p.parent.parent.name)]
        if found:
            return max(found, key=_numbers)
    return config.plugin_version()


def older_running(h: dict | None, than: str) -> str | None:
    """The version of the running service (its health answer) when it is OLDER than
    ``than``, else None. Only when both numbers are known."""
    running = (h or {}).get("plugin")
    mine, its = _numbers(than), _numbers(running)
    return running if mine and its and its < mine else None


# An update at work: uv copying the files, or the setup (it waits for the Mac password, then
# replaces the old copy). Never a program that merely mentions them.
_AT_WORK = re.compile(r"^\S*uv tool install .*omna-plugin|/omna init(?: --\S+(?: \d+)?)*$", re.M)


def not_finished(h: dict | None) -> str | None:
    """The old version that still runs because an update stopped half-way (item 68: Terminal
    closed at the password question), or None. An update still at work is not that."""
    running = older_running(h, installed())
    if not running:
        return None
    try:
        programs = subprocess.run(["ps", "-axo", "command="], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return None if _AT_WORK.search(programs) else running


def _numbers(v) -> tuple[int, ...] | None:
    return tuple(int(n) for n in v.split(".")) if isinstance(v, str) and _PLAIN.fullmatch(v) else None


def check() -> str | None:
    """Read the newest version number and save it. None when it could not be read. Never raises."""
    if installping._off():
        return None
    try:
        r = httpx.get(URL, headers={"user-agent": "omna"}, timeout=TIMEOUT, follow_redirects=True)
        r.raise_for_status()
        m = re.search(r'^OMNA_VERSION="(\d+(?:\.\d+){1,2})"\s*$', r.text[:20_000], re.M)
        if not m:
            return None
        config.ensure_home()
        _path().write_text(json.dumps({"latest": m[1], "checked": int(time.time())}))
        return m[1]
    except Exception:  # noqa: BLE001 - offline, a strange answer, a full disk: nothing shows, nothing breaks
        return None


def available() -> str | None:
    """The newer version to offer, or None: on the newest version, or nothing known."""
    try:
        latest = json.loads(_path().read_text()).get("latest")
        new, mine = _numbers(latest), _numbers(installed())
    except (OSError, ValueError, AttributeError):
        return None
    return latest if new and mine and new > mine else None


def start_daily_loop(interval: float = 86_400.0, first_delay: float = 90.0) -> None:
    """Background thread for the running proxy: one read soon after start, then once a day."""
    import threading

    if installping._off():      # also keeps test runs from ever starting it
        return

    def _loop() -> None:
        time.sleep(first_delay)
        while True:
            check()
            time.sleep(interval)

    threading.Thread(target=_loop, name="omna-update-check", daemon=True).start()
