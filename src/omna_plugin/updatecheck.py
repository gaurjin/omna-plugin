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
import sys
import time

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


def installed() -> str:
    return config.plugin_version()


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
