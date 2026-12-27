"""Browsers that were already open when Omna went on (open item 77).

Safari, DuckDuckGo and Orion keep one background program for all their internet
traffic, and it reads the Mac's settings anew only when it starts. So each time
the Mac-wide setting goes on, ``bring_back()`` ends that program (owner
2026-12-27: by itself, no click). macOS starts a fresh one at once; windows, tabs
and typed text stay, an answer or upload running at that moment may stop. Where
it could not be ended, every screen names the browser, and the menu has one
button, ``reconnect()``.
"""

from __future__ import annotations

import ctypes
import errno
import json
import os
import signal
import time
from pathlib import Path

from .. import config

HELPER = "com.apple.WebKit.Networking"
BROWSERS = ("Safari", "DuckDuckGo", "Orion")


def _path() -> Path:
    return config.home() / "around.json"


def _pids() -> list[int]:
    """Every running program's number."""
    try:
        ask = ctypes.CDLL(None).proc_listallpids
    except (AttributeError, OSError):
        return []
    found = (ctypes.c_int * 100_000)()            # macOS runs a few thousand at most
    n = ask(found, ctypes.c_int(ctypes.sizeof(found)))
    return [p for p in found[:max(n, 0)] if p > 0]


def _program(pid: int) -> str | None:
    """The path of a running program, "" when it is gone, None when macOS does not say.
    Asked directly: the menu looks every 10 seconds, and starting `ps` each time costs more."""
    try:
        ask = ctypes.CDLL(None, use_errno=True).proc_pidpath
    except (AttributeError, OSError):
        return None
    path = ctypes.create_string_buffer(4096)
    if ask(ctypes.c_int(pid), path, ctypes.c_uint32(len(path))) > 0:
        return os.fsdecode(path.value)
    return "" if ctypes.get_errno() == errno.ESRCH else None


def _owner(pid: int) -> str:
    """The app a helper works for ("Safari"), or "" when macOS does not say."""
    try:
        ask = ctypes.CDLL(None).responsibility_get_pid_responsible_for_pid
    except (AttributeError, OSError):
        return ""
    ask.argtypes, ask.restype = [ctypes.c_int], ctypes.c_int
    return Path(_program(ask(pid)) or "").name


def _is_helper(pid: int, app: str) -> bool | None:
    """Still this browser's helper? macOS gives a number to another program later. None = could not ask."""
    path = _program(pid)
    return None if path is None else path.endswith(HELPER) and _owner(pid) == app


def open_now() -> dict[str, list[int]]:
    """These browsers, when open, with their helpers."""
    found: dict[str, list[int]] = {}
    for pid in _pids():
        if (_program(pid) or "").endswith(HELPER) and (app := _owner(pid)) in BROWSERS:
            found.setdefault(app, []).append(pid)
    return found


def note() -> dict[str, list[int]]:
    """Remember the browsers that are open now: they were before the setting went on."""
    found = open_now()
    try:
        if found:
            config.ensure_home()
            _path().write_text(json.dumps(found))
        else:
            _path().unlink(missing_ok=True)
    except OSError:
        pass                                      # a full disk must not stop Omna from going on
    return found


def _still_open() -> dict[str, list[int]]:
    try:
        saved = json.loads(_path().read_text())
        found = {str(app): [int(p) for p in pids if _is_helper(int(p), app) is not False] for app, pids in saved.items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}
    found = {app: pids for app, pids in found.items() if pids}
    if not found:
        try:
            _path().unlink(missing_ok=True)
        except OSError:
            pass
    return found


def around() -> list[str]:
    """The browsers still open since before Omna went on."""
    return sorted(_still_open())


def said(apps: list[str]) -> str:
    """The one sentence every screen uses."""
    names = " and ".join([", ".join(apps[:-1]), apps[-1]] if len(apps) > 1 else apps)
    return f"{names} {'were' if len(apps) > 1 else 'was'} open while Omna was off. Messages there may not be hidden."


def button(apps: list[str]) -> str:
    return "Reconnect " + " and ".join(apps)


def bring_back() -> None:
    """The Mac-wide setting just went on: reconnect the browsers that were open before."""
    _end(note())


def reconnect() -> list[str]:
    """The button, where bring_back could not."""
    return _end(_still_open())


def _end(helpers: dict[str, list[int]]) -> list[str]:
    """End these helpers; each browser gets a fresh one."""
    done = []
    for app, pids in helpers.items():
        for pid in pids:
            if not _is_helper(pid, app):
                continue
            try:
                os.kill(pid, signal.SIGKILL)      # it ignores the polite signal
            except (ProcessLookupError, PermissionError):
                continue
            done.append((pid, app))
    for _ in range(20):                           # gone within a moment; at most 1 second
        if not any(_is_helper(pid, app) for pid, app in done):
            break
        time.sleep(0.05)
    return sorted({app for _, app in done})
