from __future__ import annotations

import subprocess
import time

from . import browsers


def _dq(value: str) -> str:
    """Escape a value for safe interpolation inside a double-quoted POSIX shell string.

    These strings end up in a batch run as ``sudo sh <script>`` — a network service
    name comes from ``networksetup -listallnetworkservices``, which a user can rename
    to almost anything, so it must never be trusted unescaped in a root-privileged
    shell command.
    """
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$")


def parse_services(text: str, *, include_disabled: bool = False) -> list[str]:
    """A disabled service is listed as ``*Name``. Setup skips it; uninstall takes it too,
    because a service switched off after `omna init` still holds Omna's setting."""
    out = []
    for line in text.splitlines()[1:]:
        line = line.strip()
        if line.startswith("*"):
            if not include_disabled:
                continue
            line = line[1:].strip()
        if line:
            out.append(line)
    return out


def list_services(*, include_disabled: bool = False) -> list[str]:
    r = subprocess.run(["networksetup", "-listallnetworkservices"], capture_output=True, text=True, check=False, timeout=5)
    return parse_services(r.stdout, include_disabled=include_disabled)


def pac_on_commands(services: list[str], pac_url: str) -> list[str]:
    cmds = []
    for s in services:
        cmds.append(f'networksetup -setautoproxyurl "{_dq(s)}" "{_dq(pac_url)}"')
        cmds.append(f'networksetup -setautoproxystate "{_dq(s)}" on')
    return cmds


def pac_off_commands(services: list[str]) -> list[str]:
    # Turning the state off alone leaves the PAC URL itself sitting in Network
    # settings (visible, though inert, in System Settings > Network > service >
    # Details > Proxies) — clear it too so uninstall leaves nothing to find.
    # It is cleared with a single space, never "": networksetup rejects an empty
    # URL with "The parameters were not valid." (#49, checked on macOS 2026-11-22).
    # Order matters: setting the URL turns auto-proxy back ON, so "off" must come
    # last (checked on a real Mac 2026-11-24: off-then-URL left "Enabled: Yes").
    cmds = []
    for s in services:
        cmds.append(f'networksetup -setautoproxyurl "{_dq(s)}" " "')
        cmds.append(f'networksetup -setautoproxystate "{_dq(s)}" off')
    return cmds


def current_pac(service: str) -> tuple[str, bool]:
    r = subprocess.run(["networksetup", "-getautoproxyurl", service], capture_output=True, text=True, check=False, timeout=5)
    url, enabled = "", False
    for line in r.stdout.splitlines():
        if line.startswith("URL:"):
            url = line[4:].strip()
        if line.startswith("Enabled:"):
            enabled = line.split(":", 1)[1].strip().lower() == "yes"
    return url, enabled


# ------------------------------------------------------------------ Pause
# Issue 17 (owner 2026-12-06): "Pause must mean NO traffic goes through Omna at
# all — exactly like uninstalled". Passing connections through unread (5e8abdd)
# still sent every AI page through Omna. So a Pause switches the Mac-wide
# auto-proxy OFF on each service that points at Omna, and the end of the Pause
# switches it back ON. Only the on/off state changes, never the URL, so nothing
# needs an admin password on an admin account (`-setautoproxystate` runs as
# the person). Where it fails, Pause falls back to the unread pass-through.
# Claude Code chats keep their own HTTPS_PROXY (claude_code.py) and are not
# touched: an open chat cannot be given a new proxy address.

OMNA_PAC_PATH = "/omna/proxy.pac"


def _aside_path():
    from .. import config

    return config.home() / "mac-wide-paused.json"


def stepped_aside() -> list[str]:
    """Services a Pause switched off and has not switched back on yet."""
    import json

    try:
        data = json.loads(_aside_path().read_text())
    except (OSError, ValueError):
        return []
    return [s for s in data if isinstance(s, str)] if isinstance(data, list) else []


def _save_aside(services: list[str]) -> None:
    import json
    import os

    p = _aside_path()
    if not services:
        try:
            p.unlink()
        except OSError:
            pass
        return
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(sorted(set(services))))
    os.replace(tmp, p)


def _set_state(service: str, state: str) -> bool:
    try:
        r = subprocess.run(["networksetup", "-setautoproxystate", service, state],
                           capture_output=True, text=True, check=False, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


class _Locked:
    """One process at a time reads-changes-writes the saved list (reviewer
    2026-12-06: the menu bar's Pause and the daemon's 5-second check could
    overwrite each other's list and leave a service off for good)."""

    def __enter__(self):
        import fcntl

        p = _aside_path().with_name("mac-wide-paused.lock")
        p.parent.mkdir(parents=True, exist_ok=True)
        self.f = open(p, "a")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        self.f.close()                     # closing releases the lock
        return False


def step_aside() -> dict:
    """Pause: switch auto-proxy OFF on every service that points at Omna.
    Saves the list first, so a crash halfway still knows what to switch back.
    ``{"off": [...], "failed": [...]}`` — failed: Omna's but could not be
    switched (e.g. a Mac account without admin rights); those keep the
    unread pass-through."""
    try:
        services = list_services(include_disabled=True)
    except (OSError, subprocess.SubprocessError):
        return {"off": [], "failed": ["?"]}
    failed: list[str] = []
    with _Locked():
        done = stepped_aside()
        for s in services:
            try:
                url, on = current_pac(s)
            except (OSError, subprocess.SubprocessError):
                continue
            if on and OMNA_PAC_PATH in url:
                _save_aside(done + [s])
                if _set_state(s, "off"):
                    done.append(s)
                else:
                    failed.append(s)
        _save_aside(done)
    return {"off": done, "failed": failed}


def come_back(unless=None) -> list[str]:
    """End of a Pause: switch auto-proxy back ON where the Pause switched it
    off — only where the URL is still Omna's (the person may have changed it).
    ``unless()`` is asked inside the lock: True (a new Pause began) = do nothing."""
    if not _aside_path().exists():
        return []                          # the usual case: nothing to do, no lock
    back, left = [], []
    with _Locked():
        if unless is not None and unless():
            return []
        for s in stepped_aside():
            try:
                url, on = current_pac(s)
            except (OSError, subprocess.SubprocessError):
                left.append(s)
                continue
            if on or OMNA_PAC_PATH not in url:
                continue                  # already on, or no longer ours: leave it
            (back if _set_state(s, "on") else left).append(s)
        _save_aside(left)
    if back:
        browsers.bring_back()
    return back


def call_apps_back(pac_url: str, *, gap: float = 2.0, sleep=time.sleep) -> list[str]:
    """After a start: switch Omna's auto-proxy off and on once. While Omna was
    away (update, changed setting, crash), open apps took the "; DIRECT" way and
    stay on it for minutes; only a changed setting makes them ask again (the
    owner's Claude app, 2026-12-25). ``gap``: macOS tells apps about a change
    late, and off-on in one moment looks like no change. The lock is held
    throughout, so nobody switches it back early; the saved list lets the next
    start repair a death halfway. Only services that are ON and point at THIS
    copy's address."""
    back = []
    with _Locked():
        before = stepped_aside()
        ours = [s for s in list_services() if current_pac(s) == (pac_url, True)]
        if not ours:
            return []
        _save_aside(before + ours)
        if any([_set_state(s, "off") for s in ours]):
            sleep(gap)
        # All of them, not only those that answered "off" in time; and only where
        # the address is still Omna's. The rest stays on the list for come_back.
        back = [s for s in ours if current_pac(s)[0] == pac_url and _set_state(s, "on")]
        _save_aside(before + [s for s in ours if s not in back])
    if back:
        browsers.bring_back()
    return back
