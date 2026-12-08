"""Pause: masking is OFF on purpose — said in red, written down, and it ends by itself.

A Pause keeps the proxy running and masks nothing (``masking_off``): every
request — an open Claude Code chat's included — goes to the AI as it is.
Until issue 16 (2026-12-03) a Pause STOPPED the proxy, which cut off every
Claude Code chat that was already open. ``omna stop`` still stops it.
Unmasked is what the person asked for when they clicked Pause — but it used to look
like a calm grey dot, leave nothing in the report, and last until somebody
remembered (security review 2026-11-11, finding 16; the old comment in
menubar.py even said "nothing is ever forwarded unmasked").

Owner decision: keep Pause, make it loud and short —
  * a red "NOT masking" state in the menu bar and in ``omna status``;
  * a line in the receipts when protection goes off and when it comes back
    (with how long it was off), counted in the report;
  * it ends by itself after 15 minutes.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time

from . import config, receipts
from .policy import Policy

PAUSE_SECONDS = 15 * 60

NOTE_PAUSED = "protection-paused"       # the menu bar's Pause: ends by itself
NOTE_STOPPED = "protection-stopped"     # `omna stop`: off until somebody starts it
NOTE_RESUMED = "protection-resumed"
NOTES = (NOTE_PAUSED, NOTE_STOPPED, NOTE_RESUMED)


def path():
    return config.home() / "paused.json"



def _sweep_leftovers(older_than: float = 60.0) -> None:
    """Files a process killed halfway through begin()/end() left behind
    (checker 2026-11-22: they block nothing, but would pile up forever)."""
    cutoff = time.time() - older_than
    for f in config.home().glob("paused.json.*"):
        try:
            if f.stat().st_mtime < cutoff:
                f.unlink()
        except OSError:
            pass


def _me() -> str:
    """A name no other process or thread uses right now."""
    return f"{os.getpid()}-{threading.get_ident()}"


def state() -> dict | None:
    """``{"since", "until", "by"}`` while protection is off on purpose, else None.
    ``until`` is 0 for an ``omna stop`` (no automatic end)."""
    try:
        data = json.loads(path().read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("since"), (int, float)):
        return None
    st = {"since": float(data["since"]), "until": float(data.get("until") or 0), "by": str(data.get("by") or "")}
    if data.get("forever") is True:
        st["forever"] = True
    return st


def _record(note: str, **extra) -> None:
    # Same rule as every other receipt: nothing is kept when the person
    # switched Local Reports off.
    if not Policy.load().reports_enabled:
        return
    try:
        receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "control", "route": "pause",
                         "host": "", "status": 0, "finds": [], "note": note, **extra})
    except OSError:
        pass


def _claude_code(step: str) -> None:
    """Issue 16: while protection is off, Claude Code goes straight to the AI
    instead of being cut off (claude_code.pause_wiring / resume_wiring).
    Never lets a settings-file problem stop a pause or a resume."""
    from . import claude_code

    try:
        getattr(claude_code, step)()
        # A resume that ran between our note and the blanking found nothing to
        # put back: protection is on again, so put it back now (reviewer 2026-12-03).
        if step == "pause_wiring" and state() is None:
            claude_code.resume_wiring()
    except Exception:  # noqa: BLE001
        pass


def begin(by: str = "menubar", now: float | None = None, seconds: int | None = PAUSE_SECONDS) -> dict:
    """Protection is going off on purpose. ``by="menubar"`` is a Pause (ends
    by itself after ``seconds``: 15 min or 1 h); anything else is a stop.

    ``seconds=None`` with ``by="menubar"``: "Until resumed" (owner decision 22,
    2026-12-07) — only the menu bar's own button sets it, the note says so
    (``forever``), and the menu bar shows it loudly until Resume."""
    have = state()
    if have and have["by"] == "menubar" and by != "menubar":
        return _pause_becomes_stop(have, by)
    if have:
        return have
    now = time.time() if now is None else now
    auto = by == "menubar"
    forever = auto and seconds is None
    st = {"since": now, "until": now + int(seconds) if auto and not forever else 0, "by": by}
    if forever:
        st["forever"] = True
    config.ensure_home()
    _sweep_leftovers()
    # #40: a temp file of its own (a shared one crashed one of two stoppers),
    # and os.link, which fails when the note already exists, so exactly one
    # process starts the pause and writes its receipt.
    tmp = path().with_name(f"paused.json.{_me()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(st))
    try:
        os.link(tmp, path())
    except FileExistsError:
        have = state()
        if have:
            return have               # another process started it a moment ago
        # An unreadable note (checker 2026-11-22): replace it, never pretend.
        os.replace(tmp, path())
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    if not auto:
        # Only a stop takes Omna away. A menu-bar Pause keeps it running and
        # forwarding (issue 16), so Claude Code's settings are left alone —
        # blanking them could outlive the Pause (reviewer 2026-12-03).
        _claude_code("pause_wiring")
        _record(NOTE_STOPPED)
        return st
    aside = _mac_wide("step_aside") or {}
    extra = {"auto_end_seconds": PAUSE_SECONDS}
    if aside.get("failed"):
        # Pause could not take Omna out of the Mac-wide setting: traffic still
        # passes through Omna, unread. Written down, never silent (reviewer).
        extra["mac_wide_not_switched"] = len(aside["failed"])
    _record(NOTE_PAUSED, **extra)
    return st


def _mac_wide(step: str):
    """Issue 17: a Pause takes Omna out of the way like an uninstall — the
    Mac-wide setting stops sending AI sites to Omna (mac/netproxy.step_aside),
    and is switched back on when the Pause ends (come_back). Never lets a
    network-settings problem stop a pause or a resume."""
    if sys.platform != "darwin":
        return None
    try:
        from .mac import netproxy

        if step == "come_back":
            return netproxy.come_back(unless=masking_off)
        return getattr(netproxy, step)()
    except Exception:  # noqa: BLE001
        return None


def keep_mac_wide_in_step() -> None:
    """Run by the daemon every few seconds: a Pause whose 15 minutes are over
    is ended (nobody else may be there to end it — no menu bar, no new Claude
    Code chat), and the Mac-wide setting is switched back on whenever no Pause
    is on. This is what brings Omna back if the process that paused it died."""
    if expired():
        end("auto")
    if not masking_off():
        _mac_wide("come_back")


def _pause_becomes_stop(have: dict, by: str) -> dict:
    """`omna stop` during a menu-bar Pause: the note becomes a stop, so the
    menu bar's crash recovery does not start Omna again (reviewer 2026-12-03)."""
    st = {"since": have["since"], "until": 0, "by": by}
    tmp = path().with_name(f"paused.json.{_me()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(st))
    os.replace(tmp, path())
    _claude_code("pause_wiring")
    _record(NOTE_STOPPED)
    return st


def end(why: str = "start", now: float | None = None) -> bool:
    """Protection is back. Writes how long it was off. False when nothing was paused."""
    have = state()
    if not have:
        _mac_wide("come_back")        # a leftover from a Pause whose note is gone
        return False
    now = time.time() if now is None else now
    # #40: claim the note by renaming it to a name of our own. On APFS two
    # processes deleting the same file can BOTH be told "deleted" (checker
    # 2026-11-22: 161 of 200 races); a rename has exactly one winner.
    claim = path().with_name(f"paused.json.{_me()}.ending")
    try:
        os.rename(path(), claim)
    except OSError:
        _mac_wide("come_back")
        return False                  # another process ended it and wrote the receipt
    # The length comes from the note we really claimed, not the earlier read:
    # another process may have ended that pause and started a new one since
    # (checker 2026-11-22, #40 problem A).
    try:
        since = float(json.loads(claim.read_text()).get("since", have["since"]))
    except (OSError, ValueError, TypeError, AttributeError):
        since = have["since"]
    try:
        claim.unlink()
    except OSError:
        pass
    _mac_wide("come_back")            # after the note is gone: the lock's check sees "not paused"
    _claude_code("resume_wiring")
    _record(NOTE_RESUMED, off_seconds=max(0, int(now - since)), why=why)
    return True


def expired(now: float | None = None) -> bool:
    """A Pause whose 15 minutes are over."""
    have = state()
    now = time.time() if now is None else now
    return bool(have and have["until"] and now >= have["until"])


def masking_off(now: float | None = None) -> bool:
    """Is a menu-bar Pause on right now? Then Omna keeps running but forwards
    everything as it is (issue 16: stopping the proxy cut off every Claude Code
    chat that was already open — it keeps its proxy address until it ends).
    Only a timed Pause counts, and only until its 15 minutes are over, so a
    leftover note can never switch masking off for good: when in doubt, mask."""
    have = state()
    now = time.time() if now is None else now
    if have and have["by"] == "menubar" and have.get("forever") is True:
        return True                 # "Until resumed", set only by the menu bar's button
    return bool(have and have["by"] == "menubar" and have["until"] and now < have["until"])


def seconds_left(now: float | None = None) -> int | None:
    """None: not paused, or paused until resumed."""
    have = state()
    if not have or not have["until"]:
        return None
    now = time.time() if now is None else now
    return max(0, int(have["until"] - now))


def minutes_left(now: float | None = None) -> int | None:
    have = state()
    if not have or not have["until"]:
        return None
    now = time.time() if now is None else now
    return max(0, int((have["until"] - now + 59) // 60))


def status_line() -> str | None:
    """For ``omna status`` while protection is off on purpose."""
    have = state()
    if not have:
        return None
    left = minutes_left()
    if left is None and have.get("forever") is True and have["by"] == "menubar":
        return ("proxy:        PAUSED until resumed — Omna is running but masks nothing: browsers, desktop apps, Claude Code "
                "and other coding tools go to the AI UNMASKED  → Resume in the menu bar, or `omna start -d`")
    if left is None:
        return ("proxy:        STOPPED on purpose — browsers, desktop apps and Claude Code go to the AI UNMASKED; "
                "other coding tools cannot connect  → `omna start -d`")
    return (f"proxy:        PAUSED — Omna is running but masks nothing: browsers, desktop apps, Claude Code and other coding tools go to the AI UNMASKED. "
            f"Resumes by itself in {left} min  → `omna start -d` to resume now")
