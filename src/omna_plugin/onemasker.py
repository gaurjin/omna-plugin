"""One masker per message (rebuild 2026-12-07, owner decision 18).

With both products on, a message Omna for Chrome checked is masked by the
extension only — in the chat box, before the page sends it — and the curl
command lets that message pass untouched. Any browser, not only Chrome.

The curl command tells by the MESSAGE, not by the app (Omna 1.20, bug 7).
Nothing a browser sends says which of its windows it came from, and a private
window, a Guest window or another profile has no extension: while the curl
command stepped aside for the whole app, those were masked by nobody. Two
things must both be true for it to step aside:

1. The browser's extension is alive: the app that sent the extension's signed
   check-in (once a minute, plugin-bridge.ts), still fresh, and switched on.
2. The extension said so for this message: each time it lets a message or a
   file go it tells the curl command (its signed record at /omna/record), and
   that word is there for this site — up to ``VOUCH_SECONDS`` before the
   request, or within ``VOUCH_WAIT_SECONDS`` after it.

Only on the sites the extension really runs on (sites.EXTENSION_SITES); on
every other listed website, e.g. Le Chat or Poe, the curl command still masks.

If the extension goes away (removed, switched off, browser restarted without
it), its check-ins stop and after ``FRESH_SECONDS`` nothing of that browser is
left to it any more.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections import deque

FRESH_SECONDS = 5 * 60      # the extension checks in every minute
_SEEN: dict[str, float] = {}
_LOCK = threading.Lock()

# The extension's records that mean "I let a message or a file go" (not
# "typed": a Hide click happens while the person is still writing).
VOUCH_KINDS = frozenset({"sent", "sent_as_is", "file", "file_name", "picture", "not_read"})
# A request this long after the extension's word is that message: the page's
# own work before it sends (ChatGPT's checks, an upload), then the title it
# makes from it. The same 20 s the message count already pairs them by
# (cli.CHROME_SEND_WINDOW_S).
VOUCH_SECONDS = 20.0
# The page's request can reach the curl command before the extension's word
# does (the extension's background page may have to wake up first). Waited for
# only when the curl command found something to hide.
VOUCH_WAIT_SECONDS = 1.5
# A message with nothing to hide goes on at once; whose record it is, is
# settled when the reply ends. By then a slow word (the extension's background
# page waking up) has had this long to arrive.
VOUCH_LATE_SECONDS = 5.0
_VOUCHED: dict[str, deque[float]] = {}


def saw(app: str | None, now: float | None = None) -> None:
    if not app:
        return
    with _LOCK:
        _SEEN[app] = time.monotonic() if now is None else now


def has_extension(app: str | None, now: float | None = None) -> bool:
    if not app:
        return False
    with _LOCK:
        t = _SEEN.get(app)
    return t is not None and ((time.monotonic() if now is None else now) - t) < FRESH_SECONDS


def browsers() -> list[str]:
    now = time.monotonic()
    with _LOCK:
        return sorted(a for a, t in _SEEN.items() if now - t < FRESH_SECONDS)


def forget(app: str | None = None) -> None:
    """Forget one browser (its extension said it is switched off), or all."""
    with _LOCK:
        if app is None:
            _SEEN.clear()
            _VOUCHED.clear()
        else:
            _SEEN.pop(app, None)


def vouch(site: str | None, now: float | None = None) -> None:
    """The extension's signed word: it just let a message or a file go on this site."""
    if not site:
        return
    with _LOCK:
        _VOUCHED.setdefault(site, deque(maxlen=64)).append(time.monotonic() if now is None else now)


def vouched(site: str | None, at: float | None = None, late: float | None = None) -> bool:
    """Did the extension say so for a request that arrived at ``at``? Its word
    counts from ``VOUCH_SECONDS`` before the request to ``late`` seconds after
    it (``VOUCH_WAIT_SECONDS`` unless given)."""
    if not site:
        return False
    at = time.monotonic() if at is None else at
    late = VOUCH_WAIT_SECONDS if late is None else late
    with _LOCK:
        return any(at - VOUCH_SECONDS <= t <= at + late for t in _VOUCHED.get(site, ()))


async def wait_vouched(site: str | None, at: float) -> bool:
    """The same, giving the extension's word ``VOUCH_WAIT_SECONDS`` to arrive."""
    while not vouched(site, at):
        if time.monotonic() >= at + VOUCH_WAIT_SECONDS:
            return False
        await asyncio.sleep(0.02)
    return True
