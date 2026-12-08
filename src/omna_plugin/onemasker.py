"""One masker per message (rebuild 2026-12-07, owner decision 18).

With both products on, a browser that has Omna's extension is masked by the
extension only — in the chat box, before the page sends it — and the curl
command lets that browser's website traffic pass untouched. Any browser, not
only Chrome: the browser is known by the app that sent the extension's own
check-in (once a minute, plugin-bridge.ts) or a request the extension tagged.

If the extension goes away (removed, switched off, browser restarted without
it), its check-ins stop and after ``FRESH_SECONDS`` the curl command masks that
browser again — never a gap longer than that.
"""

from __future__ import annotations

import threading
import time

FRESH_SECONDS = 5 * 60      # the extension checks in every minute
_SEEN: dict[str, float] = {}
_LOCK = threading.Lock()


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


def forget() -> None:
    with _LOCK:
        _SEEN.clear()
