"""Running totals for the menu bar (rebuild 2026-12-07, owner decisions 14, 19, 22).

The menu bar used to re-read and decrypt the whole records file (50 MB on the
owner's Mac) every 4 seconds — the Mac ran hot with nothing typed. Now every
record that is written also updates this small file, and the menu bar reads
only this file, only when it changed.

The three counts (decision 19), for today:

* **Fields masked** — every copy the person sent (``receipts.sent_in``); a chat
  resends its history every turn, and that adds nothing.
* **Uploads protected** — files and pictures Omna checked and masked.
* **Sent as-is** — the person chose Send as-is, or Omna could not read it.

Each product counts what IT masked: the curl command's own records and Omna
for Chrome's records (handed over through /omna/record) both land here, and
never for the same message (decision 18), so the total is their sum.

No values here — fingerprints are keyed per computer (receipts.fingerprint_key),
the same as in the records.
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
import time
from contextlib import contextmanager

from . import config, receipts

RECENT_MAX = 10
_LOCK = threading.Lock()
_CACHE: dict = {"stamp": None, "data": None}

_SECRET_WORDS = {"API_KEY": "API key", "AWS": "AWS key", "PASSWORD": "Password", "TOKEN": "Token",
                 "PRIVATE_KEY": "Private key"}
_PII_WORDS = {"EMAIL": "Email", "PERSON": "Name", "PHONE": "Phone number", "ADDRESS": "Address",
              "GOV_ID": "ID number", "FINANCIAL": "Bank or card number", "HEALTH": "Health detail",
              "EMPLOYMENT": "Work detail", "DIGITAL": "Online ID", "BIRTH": "Birth date"}
_APP_WORDS = {"api": "Coding tool", "chrome": "Chrome"}


def path():
    return config.home() / "totals.json"


def _empty(day: str) -> dict:
    return {"day": day, "fps": [], "loose": 0, "uploads": 0, "as_is": 0, "recent": []}


def _load() -> dict | None:
    try:
        data = json.loads(path().read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _save(data: dict) -> None:
    config.ensure_home()
    p = path()
    tmp = p.with_suffix(".json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, separators=(",", ":"))
    os.replace(tmp, p)


@contextmanager
def _process_lock():
    """Serialize the read-modify-write cycle across Omna processes."""
    lock_path = path().with_name("totals.lock")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def _what(rec: dict) -> str | None:
    """One plain line for Recent: what was hidden. No file names (fast-masking
    question flagged for the owner, decision 22)."""
    if rec.get("kind") == "sent_as_is":
        return "Sent as-is (your choice)"
    if "uploads-off" in str(rec.get("note") or ""):
        return "File sent as-is (File uploads off)"
    if rec.get("files_unread") or (rec.get("kind") == "not_read") or "could-not-read" in str(rec.get("note") or ""):
        return "Sent as-is (could not read)"
    if rec.get("files") or rec.get("kind") in ("file", "picture"):
        word = "Picture" if rec.get("kind") == "picture" else "File"
        # Golden chart (2026-12-14): a clean file still counts; say what happened.
        return f"{word} masked" if rec.get("finds") or rec.get("masked") else f"{word} checked"
    masked = rec.get("masked") or {}
    if not isinstance(masked, dict) or not masked:
        return None
    kind = max(masked, key=lambda k: masked[k] if isinstance(masked[k], int) else 0)
    for key, word in _SECRET_WORDS.items():
        if key in kind:
            return f"{word} hidden"
    if (rec.get("secrets") or 0) > 0 and kind not in _PII_WORDS:
        return "Secret hidden"
    return f"{_PII_WORDS.get(kind, 'Private detail')} hidden"


def add(rec: dict) -> None:
    """Take in one record just written (receipts.append calls this)."""
    if rec.get("door") == "control":
        return                                   # a Pause's own start/end line
    day = str(rec.get("ts") or time.strftime("%Y-%m-%dT"))[:10]
    config.ensure_home()
    with _LOCK, _process_lock():
        data = _load()
        if data is None or data.get("day") != day:
            keep = (data or {}).get("recent", [])
            data = _empty(day)
            data["recent"] = keep
        fps = set(data["fps"])
        before, loose_before = len(fps), data["loose"]
        sent = receipts.sent_in(rec)
        data["loose"] += sum(f["n"] for f in sent or [])
        for f in (rec.get("finds") or []) if sent is None else []:
            if not isinstance(f, dict):
                continue
            got = f.get("fp")
            if isinstance(got, str):
                got = [got]
            if got:
                fps.update(str(x) for x in got)
            elif isinstance(f.get("n"), int) and f["n"] > 0:
                data["loose"] += f["n"]
        data["fps"] = sorted(fps)
        if rec.get("product") == "chrome":
            if rec.get("kind") in ("file", "picture"):
                data["uploads"] += 1
        else:
            data["uploads"] += int(rec.get("files") or 0)
        # One rule with the report (issue 10); a Chrome Send as-is click counts (issue 16).
        data["as_is"] += receipts.as_is_count(rec)
        what = _what(rec)
        # Issue 8 (2026-12-08): a chat resends its whole history every turn, so a
        # name hidden an hour ago came back into Recent seconds after Clear.
        # A line is added only when this message brought something NEW today:
        # a new detail, a file, or something sent as-is.
        brought_new = len(fps) > before or data["loose"] > loose_before
        if what and not brought_new and what.endswith(" hidden"):
            what = None
        if what:
            app = rec.get("app") or _APP_WORDS.get(str(rec.get("door")), "") or str(rec.get("host") or "")
            if rec.get("product") == "chrome":
                app = str(rec.get("host") or "Chrome")
            data["recent"] = ([{"what": what, "app": app, "at": int(time.time())}] + data["recent"])[:RECENT_MAX]
        _save(data)


def read() -> dict:
    """Today's three counts + Recent, from the small file — re-read only when it
    changed. Never touches the records file."""
    today = time.strftime("%Y-%m-%d")
    try:
        st = path().stat()
        stamp = (st.st_mtime_ns, st.st_size)
    except OSError:
        stamp = None
    if stamp != _CACHE["stamp"]:
        _CACHE.update(stamp=stamp, data=_load())
    data = _CACHE["data"] or _empty(today)
    fresh = data.get("day") == today
    now = _counts(data) if fresh else (0, 0, 0)
    base = data.get("cleared") if fresh and isinstance(data.get("cleared"), list) else [0, 0, 0]
    shown = [max(0, n - int(b or 0)) for n, b in zip(now, base)]
    return {
        "fields_masked": shown[0],
        "uploads_protected": shown[1],
        "sent_as_is": shown[2],
        "recent": list(data.get("recent") or []),
    }


def _counts(data: dict) -> tuple[int, int, int]:
    return (len(data.get("fps") or []) + int(data.get("loose") or 0),
            int(data.get("uploads") or 0), int(data.get("as_is") or 0))


def clear_recent() -> None:
    """The menu bar's Clear (owner 2026-12-09): empties Recent and starts the
    three numbers again from 0. Only the panel's view: the records and the
    proof report keep everything, and a detail already seen today (a chat
    resends its history) still does not count twice."""
    config.ensure_home()
    with _LOCK, _process_lock():
        data = _load()
        if data is not None:
            data["recent"] = []
            data["cleared"] = list(_counts(data))
            _save(data)
