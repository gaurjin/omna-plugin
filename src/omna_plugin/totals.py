"""Running totals for the menu bar (rebuild 2026-12-07, owner decisions 14, 19, 22).

The menu bar used to re-read and decrypt the whole records file (50 MB on the
owner's Mac) every 4 seconds — the Mac ran hot with nothing typed. Now every
record that is written also updates this small file, and the menu bar reads
only this file, only when it changed.

The three counts (decision 19), for today:

* **Fields masked** — DIFFERENT private details, each once (a chat resends its
  history every turn): counted by the record's keyed value fingerprints.
* **Uploads protected** — files and pictures Omna checked and masked.
* **Sent as-is** — the person chose Send as-is, or Omna could not read it.

Each product counts what IT masked: the curl command's own records and Omna
for Chrome's records (handed over through /omna/record) both land here, and
never for the same message (decision 18), so the total is their sum.

No values here — fingerprints are keyed per computer (receipts.fingerprint_key),
the same as in the records.
"""

from __future__ import annotations

import json
import os
import threading
import time

from . import config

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


def _what(rec: dict) -> str | None:
    """One plain line for Recent: what was hidden. No file names (fast-masking
    question flagged for the owner, decision 22)."""
    if rec.get("files_unread") or (rec.get("kind") == "not_read") or "could-not-read" in str(rec.get("note") or ""):
        return "Sent as-is (could not read)"
    if rec.get("files") or rec.get("kind") in ("file", "picture"):
        return "File masked" if rec.get("kind") != "picture" else "Picture masked"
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
    with _LOCK:
        data = _load()
        if data is None or data.get("day") != day:
            keep = (data or {}).get("recent", [])
            data = _empty(day)
            data["recent"] = keep
        fps = set(data["fps"])
        for f in rec.get("finds") or []:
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
            elif rec.get("kind") == "not_read":
                data["as_is"] += 1
        else:
            data["uploads"] += int(rec.get("files") or 0)
            unread = int(rec.get("files_unread") or 0)
            if not unread and "could-not-read" in str(rec.get("note") or ""):
                unread = 1                       # a chat message Omna could not read (decision 20)
            data["as_is"] += unread
        what = _what(rec)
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
    return {
        "fields_masked": (len(data.get("fps") or []) + int(data.get("loose") or 0)) if fresh else 0,
        "uploads_protected": int(data.get("uploads") or 0) if fresh else 0,
        "sent_as_is": int(data.get("as_is") or 0) if fresh else 0,
        "recent": list(data.get("recent") or []),
    }


def clear_recent() -> None:
    with _LOCK:
        data = _load()
        if data is not None:
            data["recent"] = []
            _save(data)
