"""Local, hash-chained receipts: one line per request, counts only, never values.

Each record carries ``prev`` (the previous record's hash) and ``hash``
(SHA-256 over ``prev`` + the canonical JSON of the record without ``hash``).
Editing or deleting a line in the middle breaks the chain, which
``verify()`` reports. This is the free, local seed of the paid evidence report.

**At rest:** each line is sealed individually with AES-256-GCM (key in the
macOS Keychain, its own key — not the registry's, so ``omna forget`` cannot
make the evidence trail unreadable). Per-LINE rather than whole-file because
the file is append-only and rewriting it on every request would be both slow
and a chance to corrupt the chain.

There are no real values in a receipt, so why bother? Because "counts only" is
still your working day: which AI tools you use, which providers, when, how
much. That is worth the same protection as the dashboard (#134).

The chain is computed over the DECRYPTED record, so ``verify()`` is unchanged
and an old plaintext file keeps verifying — ``_iter`` reads both forms.

**One record format for both products (MASTER #184, format 1).** The curl
command and Omna for Chrome write the same record, built from the masking
engine's (omna-pii-mask) L6 events — never from counters of their own:

* ``v`` 1, ``ts``, ``product`` ("curl" | "chrome"), ``engine`` (the masking
  engine's build fingerprint);
* ``finds``: the L6 events grouped — one item per (entity, layer, risk,
  action) with ``n`` (how many) and ``fp`` (the distinct value fingerprints,
  keyed per computer, sorted; see ``fingerprint_key``). Never a value;
* the totals a report shows (``masked`` per kind, ``secrets``, ``pii``,
  ``by_layer``) are WORKED OUT from ``finds`` (``totals_of``), so they cannot
  drift from what was found;
* ``keyed`` 1 (open item 88): this record's ``hash`` is HMAC-SHA256 with a key
  from the Keychain (``_chain_key``) over the same bytes, so someone without
  that key cannot give a changed record a matching code. Records written
  before Omna 1.25, and on a computer with no Keychain, have no ``keyed`` and
  keep the plain code below;
* ``prev`` / ``hash``: SHA-256 over ``prev`` + the canonical JSON (sorted
  keys, no spaces, non-ASCII escaped as backslash-u + 4 hex — Python's ``json.dumps``
  default) of the record without ``hash``. No floats anywhere in a record, so
  every language writes the same bytes. ``tests/fixtures/record_vectors.json``
  is shared with Omna for Chrome's tests: both must produce these hashes.

Omna for Chrome hands its records to ``POST /omna/record`` while the curl
command runs; they join this chain as ``product: "chrome"``, door "chrome".
"""

from __future__ import annotations

import atexit
import fcntl
import hashlib
import hmac
import json
import os
import re
import threading
import time
from collections import deque
from contextlib import contextmanager
from datetime import date, timedelta
from pathlib import Path
from typing import Iterator

from . import config, vault

GENESIS = "0" * 64

# The daemon runs the API door and the system door on separate OS threads
# sharing one Pipeline; both can call append() at once. This guards the
# read-last_hash-then-write sequence so the chain never forks.
_LOCK = threading.Lock()

# What one receipt costs (architecture review, MASTER #178): finding the last
# hash decrypted EVERY earlier line, and the key was fetched from the Keychain
# (a separate program) for every request — the curl command got slower with
# every request it had ever handled. Now the chain head is remembered with the
# file's size and time; if another program appended since, only the file's
# last lines are read. The key is fetched once per receipts file.
_HEAD: dict[str, tuple[tuple[int, int], str]] = {}   # path -> (stamp, last hash)
_KEYS: dict[str, bytes | None] = {}
_TAIL_BYTES = 64 * 1024

# Reading the log on a worker thread while the proxy's loop masks (#208).
# Python lets one thread run at a time. A reader that goes back to the disk
# every few lines hands that turn over and takes it straight back, and the
# loop, woken each time for nothing, never gets to ask for it: measured, the
# loop went 0.6 s without running while a 20,000-line log was read 8 KB at a
# time. So the log is read in large pieces. And a long read that says it runs
# beside the loop (``beside_the_loop``) stops for a moment every few lines, so
# a message being masked waits milliseconds for its turn, not the read's end.
_READ_BUFFER = 1024 * 1024
_BREATHE_EVERY = 128
_BREATHE_SECONDS = 0.001
_BESIDE_THE_LOOP = threading.local()


@contextmanager
def beside_the_loop():
    """Around a long read on a worker thread of the running proxy: the read
    gives way to the loop that masks. Commands (`omna report`, `omna log`)
    have no loop to give way to and read at full speed."""
    _BESIDE_THE_LOOP.on = True
    try:
        yield
    finally:
        _BESIDE_THE_LOOP.on = False


def _breathe(n: int) -> None:
    """Called once per line read."""
    if n % _BREATHE_EVERY == 0 and getattr(_BESIDE_THE_LOOP, "on", False):
        time.sleep(_BREATHE_SECONDS)


FORMAT = 1

# The secret behind every L6 value fingerprint on this computer (#184). An
# unkeyed hash of a short value (a 9-digit ID) can be reversed by hashing every
# possible value; keyed, it cannot without this key. Derived from the receipts
# key (Keychain) so there is nothing new to store; without a Keychain, a
# random key file next to the receipts (0600).
_FP_KEYS: dict[str, bytes] = {}


def fingerprint_key() -> bytes:
    home = str(config.home())
    if home in _FP_KEYS:
        return _FP_KEYS[home]
    base = _key(cached=True)
    if base:
        key = hmac.new(base, b"omna-l6-fingerprint-v1", hashlib.sha256).digest()
    else:
        config.ensure_home()
        path = config.home() / "fingerprint.key"
        try:
            key = path.read_bytes()
        except OSError:
            key = b""
        if len(key) != 32:
            key = os.urandom(32)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(key)
    _FP_KEYS[home] = key
    return key


_FIND_KEYS = ("entity", "layer", "risk", "action")


def finds_of(events: list[dict], action: str | None = None) -> list[dict]:
    """Group L6 events (the masking engine's ``mask()["audit"]`` items, or
    ``detect()`` spans, which carry the same fields) into a record's ``finds``.
    ``action`` overrides the engine's (a picture's values are blacked out)."""
    groups: dict[tuple, dict] = {}
    for e in events:
        k = (str(e.get("entity", "")), str(e.get("layer", "")), str(e.get("risk", "")),
             action or str(e.get("action", "")))
        g = groups.setdefault(k, {"n": 0, "fp": set()})
        g["n"] += 1
        if e.get("span_hash"):
            g["fp"].add(str(e["span_hash"]))
    return [dict(zip(_FIND_KEYS, k), n=g["n"], fp=sorted(g["fp"])) for k, g in sorted(groups.items())]


def merge_finds(*lists: list[dict]) -> list[dict]:
    groups: dict[tuple, dict] = {}
    for items in lists:
        for f in items:
            k = (*(f[x] for x in _FIND_KEYS), f.get("from", ""), f.get("msg", ""))
            g = groups.setdefault(k, {"n": 0, "fp": set()})
            g["n"] += int(f["n"])
            g["fp"].update(f.get("fp") or ())
    return [{**dict(zip(_FIND_KEYS, k), n=g["n"], fp=sorted(g["fp"])), **_where(*k[-2:])} for k, g in sorted(groups.items())]


def _where(source: str, msg: str) -> dict:
    return {**({"from": source} if source else {}), **({"msg": msg} if msg else {})}


def sent_of(finds: list[dict], source: str = "typed") -> list[dict]:
    """A record's ``sent``: how many copies the person sent, per kind and layer,
    and where they came from ("typed", "file", "helper", "Gmail" …; ``source``
    when the find does not say). ``msg``: the message it belongs to, when that
    is not the record's own (a message typed while the agent works)."""
    n: dict[tuple, int] = {}
    for f in finds:
        k = (f["entity"], f["layer"], f.get("from") or source, f.get("msg", ""))
        n[k] = n.get(k, 0) + int(f["n"])
    return [{"entity": e, "layer": layer, "n": v, **_where(src, msg)} for (e, layer, src, msg), v in sorted(n.items())]


def sent_in(rec: dict) -> list[dict] | None:
    """The ONE rule behind "Fields masked" on every screen (the flowchart, owner
    2026-12-21, open item 50): every copy the person sent. None = a record made
    before 1.21, which does not say; each screen counts those as it always did,
    each detail once."""
    sent = rec.get("sent")
    if not isinstance(sent, list):
        return None
    return [f for f in sent if isinstance(f, dict) and isinstance(f.get("n"), int) and f["n"] > 0]


def new_message(rec: dict, seen: set[str]) -> bool:
    """Is this the first record of a message the person sent? One message is
    many requests of an agent and its helpers (the numbers flowchart). A record
    that names no message (before 1.21, a website) is one of its own."""
    msg = rec.get("msg")
    if not isinstance(msg, str) or not msg:
        return True
    if msg in seen:
        return False
    seen.add(msg)
    return True


def totals_of(finds: list[dict]) -> dict:
    """The totals a record shows, worked out from its finds. A secret is what
    the secrets layer (L2) caught — the rule the curl command always used."""
    masked: dict[str, int] = {}
    by_layer: dict[str, int] = {}
    secrets = pii = 0
    for f in finds:
        n = int(f["n"])
        masked[f["entity"]] = masked.get(f["entity"], 0) + n
        by_layer[f["layer"]] = by_layer.get(f["layer"], 0) + n
        if f["layer"] == "L2":
            secrets += n
        else:
            pii += n
    return {"masked": masked, "secrets": secrets, "pii": pii, "by_layer": by_layer}


def valid_finds(value) -> list[dict] | None:
    """``finds`` from an untrusted sender (Omna for Chrome over a local port),
    or None when the shape is anything but exact."""
    if not isinstance(value, list) or len(value) > 500:
        return None
    out = []
    for f in value:
        if not isinstance(f, dict) or set(f) != {*_FIND_KEYS, "n", "fp"}:
            return None
        if not all(isinstance(f[k], str) and 0 < len(f[k]) <= 64 for k in _FIND_KEYS):
            return None
        if not isinstance(f["n"], int) or isinstance(f["n"], bool) or not 0 < f["n"] <= 1_000_000:
            return None
        fp = f["fp"]
        if (not isinstance(fp, list) or len(fp) > 1000
                or not all(isinstance(x, str) and len(x) == 16 and all(c in "0123456789abcdef" for c in x) for x in fp)):
            return None
        out.append({**{k: f[k] for k in _FIND_KEYS}, "n": f["n"], "fp": sorted(set(fp))})
    return merge_finds(out)


def valid_kinds(value) -> dict[str, int] | None:
    """An untrusted {"EMAIL": 2}, checked exactly; None = not one."""
    if not isinstance(value, dict) or not 0 < len(value) <= 50:
        return None
    if not all(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", str(k)) and isinstance(n, int) and not isinstance(n, bool)
               and 0 < n <= 1_000_000 for k, n in value.items()):
        return None
    return dict(value)


def _canonical(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _hash(prev: str, rec: dict, key: bytes | None = None) -> str:
    """A record's code. With ``key`` (open item 88) only this computer can make it."""
    data = (prev + _canonical(rec)).encode()
    return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()


def _chain_key(key: bytes | None) -> bytes | None:
    """The key behind every new record's code, derived from the receipts key
    (Keychain) like the fingerprint key, so there is nothing new to store and
    an uninstall keeps it. No Keychain: no key, plain codes as before."""
    return hmac.new(key, b"omna-record-chain-v1", hashlib.sha256).digest() if key else None


def _key(cached: bool = False) -> bytes | None:
    """The receipts key. ``cached``: the writing path, which asks the Keychain
    once per file; reading always asks, so a deleted key shows as unreadable."""
    path = str(config.receipts_path())
    if not cached:
        return vault.load_key(create=True, account=vault.RECEIPTS_ACCOUNT)
    if path not in _KEYS:
        _KEYS[path] = vault.load_key(create=True, account=vault.RECEIPTS_ACCOUNT)
    return _KEYS[path]


def _stamp(path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


# A new file each month (owner 2026-12-22): receipts.jsonl is the first one, and
# stays where and as it is; then receipts-2027-01.jsonl and so on. One chain runs
# through all of them: a file's first receipt holds the last fingerprint of the
# file before it.
_MONTH_FILE = re.compile(r"receipts-(\d{4}-\d{2})\.jsonl")


def _month() -> str:
    return time.strftime("%Y-%m")


def files(since: date | None = None) -> list[Path]:
    """The receipts files, oldest first. ``since`` leaves out the ones last
    written before that day (two days' room for a change of time zone)."""
    first = config.receipts_path()
    months = sorted(p for p in first.parent.glob("receipts-*.jsonl") if _MONTH_FILE.fullmatch(p.name))
    out = [p for p in (first, *months) if p.exists()]
    if since is None:
        return out
    return [p for p in out if (st := _stamp(p)) and date.fromtimestamp(st[0] / 1e9) >= since - timedelta(days=2)]


def stamp() -> tuple:
    """Changes whenever a receipt is written, in any file."""
    return tuple((str(p), _stamp(p)) for p in files())


def _file_to_write() -> Path:
    """This month's file. Never an older file than the newest one, whatever the
    clock says; the first file's month is the month it was last written in."""
    first, month = config.receipts_path(), _month()
    newest = files()[-1:] or [first]
    name = _MONTH_FILE.fullmatch(newest[0].name)
    st = _stamp(newest[0])
    if name:
        last = name[1]
    elif st and st[1]:
        last = time.strftime("%Y-%m", time.localtime(st[0] / 1e9))
    else:
        last = month
    return first.with_name(f"receipts-{month}.jsonl") if month > last else newest[0]


def _open_line(line: str, key: bytes | None) -> dict:
    if vault.is_sealed(line):
        try:
            return vault.open_sealed(line, key)
        except vault.RegistryLocked:
            return {"_corrupt": "sealed line could not be opened"}
    try:
        return json.loads(line)
    except ValueError:
        return {"_corrupt": line}


def _in_window(rec: dict, since: date | None, until: date | None) -> bool:
    """Is this receipt's local date inside ``since``..``until`` (#195)?

    Both ends are whole days, included: ``--since 2026-12-10 --until
    2026-12-12`` means all of the 10th, 11th and 12th. The date is the one
    written in the file — timestamps carry the machine's local offset
    (``2026-12-12T09:14:02+0530``), so the first ten characters are the
    local day the person saw, with no time-zone conversion. A receipt with
    no readable date cannot be placed in a window, so it is left out of a
    filtered listing (it still counts everywhere else, e.g. ``verify()``).
    """
    if since is None and until is None:
        return True
    try:
        day = date.fromisoformat(str(rec.get("ts", ""))[:10])
    except ValueError:
        return False
    return (since is None or day >= since) and (until is None or day <= until)


def _iter(path, since: date | None = None, until: date | None = None) -> Iterator[dict]:
    """Every record, sealed or plaintext.

    Reads both forms so a file written before encryption existed keeps working
    and keeps verifying. A line we cannot open is surfaced as ``_corrupt``, the
    same as unparseable JSON, so `verify()` reports it instead of skipping it —
    a receipt you cannot read is exactly as bad as one that was tampered with.

    ``since``/``until`` (#195) keep only receipts whose local date is in that
    window; with neither given, every record is yielded, as before. Callers
    that check the chain (``verify()``, ``bad_receipts()``) never pass a
    window: the chain is checked whole or not at all.
    """
    if not path.exists():
        return
    key = None
    key_loaded = False
    with open(path, "r", encoding="utf-8", buffering=_READ_BUFFER) as f:
        for n, line in enumerate(f, 1):
            _breathe(n)
            line = line.strip()
            if not line:
                continue
            if vault.is_sealed(line) and not key_loaded:
                key, key_loaded = _key(), True
            rec = _open_line(line, key)
            if _in_window(rec, since, until):
                yield rec


def _iter_all(since: date | None = None, until: date | None = None) -> Iterator[dict]:
    """Every record of every file, oldest first."""
    for path in files(since):
        yield from _iter(path, since, until)


def _scan_last_hash(path) -> str:
    """The hash of the last record that has one, reading the file from its end."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - _TAIL_BYTES))
            chunk = f.read()
    except OSError:
        return GENESIS
    lines = chunk.decode("utf-8", "replace").splitlines()
    if size > _TAIL_BYTES:
        lines = lines[1:]   # the first one may be cut in half
    key = None
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        if key is None and vault.is_sealed(line):
            key = _key(cached=True)
        h = _open_line(line, key).get("hash")
        if h:
            return h
    if size > _TAIL_BYTES:
        h = GENESIS   # nothing usable at the end: the slow, whole-file answer
        for rec in _iter(path):
            h = rec.get("hash", h)
        return h
    return GENESIS


def _ends_mid_line(path) -> bool:
    try:
        with open(path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            return f.read(1) != b"\n"
    except OSError:          # empty or missing file
        return False


def chain_start() -> str:
    """Where this computer's chain starts: the last fingerprint saved in the
    Keychain by an earlier uninstall (decision 17), or GENESIS."""
    return vault.load_anchor() or GENESIS


def keep_anchor() -> None:
    """At uninstall, before the record file is deleted (decision 17)."""
    h = last_hash()
    if h != GENESIS:
        vault.save_anchor(h)
    # The records go with the uninstall, so the Keychain must not expect them
    # after a reinstall (open item 87): none left, the chain goes on from here.
    vault.save_head(0, h, _head_account())


# ---------------------------------------------------------------------------
# Open item 87: the Keychain remembers the newest record's code and how many
# records there are. Saving it means starting the `security` program, far too
# slow to do for every record (#178), so a record only notes itself here and a
# timer saves a moment later, off the path of the message.
# shortcut: records written in the last _SAVE_AFTER seconds before a crash are
# not yet remembered, so deleting just those is not seen; upgrade if a client
# needs every single record covered (the outside stamp, open item 89, is the
# stronger answer).
_RUNS: dict[str, dict] = {}        # receipts path -> the records this process wrote in a row
_RUN_KEPT = 4096
_SAVE_AFTER: float | None = 2.0    # seconds; None = no timer (tests save themselves)
_SAVE_LOCK = threading.Lock()
_save_pending = [False]
_at_exit = [False]


def _head_account() -> str:
    """~/.omna uses the plain account; any other folder (a test copy) its own."""
    home = config.home()
    if home == Path.home() / ".omna":
        return vault.HEAD_ACCOUNT
    return f"{vault.HEAD_ACCOUNT}-{hashlib.sha256(str(home).encode()).hexdigest()[:12]}"


def _note_written(rec: dict) -> None:
    """Called with _LOCK held, after the line is on disk."""
    path = str(config.receipts_path())
    run = _RUNS.get(path)
    if run is None or run["hashes"][-1] != rec["prev"]:        # another program wrote in between
        run = _RUNS[path] = {"base": rec["prev"], "count": 0, "hashes": deque(maxlen=_RUN_KEPT)}
    run["count"] += 1
    run["hashes"].append(rec["hash"])
    if _SAVE_AFTER is None:
        return
    if not _at_exit[0]:
        _at_exit[0] = True
        atexit.register(_save_now)
    if not _save_pending[0]:
        _save_pending[0] = True
        timer = threading.Timer(_SAVE_AFTER, _save_now)
        timer.daemon = True
        timer.start()


def _save_now() -> None:
    _save_pending[0] = False
    if str(config.receipts_path()) not in _RUNS:    # this process wrote no record here: nothing of its own to remember
        return
    try:
        with beside_the_loop():
            save_head()
    except Exception:  # noqa: BLE001 - remembering the newest record must never stop anything (lesson 116)
        pass


def save_head() -> None:
    """Write the newest record's code and the number of records to the Keychain."""
    if not vault.keychain_supported():
        return
    with _SAVE_LOCK:
        with _LOCK:
            run = _RUNS.get(str(config.receipts_path()))
            base, count, mine = (run["base"], run["count"], list(run["hashes"])) if run else (None, 0, [])
            tip = last_hash()
        account = _head_account()
        stored = vault.load_head(account)
        if stored and stored[1] == tip:
            return
        ours = bool(stored and mine and tip == mine[-1])
        if ours and stored[1] == base:
            n = stored[0] + count
        elif ours and stored[1] in mine:
            n = stored[0] + len(mine) - 1 - mine.index(stored[1])
        else:
            # Nothing saved yet (first start of 1.25), or this process cannot
            # tell how far the file is ahead: count once, in the background.
            chain = _Chain(stored)
            for rec in _iter_all():
                chain.step(rec)
            if chain.missing():
                return      # records are gone: keep what the Keychain remembers, so every check keeps saying so
            n = chain.n
            if n and chain.prev != tip:
                return      # the walk and the file's end disagree (unreadable for a moment, or written meanwhile): next time
        vault.save_head(n, tip, account)


def last_hash() -> str:
    start = chain_start
    for path in reversed(files()):
        stamp = _stamp(path)
        if stamp is None or stamp[1] == 0:
            continue
        cached = _HEAD.get(str(path))
        h = cached[1] if cached and cached[0] == stamp else _scan_last_hash(path)
        _HEAD[str(path)] = (stamp, h)
        if h != GENESIS:
            return h
        start = lambda: GENESIS                # noqa: E731 - a file with nothing readable in it
    return start()


def _missed_path():
    return config.home() / "receipts_missed.json"


def missed() -> dict | None:
    """{"n", "last", "error"} when a receipt could not be written (#186), else None."""
    try:
        return json.loads(_missed_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def append(record: dict) -> dict:
    """Append ``record``; a write that fails is noted for ``omna status`` and re-raised."""
    try:
        rec = _append(record)
    except OSError as e:
        m = missed() or {"n": 0}
        try:
            _missed_path().write_text(json.dumps({"n": int(m.get("n", 0)) + 1, "error": str(e),
                                                  "last": time.strftime("%Y-%m-%dT%H:%M:%S%z")}), encoding="utf-8")
        except OSError:
            pass                     # the disk itself is gone: the caller still gets the error
        raise
    if missed() is not None:
        # shortcut: writing works again, so the warning is dropped and the lost receipts
        # are no longer named anywhere; keep a lasting count if a client asks for one.
        _missed_path().unlink(missing_ok=True)
    return rec


def _append(record: dict) -> dict:
    """Append ``record`` (a dict of counts/metadata) and return it with the chain fields."""
    config.ensure_home()
    rec = dict(record)
    rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    key = _key(cached=True)   # before the lock: a Keychain prompt must never hold up other writers (checker D)
    chain_key = _chain_key(key)
    with _LOCK:
        # #40: the thread lock only covers this process. Two processes (a
        # restart's old and new copy, the menu bar, a command) read the same
        # last receipt and both chained onto it: the owner's proof broke twice
        # on 2026-11-21. The file lock is held from reading the last hash until
        # the new line is written, by every process. It is always the FIRST file's
        # lock, so two processes at the turn of a month hold the same one.
        lock = os.open(config.receipts_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            path = _file_to_write()
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8") as f:
                _HEAD.pop(str(path), None)        # another process may have written since
                rec["prev"] = last_hash()
                if chain_key:
                    rec["keyed"] = 1
                rec["hash"] = _hash(rec["prev"], rec, chain_key)
                line = (vault.seal(rec, key) if key
                        else json.dumps(rec, sort_keys=True, separators=(",", ":")))
                # #171: a crash mid-write leaves a last line with no newline;
                # start on a fresh line so this receipt is not glued onto it.
                f.write(("\n" if _ends_mid_line(path) else "") + line + "\n")
            stamp = _stamp(path)                  # before the lock goes: after it, this may be another process's line
            if stamp is not None:
                _HEAD[str(path)] = (stamp, rec["hash"])
            if key:
                try:
                    _note_written(rec)
                except Exception:  # noqa: BLE001 - never lose a record over this (lesson 116)
                    pass
        finally:
            os.close(lock)                        # gives the lock back
    try:
        from . import totals
        totals.add(rec)        # the menu bar's running totals (decisions 14, 19)
    except Exception:  # noqa: BLE001 — a count must never lose a record
        pass
    return rec


def _last_lines(path, n: int) -> list[str]:
    """The last ``n`` non-blank lines of the file, read from its end (#207).

    ``omna log -n 20`` used to read and decrypt every receipt ever written
    just to print the last 20, so it got slower with every request handled.
    The window read from the end starts small and grows only until it holds
    ``n`` whole lines (or the whole file): a line longer than the window, or
    blank lines at the end, simply make it grow further. Lines before the
    window are never read, so they are never decrypted either.
    """
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            window = _TAIL_BYTES
            while True:
                start = max(0, size - window)
                f.seek(start)
                lines = f.read().split(b"\n")
                if start:
                    lines = lines[1:]   # the first one may be cut in half
                lines = [line for line in lines if line.strip()]
                if start == 0 or len(lines) >= n:
                    return [line.decode("utf-8").strip() for line in lines[-n:]]
                window *= 4
    except FileNotFoundError:
        return []


def tail(n: int = 20, since: date | None = None, until: date | None = None) -> list[dict]:
    """The last ``n`` receipts (all of them when ``n`` is 0), optionally only
    those whose local date is in the ``since``..``until`` window (#195).
    ``n`` is applied after the window, so it means "the last n in the window".

    Without a window, only the last ``n`` lines are read and decrypted
    (#207): a corrupt line earlier in the file no longer shows up here (it
    still breaks ``verify()``, which checks the chain whole), while a
    corrupt line among the last ``n`` is surfaced as ``_corrupt``, as
    before. A window still scans the whole file, because a receipt's date
    is inside the sealed line — there is no way to know which lines are in
    the window without opening them.
    """
    if n > 0 and since is None and until is None:
        key = None
        key_loaded = False
        recs = []
        last: list[str] = []
        for path in reversed(files()):
            last = _last_lines(path, n - len(last)) + last
            if len(last) >= n:
                break
        for line in last:
            if vault.is_sealed(line) and not key_loaded:
                key, key_loaded = _key(), True
            recs.append(_open_line(line, key))
        return recs
    recs = list(_iter_all(since, until))
    return recs[-n:] if n else recs


def count() -> int:
    return sum(1 for _ in _iter_all())


class _Chain:
    """Judges each receipt's link in turn. ``step`` is the ONE place the chain
    is judged: ``_walk`` (the whole file) and ``Follower`` (only what was
    appended, #208) both go through it, so they cannot disagree.

    ``problem`` is None when the receipt checks out, else the sentence a
    person reads. The walk goes on after a bad link: each later receipt still
    checks against the one before it (#40), so one bad line does not make
    every later receipt unprovable.
    """

    def __init__(self, head: tuple[int, str] | None = None) -> None:
        self.prev = GENESIS
        self.n = 0
        # What the Keychain remembers (open item 87): (number of records, the
        # newest record's code). Read it BEFORE the records: the file may be
        # ahead of the Keychain, never behind it.
        self.head = head
        self.found = head is None or head[0] == 0
        self._key: bytes | None | bool = False       # False = not asked yet

    def _chain_key(self) -> bytes | None:
        if self._key is False:
            self._key = _chain_key(_key())           # asked fresh, so a deleted key shows
        return self._key

    def step(self, rec: dict) -> str | None:
        self.n += 1
        n = self.n
        if "_corrupt" in rec:
            # nothing to chain onto, so the next receipt is judged against the
            # same prev this one was (as bad_receipts() always did)
            return f"line {n} is not valid JSON"
        if n == 1 and rec.get("prev") != GENESIS and rec.get("prev") == vault.load_anchor():
            self.prev = rec["prev"]  # continues the chain of an earlier install (decision 17)
        keyed = rec.get("keyed") == 1
        if rec.get("prev") != self.prev:
            problem = f"line {n}: prev does not match the previous hash"
        elif keyed and not self._chain_key():
            problem = f"line {n}: cannot be checked, this computer's key is not in the Keychain"
        elif rec.get("hash") != _hash(self.prev, rec, self._chain_key() if keyed else None):
            problem = f"line {n}: hash does not match its contents"
        else:
            problem = None
        self.prev = rec.get("hash", self.prev)
        if self.head and self.prev == self.head[1]:
            self.found = True
        return problem

    def missing(self) -> str | None:
        """After the last record: the sentence when the newest record the
        Keychain remembers is not among them (open item 87), else None."""
        if self.found:
            return None
        gone = self.head[0] - self.n
        if gone == 1:
            return "the newest record is missing"
        if gone > 1:
            return f"the newest {gone} records are missing"
        return "a record was changed: the newest record the Keychain remembers is not in the file"


def _walk(chain: _Chain | None = None) -> Iterator[tuple[int, dict, str | None]]:
    """Every receipt, its position, and the verdict on its link.

    verify() and bad_receipts() each used to walk the file themselves, and
    after a reinstall they disagreed about the same file (found 2026-12-16):
    bad_receipts() was written later and never learned the anchor rule that
    verify() applies to line 1, so ``omna status`` called a healthy chain
    damaged while ``omna log --verify`` and the report called it intact.
    """
    chain = chain or _Chain()
    for rec in _iter_all():
        problem = chain.step(rec)
        yield chain.n, rec, problem


class Follower:
    """Reads the log once, then only the lines appended since (#208).

    The dashboard page asks again every 3 s. Re-reading, decrypting and
    re-checking every receipt ever written for each of those polls took
    seconds on a big log; the log is append-only, so the next poll needs only
    its new lines. The chain is judged line by line with the same ``_Chain``
    as ``verify()``, carried on from where the last read stopped.

    ``catch_up`` hands each new record to ``add``. When the file is not a
    continuation of what was read (replaced, cut short, rewritten) it calls
    ``restart`` first and reads from the top, so the caller forgets its tally.
    A line whose newline has not been written yet is left for the next call.
    """

    _EDGE = 64      # bytes before the read position, kept to see that the file was only added to

    def __init__(self) -> None:
        self._forget()

    def _forget(self) -> None:
        self._closed: list[tuple[Path, tuple | None]] = []     # earlier months, read to the end
        self._path: Path | None = None
        self._at = 0
        self._file: tuple[int, int] | None = None
        self._edge = b""
        self._chain = _Chain(vault.load_head(_head_account()))
        self._first_problem: tuple[int, str] | None = None

    def _continues(self, f) -> bool:
        st = os.fstat(f.fileno())
        if self._file != (st.st_dev, st.st_ino) or st.st_size < self._at:
            return False
        f.seek(self._at - len(self._edge))
        return f.read(len(self._edge)) == self._edge

    def catch_up(self, add, restart) -> None:
        now = files()
        read = [p for p, _ in self._closed] + ([self._path] if self._path else [])
        if read and (now[:len(read)] != read or any(_stamp(p) != st for p, st in self._closed)):
            self._forget()
            restart()
        for path in now[len(self._closed):]:
            if self._path != path:
                if self._path is not None:
                    self._closed.append((self._path, _stamp(self._path)))
                self._path, self._at, self._file, self._edge = path, 0, None, b""
            if not self._read(path, path == now[-1], add, restart):
                return

    def _read(self, path: Path, newest: bool, add, restart) -> bool:
        """The new lines of one file. False: gone or not whole, look again next time."""
        try:
            f = open(path, "rb", buffering=_READ_BUFFER)
        except FileNotFoundError:
            return False
        with f:
            if self._file is not None and not self._continues(f):
                self._forget()
                restart()
                return self.catch_up(add, restart) or False
            st = os.fstat(f.fileno())
            self._file = (st.st_dev, st.st_ino)
            f.seek(self._at)
            key = None
            key_loaded = False
            last = b""
            for n, raw in enumerate(f, 1):
                if newest and not raw.endswith(b"\n"):
                    break            # still being written: read it whole next time
                _breathe(n)
                self._at += len(raw)
                last = raw
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    continue
                if vault.is_sealed(line) and not key_loaded:
                    key, key_loaded = _key(), True
                rec = _open_line(line, key)
                problem = self._chain.step(rec)
                if problem and self._first_problem is None:
                    self._first_problem = (self._chain.n, problem)
                add(rec)
            if last:
                f.seek(max(0, self._at - self._EDGE))
                self._edge = f.read(self._at - f.tell())
        return True

    def verify(self) -> tuple[bool, int, str]:
        """What ``verify()`` says about the lines read so far."""
        if self._first_problem:
            return False, self._first_problem[0], self._first_problem[1]
        gone = self._chain.missing()
        if gone:
            return False, self._chain.n, gone
        return True, self._chain.n, "chain intact"


def verify() -> tuple[bool, int, str]:
    """Return (ok, records_checked, message)."""
    chain = _Chain(vault.load_head(_head_account()))
    for n, _rec, problem in _walk(chain):
        if problem:
            return False, n, problem
    gone = chain.missing()
    if gone:
        return False, chain.n, gone
    return True, chain.n, "chain intact"


class DetailsOnce:
    """The count behind ``details_once``, one record at a time, so a screen
    that stays open can add only the new records (#208)."""

    def __init__(self, by: str = "entity") -> None:
        self.by = by                             # "entity", "layer", or "class": secret / personal
        self._seen: dict[str, set] = {}
        self._loose: dict[str, int] = {}

    def _key(self, f: dict) -> str:
        if self.by == "class":
            from .report import _secret
            return "secret" if _secret(f.get("entity") or f.get("kind"), f.get("layer")) else "personal"
        return str(f.get(self.by) or "?")

    def add(self, rec: dict) -> None:
        by, seen, loose = self.by, self._seen, self._loose
        sent = sent_in(rec)
        if sent is not None:
            for f in sent:
                key = self._key(f)
                loose[key] = loose.get(key, 0) + f["n"]
            return
        finds = [f for f in (rec.get("finds") or []) if isinstance(f, dict)]
        if not finds:
            if by != "layer":
                for k, v in (rec.get("masked") or {}).items():
                    if isinstance(v, int) and v > 0:
                        k = self._key({"entity": k})
                        loose[k] = loose.get(k, 0) + v
            else:
                for k, v in (rec.get("by_layer") or {}).items():
                    if isinstance(v, int) and v > 0:
                        loose[k] = loose.get(k, 0) + v
            return
        for f in finds:
            key = self._key(f)
            fps = f.get("fp")
            if isinstance(fps, str):
                fps = [fps]                      # a fingerprint stored as text, not a list
            if fps:
                seen.setdefault(key, set()).update(str(x) for x in fps)
            elif isinstance(f.get("n"), int) and f["n"] > 0:
                loose[key] = loose.get(key, 0) + f["n"]

    def result(self) -> dict[str, int]:
        out = {k: len(v) for k, v in self._seen.items()}
        for k, v in self._loose.items():
            out[k] = out.get(k, 0) + v
        return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def details_once(records, by: str = "entity") -> dict[str, int]:
    """Fields masked, per kind (``by="entity"``) or per layer (``by="layer"``)
    — the one count every screen uses (#19, #14-15, #41; lesson 95: every count
    that reaches the person counts the same thing): every copy the person sent
    (``sent_in``). In a record made before 1.21, a detail is counted once by its
    private fingerprint; a finding with no fingerprint adds its own number; a
    record with no findings at all adds its masked counts (older format)."""
    once = DetailsOnce(by)
    for rec in records:
        once.add(rec)
    return once.result()


def bad_receipts() -> tuple[int, list[tuple[int, str]]]:
    """(total, [(position, ts) of every receipt that does not check out]).
    Unlike verify(), it does not stop at the first one: a single bad link
    (#40, two writers at once) must not make every later receipt look
    unprovable — each later one still checks against the one before it."""
    total = 0
    bad: list[tuple[int, str]] = []
    chain = _Chain(vault.load_head(_head_account()))
    for n, rec, problem in _walk(chain):
        total = n
        if problem:
            bad.append((n, str(rec.get("ts", ""))))
    if chain.missing():
        bad.append((total + 1, ""))      # the place where the missing records would be (open item 87)
    return total, bad


def summary(records: list[dict]) -> dict[str, int]:
    """Aggregate masked/redacted counts across records."""
    out: dict[str, int] = {}
    for r in records:
        for k, v in (r.get("masked") or {}).items():
            out[k] = out.get(k, 0) + v
    return out


# What each "file-not-masked:" word means, in plain words — one list for
# `omna log`, the report and the dashboard (security review, finding 7).
NOT_MASKED_WORDS = {
    "pdf": "a PDF",
    "image": "a picture",
    "old-office": "an old or binary Word/Excel/PowerPoint file (.doc, .xls, .xlsb, .ppt)",
    "pptx": "a PowerPoint file",
    "zip": "a zip file",
    "compressed": "a compressed file",
    "unknown": "a file type Omna cannot read",
    "docx": "a Word file that could not be opened",
    "xlsx": "an Excel file that could not be opened",
    "odt": "a LibreOffice text file that could not be opened",
    "ods": "a LibreOffice spreadsheet that could not be opened",
    "office-hidden": "a value in a hidden place of a Word/Excel file (formula, sheet name, link, property)",
    "office-pictures": "pictures inside a Word/Excel file",
    "office-embedded": "a file inside a Word/Excel file",
    "office-unchecked": "hidden places of a Word/Excel file (not checked)",
    "pdf-scanned-pages": "scanned pages of a PDF",
    "pdf-hidden": "a value in a PDF's properties, comments or form fields",
    "pdf-unchecked": "a PDF's properties and comments (not checked)",
    "audio": "audio",
    "video": "video",
    "encoded-data": "encoded data",
    "engine-error": "a request the masking engine failed on",
    "too-large": "a file too large to read",
    "uploads-off": "a file sent while File uploads was switched off",
    "same-size": "a file ChatGPT would only take at its first size (personal data only, so it went as it was)",
}


# A file or message Omna could not read AT ALL ("Sent as-is", decision 19) — as
# opposed to one it read with a part left unchecked (office-hidden, pdf-scanned-pages …).
WHOLE_UNREAD = frozenset({"pdf", "image", "old-office", "pptx", "zip", "compressed", "unknown", "docx", "xlsx",
                          "odt", "ods", "audio", "video", "encoded-data", "engine-error", "too-large",
                          "could-not-read", "uploads-off", "same-size"})


# The notes of a send Omna refused (answered 403 itself) instead of letting it go.
BLOCK_NOTES = frozenset({"mask-failed", "unparseable", "secret-not-hidden", "unmaskable-chunk",
                         "unmaskable-size", "refused-error", "blocked-while-typing"})


def was_blocked(rec: dict) -> bool:
    """Did Omna refuse this send (the report's "blocked" count)?"""
    return str(rec.get("note") or "").split(":", 1)[0] in BLOCK_NOTES


def as_is_count(rec: dict) -> int:
    """How many things in one record went as they were ("Sent as-is") — the ONE
    rule for the menu bar, the report and its exports (issue 10, lesson 95).
    Omna for Chrome: a not-read file or a Send as-is click. The curl command:
    its unread files, else 1 when the message held something Omna could not
    read at all (a picture in an agent's request, a message it could not open)."""
    if rec.get("door") == "chrome" or rec.get("product") == "chrome":
        return int(rec.get("count") or 1) if rec.get("kind") in ("not_read", "sent_as_is") else 0
    n = int(rec.get("files_unread") or 0)
    note = str(rec.get("note") or "")
    if not n and ("could-not-read" in note or any(k in WHOLE_UNREAD for k in not_masked_kinds(note))):
        n = 1
    return n


def not_masked_kinds(note: str | None) -> list[str]:
    """The words after ``file-not-masked:`` in a receipt's note, else []."""
    note = str(note or "")
    if not note.startswith("file-not-masked:"):
        return []
    return [k for k in note.split(":", 1)[1].split(",") if k]


def not_masked_words(note: str | None) -> str:
    return ", ".join(NOT_MASKED_WORDS.get(k, k) for k in not_masked_kinds(note))
