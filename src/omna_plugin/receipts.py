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
* ``prev`` / ``hash``: SHA-256 over ``prev`` + the canonical JSON (sorted
  keys, no spaces, non-ASCII escaped as backslash-u + 4 hex — Python's ``json.dumps``
  default) of the record without ``hash``. No floats anywhere in a record, so
  every language writes the same bytes. ``tests/fixtures/record_vectors.json``
  is shared with Omna for Chrome's tests: both must produce these hashes.

Omna for Chrome hands its records to ``POST /omna/record`` while the curl
command runs; they join this chain as ``product: "chrome"``, door "chrome".
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import threading
import time
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from typing import Iterator

from . import config, vault

GENESIS = "0" * 64


class ArchiveError(Exception):
    """Archiving was refused before any file was changed."""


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
_BREATHE_EVERY = 32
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
            k = tuple(f[x] for x in _FIND_KEYS)
            g = groups.setdefault(k, {"n": 0, "fp": set()})
            g["n"] += int(f["n"])
            g["fp"].update(f.get("fp") or ())
    return [dict(zip(_FIND_KEYS, k), n=g["n"], fp=sorted(g["fp"])) for k, g in sorted(groups.items())]


def sent_of(finds: list[dict]) -> list[dict]:
    """A record's ``sent``: how many copies the person sent, per kind and layer."""
    n: dict[tuple, int] = {}
    for f in finds:
        k = (f["entity"], f["layer"])
        n[k] = n.get(k, 0) + int(f["n"])
    return [{"entity": e, "layer": layer, "n": v} for (e, layer), v in sorted(n.items())]


def sent_in(rec: dict) -> list[dict] | None:
    """The ONE rule behind "Fields masked" on every screen (the flowchart, owner
    2026-12-21, open item 50): every copy the person sent. None = a record made
    before 1.21, which does not say; each screen counts those as it always did,
    each detail once."""
    sent = rec.get("sent")
    if not isinstance(sent, list):
        return None
    return [f for f in sent if isinstance(f, dict) and isinstance(f.get("n"), int) and f["n"] > 0]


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


def _canonical(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _hash(prev: str, rec: dict) -> str:
    return hashlib.sha256((prev + _canonical(rec)).encode()).hexdigest()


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


def last_hash() -> str:
    path = config.receipts_path()
    stamp = _stamp(path)
    if stamp is None or stamp[1] == 0:
        return chain_start()
    cached = _HEAD.get(str(path))
    if cached and cached[0] == stamp:
        return cached[1]
    h = _scan_last_hash(path)
    _HEAD[str(path)] = (stamp, h)
    return h


def _plan_archive(raw: bytes, before: date) -> tuple[list[bytes], bytes, int, str | None]:
    """Work out which whole lines to move to the archive, without changing disk.

    Only a valid, in-date-order prefix of receipts can be moved: later records
    link to the hash of the record before them, and the live file can only
    continue from one saved anchor at its first line. Corrupt lines, missing
    dates, broken chains and dates that interleave old after new are refused so
    archiving cannot hide damage or break the remaining chain.
    """
    parts = raw.split(b"\n")
    moved: list[bytes] = []
    kept: list[bytes] = []
    kept_records = 0
    count = 0
    last_hash: str | None = None
    prefix_open = True
    chain = _Chain()
    key = None
    key_loaded = False
    for i, part in enumerate(parts):
        line_bytes = part + b"\n" if i < len(parts) - 1 else part
        if not part.strip():
            kept.append(line_bytes)
            continue
        try:
            line = part.decode("utf-8").strip()
        except UnicodeDecodeError as e:
            raise ArchiveError(f"receipt on line {chain.n + 1} cannot be read: {e}; nothing was changed") from e
        if vault.is_sealed(line) and not key_loaded:
            key, key_loaded = _key(), True
        rec = _open_line(line, key)
        if not isinstance(rec, dict) or "_corrupt" in rec:
            raise ArchiveError(
                f"receipt on line {chain.n + 1} cannot be read; "
                "run `omna log --verify` first; nothing was changed")
        problem = chain.step(rec)
        if problem:
            raise ArchiveError(f"receipt chain is broken ({problem}); nothing was changed")
        try:
            day = date.fromisoformat(str(rec.get("ts", ""))[:10])
        except ValueError:
            raise ArchiveError(
                f"receipt on line {chain.n} has no readable date; nothing was changed") from None
        if day < before:
            if not prefix_open:
                raise ArchiveError(
                    "receipts are not in date order (an older receipt follows a newer one); "
                    "nothing was changed")
            moved.append(line_bytes)
            last_hash = str(rec["hash"])
            count += 1
        else:
            prefix_open = False
            kept.append(line_bytes)
            kept_records += 1
    kept_bytes = b"".join(kept) if kept_records else b""
    return moved, kept_bytes, count, last_hash


def _append_archive(path: Path, lines: list[bytes]) -> None:
    """Append moved lines to an archive without overwriting earlier ones."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        needs_newline = False
        if os.fstat(fd).st_size:
            with open(path, "rb") as current:
                current.seek(-1, os.SEEK_END)
                needs_newline = current.read(1) != b"\n"
        data = (b"\n" if needs_newline else b"") + b"".join(lines)
        while data:
            written = os.write(fd, data)
            if written <= 0:
                raise OSError("short write")
            data = data[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def _pending_path() -> Path:
    """The recovery note an archive keeps on disk while it changes files.

    Named so the archive glob (``receipts-*.jsonl``) never picks it up.
    """
    path = config.receipts_path()
    return path.with_name(f"{path.stem}.archive-pending.json")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_pending(note: dict) -> None:
    pending = _pending_path()
    tmp = pending.with_name(pending.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(note, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, pending)


def _cut_archive(path: Path, size: int | None) -> None:
    """Put an archive file back to the size it had before this run."""
    if not path.is_file():
        return                       # never written, or a folder in the way
    if size is None:
        path.unlink()
    elif path.stat().st_size > size:
        os.truncate(path, size)


def _recover(f) -> str:
    """Finish or undo an archive that stopped part way (#209).

    ``f`` is the live receipts file, open read/write and locked. An archive
    writes a recovery note before it saves the new anchor, and removes it when
    done, so a note on disk means the last run was stopped (an error, Ctrl-C,
    a kill or a power cut). The live file says how far it got:

    - still whole: undo. Cut the archive back and put the old anchor back.
    - already shortened: finish. Keep the new anchor.
    - shortened but not yet cut to length, so the old tail is still behind
      the kept lines: cut that tail off, then finish.

    Returns "undone", "finished" or "" when there was nothing to do. Raises
    ``ArchiveError`` and keeps the note when the file matches none of these.
    """
    pending = _pending_path()
    try:
        note = json.loads(pending.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ""
    except (OSError, ValueError) as e:
        raise ArchiveError(f"cannot read {pending}: {e}") from e
    f.seek(0)
    cur = f.read()
    size, kept = note["live_size"], note["kept_size"]
    if len(cur) >= size and _sha(cur[:size]) == note["live_sha"]:
        _cut_archive(Path(note["archive"]), note["archive_size"])
        previous = note["previous_anchor"]
        if not (vault.save_anchor(previous) if previous else vault.delete_anchor()):
            raise ArchiveError("could not put the previous chain anchor back; "
                               f"run the command again to retry ({pending} was kept)")
        outcome = "undone"
    elif _sha(cur[:kept]) == note["kept_sha"]:
        if len(cur) >= size and _sha(cur[kept:size]) == note["tail_sha"]:
            rest = cur[:kept] + cur[size:]
            f.seek(0)
            f.write(rest)
            f.truncate(len(rest))
            f.flush()
            os.fsync(f.fileno())
        if not vault.save_anchor(note["anchor"]):
            raise ArchiveError("could not save the chain anchor; "
                               f"run the command again to retry ({pending} was kept)")
        outcome = "finished"
    else:
        raise ArchiveError(
            f"an earlier archive was stopped and {config.receipts_path()} has changed since in a "
            f"way it cannot account for; run `omna log --verify` ({pending} was kept)")
    pending.unlink()
    _HEAD.pop(str(config.receipts_path()), None)
    return outcome


def recover_archive() -> str:
    """Settle an archive that was stopped part way, if there is one.

    Called before anything reads the chain or the archives, so ``--verify``
    and date-window listings never see a half-done archive.
    """
    if not _pending_path().exists():
        return ""
    path = config.receipts_path()
    with _LOCK:
        if not path.exists():
            return ""
        fd = os.open(path, os.O_RDWR, 0o600)
        with os.fdopen(fd, "r+b") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                return _recover(f)
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def archive(before: date) -> tuple[int, Path]:
    """Move receipts older than ``before`` into receipts-<date>.jsonl beside
    the live file, saving the last moved hash as the chain anchor first.

    Returns ``(moved, archive_path)``. Raises ``ArchiveError`` before changing
    any file if the chain cannot be continued safely or the anchor cannot be
    saved. The archive is plain lines byte-for-byte from the live file; the
    live file keeps its permissions and the remaining records keep verifying.

    A recovery note is written before the anchor changes. If a later step
    fails, or the process is stopped, ``_recover`` uses it to undo or finish
    the run, now or on the next run, so the chain keeps verifying and each
    receipt ends up in exactly one file.
    """
    path = config.receipts_path()
    archive_path = path.with_name(f"receipts-{before.isoformat()}.jsonl")
    with _LOCK:
        if not path.exists():
            return 0, archive_path
        fd = os.open(path, os.O_RDWR, 0o600)
        with os.fdopen(fd, "r+b") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                _recover(f)
                f.seek(0)
                raw = f.read()
                moved, kept, count, last_hash = _plan_archive(raw, before)
                if count == 0:
                    return 0, archive_path
                if (not last_hash or len(last_hash) != 64
                        or any(c not in "0123456789abcdef" for c in last_hash)):
                    raise ArchiveError("the last archived receipt has no valid hash; nothing was changed")
                try:
                    _write_pending({
                        "archive": str(archive_path),
                        "archive_size": archive_path.stat().st_size if archive_path.is_file() else None,
                        "previous_anchor": vault.load_anchor(),
                        "anchor": last_hash,
                        "live_size": len(raw),
                        "live_sha": _sha(raw),
                        "kept_size": len(kept),
                        "kept_sha": _sha(kept),
                        "tail_sha": _sha(raw[len(kept):]),
                    })
                except OSError as e:
                    raise ArchiveError(f"could not write {_pending_path()}: {e}; nothing was changed") from e
                if not vault.save_anchor(last_hash):
                    _pending_path().unlink(missing_ok=True)
                    raise ArchiveError(
                        "could not save the chain anchor (Keychain is not available); "
                        "no receipts were archived and nothing was changed")
                try:
                    _append_archive(archive_path, moved)
                except OSError as e:
                    raise ArchiveError(
                        f"could not write {archive_path}: {e}; the live receipts file was not changed"
                        + _settle(f)) from e
                try:
                    f.seek(0)
                    f.write(kept)
                    f.flush()
                    f.truncate(len(kept))
                    f.flush()
                    os.fsync(f.fileno())
                except OSError as e:
                    raise ArchiveError(f"could not rewrite {path}: {e}" + _settle(f, raw)) from e
                _pending_path().unlink()
                _HEAD.pop(str(path), None)
                return count, archive_path
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def _settle(f, raw: bytes | None = None) -> str:
    """After a failed step, undo or finish the run now. Returns text for the
    error message. ``raw`` is the live file as read, written back when the
    rewrite stopped somewhere ``_recover`` cannot account for."""
    try:
        try:
            outcome = _recover(f)
        except ArchiveError:
            if raw is None:
                raise
            f.seek(0)
            f.write(raw)
            f.truncate(len(raw))
            f.flush()
            os.fsync(f.fileno())
            outcome = _recover(f)
    except (ArchiveError, OSError) as e:
        return f"; {e}"
    if outcome == "finished":
        return "; the archive was finished and the chain anchor matches the live file"
    return "; nothing was archived and the previous chain anchor was put back"


def _recover_quietly() -> None:
    """recover_archive() for readers: if it cannot settle, the reader reports
    what is on disk, and the next ``--archive`` names the problem."""
    try:
        recover_archive()
    except (ArchiveError, OSError):
        pass


def _archive_paths(path: Path) -> list[Path]:
    """Archive files beside the live receipts file, oldest name first."""
    try:
        return sorted(p for p in path.parent.glob(f"{path.stem}-*.jsonl") if p.is_file())
    except OSError:
        return []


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
    path = config.receipts_path()
    rec = dict(record)
    rec.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    key = _key(cached=True)   # before the lock: a Keychain prompt must never hold up other writers (checker D)
    with _LOCK:
        # #40: the thread lock only covers this process. Two processes (a
        # restart's old and new copy, the menu bar, a command) read the same
        # last receipt and both chained onto it: the owner's proof broke twice
        # on 2026-11-21. The file lock is held from reading the last hash until
        # the new line is written, by every process.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                _HEAD.pop(str(path), None)        # another process may have written since
                rec["prev"] = last_hash()
                rec["hash"] = _hash(rec["prev"], rec)
                line = (vault.seal(rec, key) if key
                        else json.dumps(rec, sort_keys=True, separators=(",", ":")))
                # #171: a crash mid-write leaves a last line with no newline;
                # start on a fresh line so this receipt is not glued onto it.
                f.write(("\n" if _ends_mid_line(path) else "") + line + "\n")
                f.flush()
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        stamp = _stamp(path)
        if stamp is not None:
            _HEAD[str(path)] = (stamp, rec["hash"])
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

    Without a window, only the last ``n`` lines of the live file are read and
    decrypted (#207): a corrupt line earlier in the file no longer shows up
    here (it still breaks ``verify()``, which checks the chain whole), while a
    corrupt line among the last ``n`` is surfaced as ``_corrupt``, as before.
    A window still scans the whole file, because a receipt's date is inside
    the sealed line: there is no way to know which lines are in the window
    without opening them. A window also searches archive files beside the live
    file (#209), merged in local timestamp order, while a plain no-window
    listing stays live-only and reads only the tail.
    """
    live = config.receipts_path()
    window = since is not None or until is not None
    if n > 0 and not window:
        key = None
        key_loaded = False
        recs = []
        for line in _last_lines(live, n):
            if vault.is_sealed(line) and not key_loaded:
                key, key_loaded = _key(), True
            recs.append(_open_line(line, key))
        return recs
    if window:
        _recover_quietly()
    paths = [*_archive_paths(live), live] if window else [live]
    recs = []
    for path in paths:
        recs.extend(_iter(path, since, until))
    if window:
        recs.sort(key=lambda r: str(r.get("ts", "")))
    return recs[-n:] if n else recs


def count() -> int:
    return sum(1 for _ in _iter(config.receipts_path()))


class _Chain:
    """Judges each receipt's link in turn. ``step`` is the ONE place the chain
    is judged: ``_walk`` (the whole file) and ``Follower`` (only what was
    appended, #208) both go through it, so they cannot disagree.

    ``problem`` is None when the receipt checks out, else the sentence a
    person reads. The walk goes on after a bad link: each later receipt still
    checks against the one before it (#40), so one bad line does not make
    every later receipt unprovable.
    """

    def __init__(self) -> None:
        self.prev = GENESIS
        self.n = 0

    def step(self, rec: dict) -> str | None:
        self.n += 1
        n = self.n
        if "_corrupt" in rec:
            # nothing to chain onto, so the next receipt is judged against the
            # same prev this one was (as bad_receipts() always did)
            return f"line {n} is not valid JSON"
        if n == 1 and rec.get("prev") != GENESIS and rec.get("prev") == vault.load_anchor():
            self.prev = rec["prev"]  # continues the chain of an earlier install (decision 17)
        if rec.get("prev") != self.prev:
            problem = f"line {n}: prev does not match the previous hash"
        elif rec.get("hash") != _hash(self.prev, rec):
            problem = f"line {n}: hash does not match its contents"
        else:
            problem = None
        self.prev = rec.get("hash", self.prev)
        return problem


def _walk() -> Iterator[tuple[int, dict, str | None]]:
    """Every receipt, its position, and the verdict on its link.

    verify() and bad_receipts() each used to walk the file themselves, and
    after a reinstall they disagreed about the same file (found 2026-12-16):
    bad_receipts() was written later and never learned the anchor rule that
    verify() applies to line 1, so ``omna status`` called a healthy chain
    damaged while ``omna log --verify`` and the report called it intact.
    """
    _recover_quietly()
    chain = _Chain()
    for rec in _iter(config.receipts_path()):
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
        self._at = 0
        self._file: tuple[int, int] | None = None
        self._edge = b""
        self._chain = _Chain()
        self._first_problem: tuple[int, str] | None = None

    def _continues(self, f) -> bool:
        st = os.fstat(f.fileno())
        if self._file != (st.st_dev, st.st_ino) or st.st_size < self._at:
            return False
        f.seek(self._at - len(self._edge))
        return f.read(len(self._edge)) == self._edge

    def catch_up(self, add, restart) -> None:
        try:
            f = open(config.receipts_path(), "rb", buffering=_READ_BUFFER)
        except FileNotFoundError:
            if self._file is not None or self._at:
                self._forget()
                restart()
            return
        with f:
            if not self._continues(f):
                self._forget()
                restart()
                st = os.fstat(f.fileno())
                self._file = (st.st_dev, st.st_ino)
            f.seek(self._at)
            key = None
            key_loaded = False
            last = b""
            for n, raw in enumerate(f, 1):
                if not raw.endswith(b"\n"):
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

    def verify(self) -> tuple[bool, int, str]:
        """What ``verify()`` says about the lines read so far."""
        if self._first_problem:
            return False, self._first_problem[0], self._first_problem[1]
        return True, self._chain.n, "chain intact"


def verify() -> tuple[bool, int, str]:
    """Return (ok, records_checked, message)."""
    n = 0
    for n, _rec, problem in _walk():
        if problem:
            return False, n, problem
    return True, n, "chain intact"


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
    for n, rec, problem in _walk():
        total = n
        if problem:
            bad.append((n, str(rec.get("ts", ""))))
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
