"""Outside stamp (open item 89): a time-stamping service signs a code with the date.

Once a day, and for each saved report, Omna asks an independent time-stamping
service (the internet standard RFC 3161) to sign one 32-byte code together
with the service's own date and time. Only that code and a random number are
sent: nothing about the messages, no id, no version.

* The daily code is SHA-256 of the text ``omna-records-v1:<n>:<code of record n>``,
  where n is how many records there are. Every record's code is built on the
  one before it, so one stamp covers all records up to n.
* A saved report's code is SHA-256 of the file's bytes; the signed answer is
  put next to the report as ``<file name>.tsr``.

Why: someone who has the Mac's password can rebuild the records so they agree
with each other again. They cannot make the outside service sign an old date.
A record or a report changed after its stamp no longer gives the stamped code.

Everything lives in ``~/.omna/stamps``: ``<day>.tsr`` (the service's answer as
it came), ``stamps.jsonl`` (which record number each day's stamp covers) and
``pending.json`` (saved reports still waiting for a stamp). Offline: nothing
breaks, the next hourly try makes the stamp, and the report names the days
that have none.

OFF until the owner says yes (``STAMPS_ON``), and always off with
``OMNA_NO_TELEMETRY=1`` or ``DO_NOT_TRACK=1``. While off, nothing here calls
anyone or writes a file. The checks never use the internet.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
import time
from datetime import date, datetime
from pathlib import Path

import httpx

from . import config, installping, receipts

STAMPS_ON = False   # a new outside connection: stays off until the owner's yes
# DigiCert: a large certificate company's free service, no sign-up, the usual choice of code-signing tools for years.
# shortcut: plain http, the service has no https. The code is not private, but a made-up answer put in
# on the way is only noticed by the openssl line; check the signature inside Omna when a client needs that.
TSA_URL = "http://timestamp.digicert.com"
TIMEOUT = 5.0
USER_AGENT = "timestamp-client"   # says nothing about Omna or its version

_SHA256 = bytes.fromhex("300d06096086480165030402010500")   # the standard's way to write "SHA-256"
_UNREADABLE = (OSError, ValueError, IndexError, KeyError, TypeError)


def on() -> bool:
    """``OMNA_OUTSIDE_STAMP=1`` is the test switch until the owner's yes."""
    return not installping._off() and (STAMPS_ON or os.environ.get("OMNA_OUTSIDE_STAMP") == "1")


# ------------------------------------------------------- the request and the answer
def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag, len(body)]) + body       # every piece of the request is shorter than 128 bytes


def _request(digest: bytes, nonce: int) -> bytes:
    """version 1, the code (as SHA-256), a random number, "send your certificate too"."""
    return _der(0x30, b"\x02\x01\x01" + _der(0x30, _SHA256 + _der(0x04, digest))
                + _der(0x02, nonce.to_bytes(8, "big")) + b"\x01\x01\xff")


def _parts(data: bytes) -> list[tuple[int, bytes]]:
    """The pieces inside one value: (tag, body) each.
    shortcut: reads only lengths written out in full (DER), which is what the service sends;
    use a real ASN.1 reader if a service ever answers in the open-ended form."""
    out, i = [], 0
    while i < len(data):
        tag, n = data[i], data[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(data[i:i + k], "big")
            i += k
            if not k:
                raise ValueError("open-ended length")
        if i + n > len(data):
            raise ValueError("cut short")
        out.append((tag, data[i:i + n]))
        i += n
    return out


def _read(answer: bytes) -> dict:
    """From the service's answer: the code it signed, its time, the random number.
    Raises when the answer is not a granted stamp. The signature itself is NOT
    checked here: ``openssl_line`` gives the command that does."""
    (_, status), (_, token) = _parts(_parts(answer)[0][1])[:2]
    if int.from_bytes(_parts(status)[0][1], "big") not in (0, 1):
        raise ValueError("the service refused")
    signed = _parts(_parts(_parts(token)[1][1])[0][1])         # the signed envelope
    inner = _parts(_parts(signed[2][1])[1][1])[0][1]            # what was signed, as bytes
    info = _parts(_parts(inner)[0][1])                           # version, policy, code, serial, time, ...
    when = info[4][1].decode("ascii")
    if info[4][0] != 0x18 or not when.endswith("Z"):
        raise ValueError("no time")
    return {"digest": _parts(info[2][1])[1][1].hex(),
            "at": datetime.strptime(when[:14], "%Y%m%d%H%M%S").strftime("%Y-%m-%dT%H:%M:%SZ"),
            "nonce": next((int.from_bytes(b, "big") for t, b in info[5:] if t == 0x02), None)}


def _post(body: bytes) -> bytes:
    """The ONE outside call of this module: the request goes out, the signed answer comes back."""
    r = httpx.post(TSA_URL, content=body, timeout=TIMEOUT,
                   headers={"content-type": "application/timestamp-query", "user-agent": USER_AGENT})
    r.raise_for_status()
    return r.content


def _ask(digest: bytes) -> tuple[bytes, str] | None:
    """A stamp for one 32-byte code: (the answer as it came, the service's time), or None. Never raises."""
    try:
        nonce = secrets.randbits(62) | (1 << 62)
        answer = _post(_request(digest, nonce))
        got = _read(answer)
        # An answer for another code, or an old answer played again, is not our stamp.
        return (answer, got["at"]) if got["digest"] == digest.hex() and got["nonce"] == nonce else None
    except Exception:  # noqa: BLE001 - offline or a strange answer: try again next hour
        return None


# ------------------------------------------------------------------ the files
def _dir() -> Path:
    return config.home() / "stamps"


def _write(name: str, data: bytes, append: bool = False) -> None:
    config.ensure_home()
    _dir().mkdir(mode=0o700, exist_ok=True)
    fd = os.open(_dir() / name, os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _stamps() -> list[dict]:
    """The daily stamps made so far, oldest first."""
    out = []
    try:
        lines = (_dir() / "stamps.jsonl").read_text().splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            s = json.loads(line)
            date.fromisoformat(s["day"])        # the day is also a file name: only a real date
            if isinstance(s["n"], int):
                out.append(s)
        except _UNREADABLE:
            continue
    return out


def _records_code(n: int, record_code: str) -> bytes:
    return hashlib.sha256(f"omna-records-v1:{n}:{record_code}".encode("ascii")).digest()


def _tsr(path: Path) -> Path:
    return path.with_name(path.name + ".tsr")


def _waiting() -> list[dict]:
    try:
        rows = json.loads((_dir() / "pending.json").read_text())
        return [r for r in rows if isinstance(r.get("path"), str) and isinstance(r.get("digest"), str)]
    except (*_UNREADABLE, AttributeError):
        return []


def _note(path: Path, digest: bytes | None) -> None:
    """Remember a saved report that still needs its stamp (``digest``), or forget it (None)."""
    with config.file_lock("stamps.lock"):       # the O menu saves reports, the running Omna retries them
        before = _waiting()
        row = {"path": str(path), "digest": digest.hex()} if digest else None
        after = before if row in before else [r for r in before if r["path"] != str(path)] + ([row] if row else [])
        if after != before:
            _write("pending.json", json.dumps(after).encode())


# ------------------------------------------------------------------ stamping
def _stamp_records(today: str) -> bool:
    done = _stamps()
    if (_dir() / f"{today}.tsr").exists() or (done and done[-1].get("hash") == receipts.last_hash()):
        return False                            # one a day, and only when something was written since
    n, code = 0, ""
    with receipts.beside_the_loop():            # a long read must not hold up masking
        for n, rec, _problem in receipts._walk():
            code = rec.get("hash", code)
    if not code:
        return False
    digest = _records_code(n, code)
    got = _ask(digest)
    if not got:
        return False
    _write(f"{today}.tsr", got[0])
    _write("stamps.jsonl", (json.dumps({"day": today, "n": n, "hash": code, "digest": digest.hex(),
                                        "tsa": TSA_URL, "at": got[1]}) + "\n").encode(), append=True)
    return True


def stamp_file(path) -> bool:
    """Stamp a saved report (PDF, CSV or JSON): the answer goes next to it as
    ``<file name>.tsr``. True when stamped. Never raises. Offline: False, and
    the file is remembered so ``tick`` tries again. Off: False, nothing kept."""
    if not on():
        return False
    try:
        path = Path(path).absolute()
        digest = hashlib.sha256(path.read_bytes()).digest()
        got = _ask(digest)
        if got:
            _tsr(path).write_bytes(got[0])
        _note(path, None if got else digest)
        return bool(got)
    except Exception:  # noqa: BLE001 - a stamp must never break saving a report
        return False


def pending() -> list[str]:
    """The saved reports still waiting for their stamp."""
    return [r["path"] for r in _waiting()]


def tick(today: str | None = None) -> int:
    """Called hourly while Omna runs: today's stamp for the records if it is
    not made yet, then the saved reports still waiting. Returns how many
    stamps were made. Never raises; offline just means "next hour"."""
    if not on():
        return 0
    try:
        made = int(_stamp_records(today or time.strftime("%Y-%m-%d")))
        for row in _waiting():
            path = Path(row["path"])
            try:
                same = hashlib.sha256(path.read_bytes()).hexdigest() == row["digest"]
            except OSError:
                same = False
            if not same:
                _note(path, None)               # deleted or saved again since: nothing left to stamp
            elif stamp_file(path):
                made += 1
            else:
                break                           # the service cannot be reached: the rest waits too
        return made
    except Exception:  # noqa: BLE001 - a stamp must never break the running Omna
        return 0


def start_loop(interval: float = 3600.0, first_delay: float = 120.0) -> None:
    """Background thread for the running Omna: a first try two minutes after start, then hourly."""
    import threading

    if not on():
        return

    def _loop() -> None:
        time.sleep(first_delay)
        while True:
            tick()
            time.sleep(interval)

    threading.Thread(target=_loop, name="omna-outside-stamp", daemon=True).start()


# ------------------------------------------------------------------ checking (never the internet)
def check_records() -> list[dict]:
    """Every daily stamp against the records as they are NOW:
    ``{"day", "n", "at", "ok", "why"}``. ``at`` is the service's own time, read
    from its answer. Not ok when a record at or before number n was changed,
    removed or rebuilt after the stamp.

    This compares the stamped code and time. It does not check the service's
    signature: ``openssl_line`` gives the command that proves who signed it."""
    stamps = _stamps()
    if not stamps:
        return []
    wanted = {s["n"] for s in stamps}
    code_now: dict[int, str] = {}
    first_bad: tuple[int, str] | None = None
    code = ""
    for n, rec, problem in receipts._walk():
        code = rec.get("hash", code)
        if problem and first_bad is None:
            first_bad = (n, problem)
        if n in wanted:
            code_now[n] = code
    out = []
    for s in stamps:
        n, at = s["n"], None
        try:
            got = _read((_dir() / f"{s['day']}.tsr").read_bytes())
            at = got["at"]
            if n not in code_now:
                why = f"record {n} is not there any more"
            elif got["digest"] != _records_code(n, code_now[n]).hex():
                why = f"records 1 to {n} are not the ones that were stamped"
            elif first_bad and first_bad[0] <= n:
                why = first_bad[1]              # the words receipts.verify() uses for that record
            else:
                why = ""
        except _UNREADABLE:
            why = "the stamp file is missing or cannot be read"
        out.append({"day": s["day"], "n": n, "at": at, "ok": not why, "why": why or f"records 1 to {n} are as stamped"})
    return out


def check_file(path) -> dict:
    """A saved report against the stamp next to it: ``{"file", "at", "ok", "why"}``.
    Not ok when the file's bytes changed after the stamp. Same limit as
    ``check_records``: the signature is for ``openssl_line``."""
    path = Path(path)
    out = {"file": path.name, "at": None, "ok": False}
    try:
        got = _read(_tsr(path).read_bytes())
    except FileNotFoundError:
        return out | {"why": "no stamp next to this file"}
    except _UNREADABLE:
        return out | {"why": "the stamp file cannot be read"}
    out["at"] = got["at"]
    try:
        ok = hashlib.sha256(path.read_bytes()).hexdigest() == got["digest"]
    except OSError:
        return out | {"why": "the file cannot be read"}
    return out | {"ok": ok, "why": "the file is as stamped" if ok else "the file is not the one that was stamped"}


def summary(since: date, until: date) -> dict:
    """For the report: the stamps made in the period, and the days on which
    Omna wrote a record but no stamp was made (a later stamp still covers
    those records). Off and never used: empty, without reading the records."""
    checked = check_records()
    if not checked and not on():
        return {"on": False, "stamps": [], "days_without": []}
    days = {str(r.get("ts", ""))[:10] for r in receipts.tail(0, since=since, until=until)}
    return {"on": on(),
            "stamps": [{k: s[k] for k in ("day", "n", "at", "ok")} for s in checked
                       if since.isoformat() <= s["day"] <= until.isoformat()],
            "days_without": sorted(days - {s["day"] for s in checked})}


def openssl_line(tsr, digest: str = "", data="", ca="/etc/ssl/cert.pem") -> str:
    """The line an auditor runs to prove WHO signed a stamp and when, without
    Omna. ``data``: the saved report itself. ``digest``: the code in hex, for
    a daily stamp (the ``digest`` in stamps.jsonl, or work it out:
    ``printf 'omna-records-v1:<n>:<code of record n>' | shasum -a 256``).
    ``ca``: the certificates the auditor trusts (a Mac's own list by default).

    Omna's own checks compare the stamped code and time; this line checks the
    service's signature. Its first half takes the service's certificates out
    of the stamp, because the openssl that comes with a Mac does not look
    there by itself; only ``ca`` decides what is trusted."""
    tsr, certs = shlex.quote(str(tsr)), shlex.quote(f"{tsr}.certs.pem")
    what = f"-data {shlex.quote(str(data))}" if data else f"-digest {digest}"
    return (f"openssl ts -reply -in {tsr} -token_out | openssl pkcs7 -inform DER -print_certs -out {certs}"
            f" && openssl ts -verify {what} -in {tsr} -CAfile {shlex.quote(str(ca))} -untrusted {certs}")
