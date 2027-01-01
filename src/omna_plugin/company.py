"""This computer in a company (open item 17): join, the company's rules, hourly counts, leave.

Only for a computer that joined with a company's install line
(`omna enroll --key ...`). Any other computer has no ``company.json`` and
nothing in this file ever runs for it.

Joining sends the computer's name, its system, the Omna version, a random id
and a public key. After that, once an hour: how many of each kind were hidden,
how many messages were blocked and how often Omna was paused, signed with this
computer's key. Never a message, a hidden value, a file name, a website or a
user name. The private half of the key stays in ``~/.omna/company.json`` (0600).

The company's rules are asked for every few minutes. With no answer the last
ones stay, and masking never waits for the company service.
"""

from __future__ import annotations

import base64
import json
import os
import platform
import secrets
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import config

TIMEOUT = 10.0
UNREACHABLE = "Your company's Omna service could not be reached. Check the internet and try again."
HOUR = 3600
KEEP_HOURS = 30 * 24        # the service takes counts up to 31 days old


class CompanyError(Exception):
    """Written for the person, in plain words. ``refused``: the service itself said no (not "no answer")."""

    refused = False


def path() -> Path:
    return config.home() / "company.json"


def load() -> dict:
    try:
        d = json.loads(path().read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def joined() -> bool:
    return bool(load().get("token"))


def stamp() -> tuple[int, int] | None:
    """Changes whenever the company file does: one ``stat``, for the callers that keep a copy."""
    try:
        st = path().stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


# What a company can decide, in the words of the screens.
_WORDS = {"file_uploads": "File uploads", "restore_browser": "Restore on reply", "restore_secrets": "Secrets in replies",
          "tool_calls": "In commands and files agents write",
          "max_pause_minutes": "Longest pause", "own_exceptions": "Your own Never hide words"}


def decides() -> list[str]:
    """The settings the company decides on this computer, as lines for a screen."""
    lock, out = locked(), []
    if not rules():
        return out
    off = [str(k) for k in lock.get("mask_off") or []]
    out.append("Kinds of private data: " + (f"all hidden, except {', '.join(off)}" if off else "all hidden"))
    for k, name in _WORDS.items():
        v = lock.get(k)
        if k == "max_pause_minutes" and v:
            out.append(f"{name}: {v} minutes")
        elif k == "tool_calls" and v:
            said = [w for x, hide, w in (("secrets", True, "secrets stay hidden"), ("personal", True, "personal data stays hidden"),
                                         ("personal", False, "personal data is put back")) if v.get(x) is hide]
            if said:
                out.append(name + ": " + ", ".join(said))
        elif isinstance(v, bool):
            yes, no = ("allowed", "not allowed") if k == "own_exceptions" else ("on", "off")
            out.append(f"{name}: {yes if v else no}")
    for k, name in (("always_mask", "Always mask"), ("never_hide", "Never hide")):
        if lock.get(k):
            out.append(f"{name}: " + ", ".join(map(str, lock[k])))
    for k, v in (rules().get("defaults") or {}).items():
        if k in _STARTING and isinstance(v, bool):
            out.append(f"{_WORDS[k]}: starts {'on' if v else 'off'}, and you can change it")
    return out


_rules_cache: list = [None, {}]


def rules() -> dict:
    """The company's rules in force on this computer ({"version", "locked", "defaults"}), or {}."""
    now = stamp()
    if now is None:
        return {}
    key = (str(path()), now)
    if _rules_cache[0] != key:
        d = load()
        r = d.get("rules") if d.get("token") else None
        _rules_cache[:] = [key, r if isinstance(r, dict) else {}]
    return _rules_cache[1]


def locked() -> dict:
    """The settings nobody on this computer can change."""
    x = rules().get("locked")
    if not isinstance(x, dict):
        return {}
    # One rule of the wrong kind must not take the others out: a lone word is a list of one.
    lists = {k: x[k] if isinstance(x[k], list) else [x[k]] if isinstance(x[k], str) else []
             for k in ("always_mask", "never_hide", "mask_off") if k in x}
    return {**x, **lists}


def set_by(setting: str) -> str | None:
    """A sentence when the company decides this setting, else None."""
    value = locked().get(setting)
    if value is None or (setting == "tool_calls" and not policy_tools(value)):
        return None
    return f"{load().get('company_name')} decides this setting. Ask your Omna admin."


def policy_tools(tools) -> dict[str, bool]:
    """The company's rule for agents' commands and files, as Omna's own setting ("put it back").
    A company can keep secrets hidden there, never put them back: only the person may (Constitution)."""
    tools = tools if isinstance(tools, dict) else {}
    return {k: not v for k, v in tools.items() if (k, v) in (("secrets", True), ("personal", True), ("personal", False))}


def _lock():
    """One program at a time changes the company file: `omna enroll` and the running Omna are two."""
    return config.file_lock("company.lock")


def _save(d: dict) -> None:
    config.ensure_home()
    tmp = path().with_suffix(f".json.{os.getpid()}-{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=2)
    os.replace(tmp, path())


def _call(service: str, service_key: str, name: str, args: dict) -> dict:
    """One call to the company service. Its own refusals start with "omna:"; anything else is ours to word."""
    try:
        r = httpx.post(f"{service}/rest/v1/rpc/{name}", json=args, headers={"apikey": service_key}, timeout=TIMEOUT)
        body = r.json()
    except (httpx.HTTPError, ValueError):
        raise CompanyError(UNREACHABLE) from None
    if not isinstance(body, dict):
        raise CompanyError(UNREACHABLE)
    refusal = str(body.get("error") or body.get("message") or "")
    if refusal.startswith("omna:"):
        e = CompanyError(refusal[5:].strip())
        e.refused = True
        raise e
    if r.status_code != 200:
        raise CompanyError(UNREACHABLE)
    return body


def _service(url: str) -> str:
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise CompanyError("The install line is not complete. Copy the whole line from your Omna admin again.")
    return url.rstrip("/")


def join(key: str, team: str, service: str, service_key: str) -> dict:
    """Join with the company's key. Raises CompanyError, with nothing changed, when it did not work."""
    service = _service(service)
    old = load()
    # The id and key stay the same when this computer joins again, so it is never counted twice.
    device_id = old.get("device_id") or secrets.token_hex(16)
    if old.get("private_key"):
        private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(old["private_key"]))
    else:
        private = Ed25519PrivateKey.generate()
    answer = _call(service, service_key, "omna_join", {
        "p_key": key, "p_device_id": device_id,
        "p_public_key": base64.b64encode(private.public_key().public_bytes_raw()).decode(),
        "p_computer_name": platform.node().removesuffix(".local"),
        "p_os": {"Darwin": "macOS"}.get(platform.system(), platform.system()),
        "p_plugin_version": config.plugin_version(), "p_team": team})
    if not answer.get("token") or not answer.get("company_name"):
        raise CompanyError(UNREACHABLE)
    d = {"company_id": answer.get("company_id"), "device_id": device_id, "private_key": base64.b64encode(private.private_bytes_raw()).decode(),
         "service": service, "service_key": service_key, "token": answer["token"],
         "company_name": answer["company_name"], "team": answer.get("team") or "",
         "check_minutes": answer.get("check_minutes") or 5, "joined_at": time.time()}
    with _lock():
        now = load()                                # the running Omna may have counted while we asked,
        if now.get("token"):
            old = now
        else:                                       # or been told "removed": joining again ends the old token
            old.pop("defaults", None)
        if old.get("token") and old.get("service") == service and old.get("company_id") == d["company_id"]:
            d.update({k: old[k] for k in ("joined_at", "counted_to", "defaults") if k in old})   # joined again: no gap, nothing twice
        elif old.get("token"):
            _undo_defaults(old)
        _take_rules(d, answer.get("rules"))
    return d


# The settings a company may give a starting value. Not smart masking: the person turns that on (Constitution).
_STARTING = ("restore_browser", "file_uploads")


def _take_rules(d: dict, new) -> None:
    """Save ``d`` with the new rules, and give the settings a person may change their starting value.
    A starting value is set once; when the person changed it since, their choice stays."""
    if not isinstance(new, dict):
        _save(d)
        return
    from .policy import Policy

    d["rules"] = new
    given = d.setdefault("defaults", {})            # {setting: [value before, value given]}
    pol, changed = Policy.load(), False
    start = new.get("defaults")
    for k, v in (start if isinstance(start, dict) else {}).items():
        if k not in _STARTING or not isinstance(v, bool):
            continue
        mine = pol.own(k)
        if k in given and mine != given[k][1]:
            continue                                # the person's own choice
        given[k] = [given[k][0] if k in given else mine, v]
        if mine != v:
            pol.set_own(k, v)
            changed = True
    _save(d)                                        # what was there before is safe on disk first
    # shortcut: policy.json has no lock, so a click in the O menu in these same few ms could be lost; lock Policy.save's callers if it ever happens
    if changed:
        pol.save()


def _undo_defaults(d: dict) -> None:
    """The company is gone: a starting value nobody touched goes back to what it was."""
    from .policy import Policy

    pol, changed = Policy.load(), False
    for k, (before, value) in (d.get("defaults") or {}).items():
        if pol.own(k) == value != before:
            pol.set_own(k, before)
            changed = True
    if changed:
        pol.save()


def _forget(d: dict, **more) -> None:
    _undo_defaults(d)
    _save({**{k: d[k] for k in ("device_id", "private_key") if k in d}, **more})
    # The company's words go, but not the file: a message being masked right now may still be reading it.
    from . import ruleset
    both = config.home() / "ruleset-company.json"
    if both.exists():
        try:
            ruleset.write(json.loads(ruleset.text()), both)
        except (OSError, ValueError):
            both.unlink(missing_ok=True)


def check_rules() -> bool:
    """Ask for the company's rules. True when they changed (or the company removed this computer)."""
    d = load()
    if not d.get("token"):
        return False
    have = (d.get("rules") or {}).get("id")         # what the rules say, not only their version: a team move changes it too
    answer = _call(d["service"], d["service_key"], "omna_rules", {"p_token": d["token"], "p_have": have})
    with _lock():
        now = load()
        if now.get("token") != d["token"]:
            return False                            # left or joined again while we asked
        if answer.get("removed") is True:
            _forget(now, removed_from=now.get("company_name"))
            return True
        if isinstance(answer.get("rules"), dict):
            now["checked_at"] = time.time()
            _take_rules(now, answer["rules"])
            return True
        if time.time() - (now.get("checked_at") or 0) >= HOUR:      # not on every check: it only feeds the screen
            now["checked_at"] = time.time()
            _save(now)
        return False


# ---------------------------------------------------------------- hourly counts

def _at(rec: dict) -> float | None:
    try:
        return datetime.strptime(str(rec.get("ts")), "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except ValueError:
        return None


def _kinds(counts: dict[str, int]) -> dict[str, int]:
    """Omna's own kind names only. A label someone made up (`omna mask-always --label`) can be a project's name."""
    from .fakes import KNOWN_ENTITIES
    from .report import KIND_WORDS

    out: dict[str, int] = {}
    for kind, n in counts.items():
        kind = kind if kind in KNOWN_ENTITIES or kind in KIND_WORDS or kind == "CLIENT" else "CUSTOM"
        out[kind] = out.get(kind, 0) + n
    return out


# Open item 85: the fuller facts the team report needs, so it can show what the
# one-person report shows. On since the owner's yes of 2026-12-30. The employee's
# screen (`cli._company_facts`) and the privacy page say exactly what is sent.
MORE_FACTS = True


def more_facts() -> bool:
    return MORE_FACTS


def _facts(recs: list[dict], off_seconds: int) -> dict:
    """One hour's fuller facts: the one-person report's own numbers (`report.plain`).
    Names Omna knows itself only: never a web address, a file's name or a program's name.
    shortcut: a message an agent works on across the turn of an hour counts in both hours;
    count it once when a client's team report must match to the message."""
    from . import report

    p = report.plain([r for r in recs if r.get("note") not in report.CONTROL_NOTES], (True, 0), known_only=True)
    return {"messages": p["messages_checked"], "uploads": p["uploads_protected"], "off_seconds": off_seconds,
            "secrets": p["secrets"],
            "as_is": {u["what"]: u["count"] for u in p["sent_as_is_detail"]},
            "apps": [{"tool": t["tool"], "by": "chrome" if t["checked_by"] == "Omna Chrome extension" else "mac",
                      "messages": t["messages"], "fields": t["fields_masked"], "uploads": t["uploads_protected"],
                      "as_is": t["sent_as_is"]} for t in p["tools"]]}


def _off_by_hour(control: list[dict], first: int, last: int, since: float) -> dict[int, int]:
    """{hour: seconds protection was off in it}, from the pause / stop / back-on records."""
    from . import report

    lines = [(t, r) for r in control if (t := report._parse_ts(str(r.get("ts")))) is not None]
    if not lines:
        return {}
    zone = lines[0][0].tzinfo
    end = datetime.fromtimestamp((last + 1) * HOUR, zone)
    out: dict[int, int] = {}
    for p in report._off_periods(lines, datetime.fromtimestamp(max(since, first * HOUR), zone), end):
        start = p["start"].timestamp()
        stop = start + p["seconds"]
        for hour in range(int(start // HOUR), int(max(start, stop - 1) // HOUR) + 1):
            secs = int(min(stop, (hour + 1) * HOUR) - max(start, hour * HOUR))
            if secs > 0 and first <= hour <= last:
                out[hour] = out.get(hour, 0) + secs
    return out


def hour_counts(first: int, last: int, since: float) -> dict[int, dict]:
    """{hour: {"counts", "blocked", "pauses"}} for hours ``first``..``last`` (hours since 1970, UTC),
    from this computer's own records made after ``since``. The same count as every Omna screen.
    With ``more_facts()`` each hour also holds ``facts`` (open item 85)."""
    from . import pause, receipts

    days = [datetime.fromtimestamp(t).date() for t in (first * HOUR, (last + 1) * HOUR)]
    pad = timedelta(days=2)        # two days' room for timezone changes and midnight-crossing pauses
    if live := pause.state():      # a pause that is still on: its start line is read however long ago it began
        days[0] = min(days[0], datetime.fromtimestamp(live["since"]).date())
    by_hour: dict[int, list[dict]] = {}
    control: list[dict] = []
    paused = False
    for at, rec in sorted(((_at(r), r) for r in receipts.tail(0, since=days[0] - pad, until=days[1] + pad)), key=lambda x: x[0] or 0):
        if (note := rec.get("note")) in pause.NOTES:
            control.append(rec)
            again = paused and note == pause.NOTE_STOPPED      # `omna stop` during a Pause: one pause, as in the person's own report
            paused = note == pause.NOTE_PAUSED or again
            if again:
                continue
        if at is not None and at >= since and first <= int(at // HOUR) <= last:
            by_hour.setdefault(int(at // HOUR), []).append(rec)
    out = {}
    off = _off_by_hour(control, first, last, since) if more_facts() else {}
    for hour in sorted(set(by_hour) | set(off)):
        recs = by_hour.get(hour, [])
        got = {"counts": _kinds(receipts.details_once(recs)), "blocked": sum(map(receipts.was_blocked, recs)),
               "pauses": sum(r.get("note") in (pause.NOTE_PAUSED, pause.NOTE_STOPPED) for r in recs)}
        facts = _facts(recs, off.get(hour, 0)) if more_facts() else None
        if any(got.values()) or (facts and any(facts.values())):
            out[hour] = {**got, "facts": facts} if facts else got
    return out


def send_counts(now: float | None = None) -> int:
    """Send every finished hour not sent yet, oldest first. Returns how many the company took."""
    d = load()
    if not d.get("token"):
        return 0
    now = time.time() if now is None else now
    last = int((now - 60) // HOUR) - 1              # a minute's grace for a record being written
    first = max(int(d.get("counted_to") or int(d["joined_at"] // HOUR) - 1) + 1, last - KEEP_HOURS)
    if first > last:
        return 0
    private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(d["private_key"]))
    sent = 0

    def done(hour: int) -> bool:
        with _lock():
            cur = load()
            if cur.get("token") != d["token"]:
                return False
            cur["counted_to"] = hour
            _save(cur)
            return True

    for hour, got in sorted(hour_counts(first, last, d["joined_at"]).items()):
        batch = json.dumps({"hour": time.strftime("%Y-%m-%dT%H", time.gmtime(hour * HOUR)), "seq": hour,
                            "rules_version": (d.get("rules") or {}).get("version"), **got},
                           sort_keys=True, separators=(",", ":"))
        try:
            _call(d["service"], d["service_key"], "omna_counts",
                  {"p_token": d["token"], "p_batch": batch, "p_sig": base64.b64encode(private.sign(batch.encode())).decode()})
            sent += 1
        except CompanyError as e:
            if not e.refused or "no longer managed" in str(e):
                return sent                         # no answer, or removed: check_rules() says so next
        if not done(hour):                          # a refused hour is skipped, or it would hold up every later one
            return sent
    done(last)
    return sent


def tick(session=None) -> None:
    """One round of the background loop. Never raises."""
    for step in (check_rules, send_counts):
        try:
            step()
        except Exception:  # noqa: BLE001 - no answer or a full disk: the last rules stay, masking goes on
            pass
    if session is not None:
        apply(session)


def apply(session) -> None:
    """The one company setting a running Omna was started with, as it is now. Everything else is read live."""
    from .policy import Policy

    want = Policy.load().restore_secrets
    if session.restore_secrets != want:
        session.restore_secrets = want
        session._cache.clear()


def _minutes(v) -> int:
    return min(60, max(1, v)) if type(v) is int else 5


def start_loop(session, first_delay: float = 5.0) -> None:
    """Background thread for the running proxy. On a computer in no company it reads one small file every
    minute and calls nobody."""
    def _loop() -> None:
        time.sleep(first_delay)
        was = False
        while True:
            now = joined()
            if now or was:
                tick(session)
            was = now
            time.sleep(60 * _minutes(load().get("check_minutes")) if now else 60)

    threading.Thread(target=_loop, name="omna-company", daemon=True).start()


def leave() -> bool:
    """Leave the company, always. False when the company could not be told (offline)."""
    d = load()
    told = True
    try:
        _call(d["service"], d["service_key"], "omna_leave", {"p_token": d["token"]})
    except (CompanyError, KeyError):
        told = False
    with _lock():
        _forget(load() or d)                        # rules may have come in while we asked
    return told
