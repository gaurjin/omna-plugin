"""``~/.omna/ruleset.json``: the allowlist, custom rules and switched-off categories.

This one file decides what is NOT masked, so (security review 2026-11-11,
finding 15):

* it is written owner-only (0600) and tightened if found looser — other
  users of the Mac could read which values a company marked safe;
* every receipt carries its fingerprint, so "the rules changed here" is on
  the record (one ``.+`` line used to switch all masking off with no trace);
* the masking engine (omna-pii-mask) refuses an allowlist pattern that
  matches everything and never lets a pattern spare a secret — this module
  only reports what the engine refused, so ``omna status`` can say it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading

import omna_pii_mask

from . import config

_cache: dict[str, tuple[tuple, dict]] = {}
# The kinds that may be switched off (cli.CATEGORIES). Never a secret.
_KINDS = {"PERSON", "EMAIL", "PHONE", "ADDRESS", "GOV_ID", "FINANCIAL", "HEALTH", "EMPLOYMENT", "DIGITAL", "BIRTH"}


def write(data: dict, p=None) -> None:
    """Save the ruleset, owner-only, in one step."""
    config.ensure_home()
    p = p or config.ruleset_path()
    tmp = p.with_suffix(f".json.{os.getpid()}-{threading.get_ident()}.tmp")   # the O menu and the running Omna both write
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def secure() -> None:
    """Tighten a ruleset file that someone else on this Mac could read or
    write (written 0644 before 0.6.21)."""
    p = config.ruleset_path()
    try:
        if p.stat().st_mode & 0o077:
            os.chmod(p, 0o600)
    except OSError:
        pass


def _stamp() -> tuple[int, int] | None:
    try:
        st = config.ruleset_path().stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


def always_rule(value: str, label: str = "CLIENT") -> dict:
    """The engine's rule for one Always-mask word: whole words only, any capitals."""
    edge = lambda c: r"\b" if c.isalnum() or c == "_" else ""   # noqa: E731
    return {"label": label, "pattern": "(?i)" + edge(value[0]) + re.escape(value) + edge(value[-1])}


_joined: list = [None]      # what the company copy below was last made from
_joined_lock = threading.Lock()


def in_use():
    """The file the masking engine reads: the person's own, or, on a computer in a company
    with rules, a copy with the company's words and kinds added. The own file is never changed,
    so leaving the company brings it back as it was. Never raises: a message is being masked."""
    from . import company

    own = config.ruleset_path()
    key = (str(own), _stamp(), company.stamp())     # before reading, or rules landing in between would look already taken in
    rules = company.locked()
    if not company.rules():
        return own
    both = config.home() / "ruleset-company.json"
    with _joined_lock:
        if _joined[0] == key and both.exists():
            return both
        try:
            data = json.loads(text())
            if not isinstance(data, dict):
                return own
            words = lambda k: [w.strip() for w in rules.get(k) or [] if isinstance(w, str) and len(w.strip()) >= 2]  # noqa: E731
            mine = data.get("allowlist") or []
            if rules.get("own_exceptions") is False:
                mine = [x for x in mine if str(x) in _BUILT_IN]
            always = [re.compile(always_rule(w)["pattern"]) for w in words("always_mask")]
            # A person's own exception never takes out a word the company always hides.
            # A hand-written pattern could (`Falc.n`), so with such words only exact values stay.
            if always:
                mine = [x for x in mine if str(x) in _BUILT_IN or (re.escape(_shown(str(x))) == str(x)
                                                                   and not any(rx.search(_shown(str(x))) for rx in always))]
            # In a group = a pattern to the engine, and a pattern never spares a secret (the console promises that).
            data["allowlist"] = [*mine, *(f"(?:{re.escape(w)})" for w in words("never_hide"))]
            data["custom_rules"] = [*(data.get("custom_rules") or []), *map(always_rule, words("always_mask"))]
            # The console shows every kind as hidden until it is unticked, so no list = hide them all.
            data["mask_off"] = [str(k) for k in rules.get("mask_off") or [] if str(k) in _KINDS]
        except (OSError, ValueError, TypeError):
            return own          # a broken own file: requests are refused and `omna status` says why, as always
        try:
            write(data, both)
        except OSError:         # a full disk: the last copy still holds the company's words; tried again next time
            return both if both.exists() else own
        _joined[0] = key
        return both


def summary() -> dict:
    """What the ruleset in use holds right now: its fingerprint (first 16 hex of the
    file's SHA-256; "" when there is no file), how many entries of each kind,
    and the allowlist patterns the engine refused. ``never`` and ``always`` are the
    person's own lists. Re-read only when a file changed."""
    from . import company

    home = str(config.home())
    stamp = (_stamp(), company.stamp())
    hit = _cache.get(home)
    if hit and hit[0] == stamp:
        return hit[1]
    out = {"fingerprint": "", "allowlist": 0, "custom_rules": 0, "mask_off": [], "ignored_allowlist": [], "error": "",
           "never": [], "always": [], "always_values": [], "never_patterns": []}
    p = in_use()
    if p.exists():
        try:
            raw = p.read_bytes()
            out["fingerprint"] = hashlib.sha256(raw).hexdigest()[:16]
            data = json.loads(raw)
            if isinstance(data, dict):
                out["allowlist"] = len(data.get("allowlist") or [])
                out["custom_rules"] = len(data.get("custom_rules") or [])
                out["mask_off"] = [str(c) for c in (data.get("mask_off") or [])]
                out["never_patterns"] = [str(x) for x in data.get("allowlist") or [] if str(x) not in _BUILT_IN]
                if p != config.ruleset_path():
                    data = json.loads(config.ruleset_path().read_bytes()) if config.ruleset_path().exists() else {}
                out["never"] = [_shown(str(x)) for x in data.get("allowlist") or [] if str(x) not in _BUILT_IN]
                out["always_values"] = [_shown(str(r.get("pattern", ""))) for r in data.get("custom_rules") or []
                                        if isinstance(r, dict)]
                out["always"] = [_shown(str(r.get("pattern", ""))) + ("" if r.get("label") == "CLIENT" else f" (as {r.get('label')})")
                                 for r in data.get("custom_rules") or [] if isinstance(r, dict)]
        except (OSError, ValueError):
            out["error"] = "cannot be read"
        check = getattr(omna_pii_mask, "ruleset_check", None)
        if check is not None and not out["error"]:
            try:
                out["ignored_allowlist"] = [str(x) for x in check(str(p)).get("ignored_allowlist", [])]
            except ValueError as e:
                out["error"] = str(e)
    if not company.rules() or _joined[0] == (str(config.ruleset_path()), *stamp):    # a copy that could not be written is tried again
        _cache[home] = (stamp, out)
    return out


# The entries every install starts with (engine.DEFAULT_ALLOWLIST): not the person's list.
_BUILT_IN = {r"127\.0\.0\.1", r"0\.0\.0\.0", r"::1", r"localhost"}


def _shown(pattern: str) -> str:
    """A list entry as the person typed it (``omna allow``/``mask-always``
    escape it); a hand-written pattern is shown as it is."""
    p = pattern.removeprefix("(?i)").removeprefix(r"\b").removesuffix(r"\b")
    plain = re.sub(r"\\(.)", r"\1", p)
    return plain if re.escape(plain) == p else pattern


# ------------------------------------------------------------------ the two lists
# "Never hide" (the allowlist, `omna allow`) and "Always mask" (custom rules,
# `omna mask-always`): the same words and the same rules in the menu bar, the
# reports and Omna for Chrome (owner items 47, 50, 53 — 2026-12-09).
NEVER_HIDE, ALWAYS_MASK = "never_hide", "always_mask"


def lists() -> dict[str, list[str]]:
    """The person's own words in each list, as typed. The built-in entries
    (localhost, 127.0.0.1, 0.0.0.0, ::1) are not the person's and are left out."""
    s = summary()
    return {NEVER_HIDE: list(s["never"]), ALWAYS_MASK: list(s["always_values"])}


def text() -> str:
    """The person's own ruleset (the file), or the one every install starts
    with when there is no file yet."""
    try:
        return config.ruleset_path().read_text()
    except OSError:
        from .engine import DEFAULT_ALLOWLIST
        return json.dumps({"allowlist": DEFAULT_ALLOWLIST, "custom_rules": []}, indent=2) + "\n"


def text_in_use() -> str:
    """The same for the file in use (Omna for Chrome masks with it, company words included)."""
    p = in_use()
    return p.read_text() if p != config.ruleset_path() else text()


def check_value(value: str) -> str | None:
    """The menu bar's rule for a list entry: one line, 2 to 200 characters.
    Returns the problem as a plain sentence, or None."""
    if not isinstance(value, str) or "\n" in value or "\r" in value or not 2 <= len(value.strip()) <= 200:
        return "Type one word or value, 2 to 200 characters, on one line."
    return None


def never_hide_locked() -> str | None:
    """A sentence when the company does not let people add their own Never hide words."""
    from . import company
    return company.set_by("own_exceptions") if company.locked().get("own_exceptions") is False else None


def change(which: str, op: str, value) -> str | None:
    """Add a word to, or remove it from, one of the two lists. Returns a plain
    sentence when nothing changed because of a problem, or None."""
    if which not in (NEVER_HIDE, ALWAYS_MASK) or op not in ("add", "remove"):
        return "Choose the Never hide or Always mask list, and add or remove."
    err = check_value(value) or (never_hide_locked() if (which, op) == (NEVER_HIDE, "add") else None)
    if err:
        return err
    value = value.strip()
    from .engine import MaskingSession
    if op == "add":
        try:
            (MaskingSession().allow if which == NEVER_HIDE else MaskingSession().mask_always)(value)
        except ValueError:
            return f"Omna's list file cannot be read, so nothing changed. Fix or remove {config.ruleset_path()}."
        return None
    p = config.ruleset_path()
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError):
        return None if not p.exists() else f"Omna's list file cannot be read, so nothing changed. Fix or remove {p}."
    if not isinstance(data, dict):
        return f"Omna's list file cannot be read, so nothing changed. Fix or remove {p}."
    if which == NEVER_HIDE:
        data["allowlist"] = [x for x in data.get("allowlist") or []
                             if str(x) in _BUILT_IN or (_shown(str(x)) != value and x != value)]
    else:
        data["custom_rules"] = [r for r in data.get("custom_rules") or []
                                if not (isinstance(r, dict) and _shown(str(r.get("pattern", ""))) == value)]
    write(data)
    return None


_SEEN_RX: list = [None, None]   # (patterns, compiled list)


def never_hide_count(text: str) -> int:
    """How many times the person's Never hide words appear in ``text`` — each
    one Omna left visible (owner item 53). Counts only; never a value.

    Each entry is compiled on its own. An entry may carry a global flag —
    ``(?i)acme``, which the engine honours — and that flag cannot sit inside
    the one alternation this used to build, so a single such entry made
    masking raise ``re.error`` for every request (found 2026-12-13). An entry
    that does not compile at all is skipped here; ``summary()`` reports it and
    ``omna status`` says requests are refused until it is fixed.
    """
    pats = summary()["never_patterns"]
    if not pats:
        return 0
    if _SEEN_RX[0] != pats:
        compiled = []
        for x in pats:
            try:
                compiled.append(re.compile(x))
            except re.error:
                continue
        _SEEN_RX[:] = [pats, compiled]
    seen: set[tuple[int, int]] = set()
    for rx in _SEEN_RX[1]:
        for m in rx.finditer(text):
            if m.end() > m.start():
                seen.add((m.start(), m.end()))
    return len(seen)


def fingerprint() -> str:
    return summary()["fingerprint"]
