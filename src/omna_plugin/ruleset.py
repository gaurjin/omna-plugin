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
import unicodedata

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
    edge = lambda c: r"\b" if c.isalpha() or c.isdecimal() or c == "_" else ""   # noqa: E731 - not "m²": the engine sees a sign there
    return {"label": label, "pattern": "(?i)" + edge(value[0]) + re.escape(value) + edge(value[-1])}


def _own() -> dict:
    """The person's own file. ValueError when it cannot be used: it is then left alone, never
    replaced, because it holds the person's lists."""
    p = config.ruleset_path()
    try:
        data = json.loads(p.read_text() if p.exists() else text())
    except RecursionError:
        raise ValueError("not a list file") from None
    if not isinstance(data, dict) or not all(isinstance(data.get(k) or [], list) for k in ("allowlist", "custom_rules", "mask_off")):
        raise ValueError("not a list file")
    return data


def _same(entry: str) -> str:
    """Two entries with the same answer are the same word, in any capitals. Two
    hand-written patterns are the same only when they are exactly alike."""
    word = _shown(entry)
    if word == entry:           # written by hand
        word = entry.removeprefix("(?i)").removeprefix(r"\b").removesuffix(r"\b")
        if re.search(r"[\\^$*+?{}\[\]|()]", word):
            return entry
    return word.strip().casefold()


def _always_words(data: dict) -> set[str]:
    return {_same(str(r.get("pattern", ""))) for r in data.get("custom_rules") or [] if isinstance(r, dict)}


def _off_never_hide(data: dict, words: set[str]) -> list[str]:
    """Take these words off Never hide (the built-in entries are not the person's); returns them as typed."""
    entries = data.get("allowlist") or []
    off = [x for x in entries if str(x) not in _BUILT_IN and _same(str(x)) in words]
    if off:
        data["allowlist"] = [x for x in entries if x not in off]
    return [_shown(str(x)) for x in off]


def add(which: str, value: str, label: str = "CLIENT") -> str | None:
    """Put a word on one list. The same word is never on both (item 72): the latest choice
    wins, in one write, and the sentence that says it moved is returned. ValueError: the file
    cannot be read, and nothing changed."""
    value = value.strip()
    with config.file_lock("ruleset.lock"):
        data = _own()
        never, rules = data.get("allowlist") or [], data.get("custom_rules") or []
        data["allowlist"], data["custom_rules"] = never, rules
        if which == NEVER_HIDE:
            data["custom_rules"] = [r for r in rules if not (isinstance(r, dict) and _same(str(r.get("pattern", ""))) == _same(re.escape(value)))]
            moved = len(data["custom_rules"]) < len(rules)
            if re.escape(value) not in never:
                never.append(re.escape(value))
        else:
            rule = always_rule(value, label)
            if rule not in rules:
                rules.append(rule)
            moved = bool(_off_never_hide(data, {_same(rule["pattern"])}))
        write(data)
    if not moved:
        return None
    return f'Moved "{value}" from ' + ("Always mask to Never hide." if which == NEVER_HIDE else "Never hide to Always mask.")


_settled: list = [None]     # the file as it was when no word was on both lists


def _settle() -> None:
    """A word that is on both lists (a file edited by hand, or made before 1.24) stays hidden:
    it comes off Never hide, and the person is told once (``notes``). Never raises."""
    now = (str(config.ruleset_path()), _stamp())
    if now[1] is None or _settled[0] == now:
        return
    try:
        data = _own()
        if _off_never_hide(data, _always_words(data)):
            with config.file_lock("ruleset.lock"):
                data = _own()               # as it is now: another program may just have changed it
                off = _off_never_hide(data, _always_words(data))
                if off:
                    write(data)
                    write({"words": [*_note_words(), *off]}, _note_path())
        else:
            _settled[0] = now
    except (OSError, ValueError, TypeError):
        pass                    # a broken file: `omna status` says so; a full disk: tried again next time


def _note_path():
    return config.home() / "list-note.json"


def _note_words() -> list[str]:
    try:
        return [str(w) for w in json.loads(_note_path().read_text())["words"]]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def notes() -> list[str]:
    """What Omna changed in the person's lists by itself, until ``told``."""
    return [f'Omna took "{w}" off Never hide: it is also on Always mask, so it stays hidden.' for w in _note_words()]


def told() -> None:
    _note_path().unlink(missing_ok=True)


_joined: list = [None]      # what the company copy below was last made from
_joined_lock = threading.Lock()


def _company_words(rules: dict, which: str) -> list[str]:
    # The rule of every list entry: one the engine cannot take would make it refuse all of them.
    # Unseen signs are fine: a no-break space comes along from Word, Persian and Hindi words need joiners.
    return [w.strip() for w in rules.get(which) or [] if check_value(w) is None
            and not any(unicodedata.category(c) in ("Cc", "Cs") for c in w)]


_checked: dict[str, tuple] = {}     # path -> (time and size of the file, what the engine said)


def problem(p) -> str:
    """Why the masking engine cannot use this list file, or "". Looked at again only when it changed."""
    try:
        st = p.stat()
        stamp = (str(p), st.st_mtime_ns, st.st_size, st.st_ino)
        if _checked.get(str(p), (None,))[0] != stamp:
            said = ""
            try:
                if not isinstance(json.loads(p.read_bytes()), dict):
                    said = "cannot be read"
                elif check := getattr(omna_pii_mask, "ruleset_check", None):
                    check(str(p))
            except (ValueError, RecursionError) as e:
                said = str(e) if "invalid ruleset" in str(e) else "cannot be read"
            _checked[str(p)] = (stamp, said)
        return _checked[str(p)][1]
    except FileNotFoundError:
        return ""
    except OSError:
        return "cannot be read"


def _start() -> dict:
    from .engine import DEFAULT_ALLOWLIST
    return {"allowlist": list(DEFAULT_ALLOWLIST), "custom_rules": []}


def in_use():
    """The file the masking engine reads. Never one it cannot use, because then nothing would be
    hidden at all: the lists every install starts with take its place, and `omna status` says so."""
    own = config.ruleset_path()
    for p in dict.fromkeys((_joined_file(), own)):
        if not problem(p):
            return p
    start = config.home() / "ruleset-start.json"
    if not start.exists() or problem(start):
        try:
            write(_start(), start)
        except OSError:
            return config.home() / "no-ruleset"         # a full disk: the engine's own rules, without lists
    return start


def _joined_file():
    """The person's own file, or, on a computer in a company
    with rules, a copy with the company's words and kinds added. The own file is never changed,
    so leaving the company brings it back as it was. Never raises: a message is being masked."""
    from . import company

    _settle()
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
            data = _start() if problem(own) else json.loads(text())
            mine = data.get("allowlist") or []
            if rules.get("own_exceptions") is False:
                mine = [x for x in mine if str(x) in _BUILT_IN]
            words = _company_words(rules, "always_mask")
            always = [re.compile(always_rule(w)["pattern"]) for w in words]
            # A person's own exception never takes out a word the company always hides.
            # A hand-written pattern could (`Falc.n`), so with such words only exact values stay.
            if always:
                mine = [x for x in mine if str(x) in _BUILT_IN or (re.escape(_shown(str(x))) == str(x)
                                                                   and not any(rx.search(_shown(str(x))) for rx in always))]
            # In a group = a pattern to the engine, and a pattern never spares a secret (the console promises that).
            hidden = {w.casefold() for w in words}      # on both of the company's lists: hidden
            data["allowlist"] = [*mine, *(f"(?:{re.escape(w)})" for w in _company_words(rules, "never_hide") if w.casefold() not in hidden)]
            data["custom_rules"] = [*(data.get("custom_rules") or []), *map(always_rule, words)]
            # The console shows every kind as hidden until it is unticked, so no list = hide them all.
            data["mask_off"] = [str(k) for k in rules.get("mask_off") or [] if str(k) in _KINDS]
        except (OSError, ValueError, TypeError):
            return own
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
                    data = {} if problem(config.ruleset_path()) else json.loads(text())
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
    out["error"] = problem(config.ruleset_path()) or out["error"]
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
        return json.dumps(_start(), indent=2) + "\n"


def text_in_use() -> str:
    """The same for the file in use (Omna for Chrome masks with it, company words included)."""
    p = in_use()
    return p.read_text() if p != config.ruleset_path() and p.exists() else text()


def check_value(value: str) -> str | None:
    """The menu bar's rule for a list entry: one line, 2 to 200 characters.
    Returns the problem as a plain sentence, or None."""
    if not isinstance(value, str) or "\n" in value or "\r" in value or not 2 <= len(value.strip()) <= 200:
        return "Type one word or value, 2 to 200 characters, on one line."
    return None


def company_refuses(which: str, value: str) -> str | None:
    """A sentence when the company's rules would keep this word from working on this list."""
    from . import company
    if which == NEVER_HIDE and company.locked().get("own_exceptions") is False:
        return company.set_by("own_exceptions")
    if which == NEVER_HIDE and any(re.search(always_rule(w)["pattern"], value) for w in _company_words(company.locked(), "always_mask")):
        return f"{company.load().get('company_name')} always hides this word. Ask your Omna admin."
    if which == ALWAYS_MASK and value.strip().casefold() in {w.casefold() for w in _company_words(company.locked(), "never_hide")}:
        return f"{company.load().get('company_name')} never hides this word. Ask your Omna admin."
    return None


def change(which: str, op: str, value) -> str | None:
    """Add a word to, or remove it from, one of the two lists. Returns a plain
    sentence when nothing changed because of a problem, or None."""
    return change_and_tell(which, op, value)[0]


def change_and_tell(which: str, op: str, value) -> tuple[str | None, str | None]:
    """The same, and the sentence to show when the word moved here from the other list."""
    if which not in (NEVER_HIDE, ALWAYS_MASK) or op not in ("add", "remove"):
        return "Choose the Never hide or Always mask list, and add or remove.", None
    err = check_value(value) or (company_refuses(which, value) if op == "add" else None)
    if err:
        return err, None
    value = value.strip()
    p = config.ruleset_path()
    try:
        if op == "add":
            return None, add(which, value)
        if not p.exists():
            return None, None
        with config.file_lock("ruleset.lock"):
            data = _own()
            if which == NEVER_HIDE:
                data["allowlist"] = [x for x in data.get("allowlist") or []
                                     if str(x) in _BUILT_IN or (_shown(str(x)) != value and x != value)]
            else:
                data["custom_rules"] = [r for r in data.get("custom_rules") or []
                                        if not (isinstance(r, dict) and _shown(str(r.get("pattern", ""))) == value)]
            write(data)
    except ValueError:
        return f"Omna's list file cannot be read, so nothing changed. Fix or remove {p}.", None
    except OSError as e:
        return f"Omna could not save your lists, so nothing changed ({e.strerror}).", None
    return None, None


_SEEN_RX: list = [None, None]   # (patterns, compiled list)


def never_hide_count(text: str) -> int:
    """How many times the person's Never hide words appear in ``text`` — each
    one Omna left visible (owner item 53). Counts only; never a value.

    Each entry is compiled on its own. An entry may carry a global flag —
    ``(?i)acme``, which the engine honours — and that flag cannot sit inside
    the one alternation this used to build, so a single such entry made
    masking raise ``re.error`` for every request (found 2026-12-13). An entry
    that does not compile at all is skipped here; ``summary()`` reports it and
    ``omna status`` says the lists are not used until it is fixed.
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
