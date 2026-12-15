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

"Never hide" can also hold a word for ONE app only (#197): kept under
``never_hide_in_apps`` (``{"App name": [pattern, ...]}``), which the engine
ignores. The engine refuses the whole file if an allowlist entry is anything
but a string, so app entries never go in ``allowlist`` itself. For a request
from an app that has entries, the engine reads a copy of this file with that
app's entries added to the allowlist (``for_app``) — so an app entry is
checked by exactly the same engine rules as an everywhere entry.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import os
import re
import tempfile

import omna_pii_mask

from . import config

_cache: dict[str, tuple[tuple[int, int] | None, dict]] = {}

IN_APPS = "never_hide_in_apps"

# Which app the text being masked right now comes from (#197). Set by the
# system door around each request, where the app is known; unset at the API
# door, so there only the everywhere list applies. A context variable, not an
# attribute: mitmproxy masks many flows at once (same as engine._SENDING_TO).
_APP: contextvars.ContextVar[str | None] = contextvars.ContextVar("omna_ruleset_app", default=None)


@contextlib.contextmanager
def from_app(app: str | None):
    """Mask inside this block as text sent by ``app``."""
    tok = _APP.set(app)
    try:
        yield
    finally:
        _APP.reset(tok)


def current_app() -> str | None:
    return _APP.get()


def _write_to(p, data: dict) -> None:
    """Save a rules file, owner-only, in one step."""
    config.ensure_home()
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=p.name + ".", suffix=".tmp")
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def write(data: dict) -> None:
    """Save the ruleset, owner-only, in one step."""
    _write_to(config.ruleset_path(), data)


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


def summary() -> dict:
    """What the ruleset holds right now: its fingerprint (first 16 hex of the
    file's SHA-256; "" when there is no file), how many entries of each kind,
    and the allowlist patterns the engine refused. Re-read only when the
    file changed."""
    home = str(config.home())
    stamp = _stamp()
    hit = _cache.get(home)
    if hit and hit[0] == stamp:
        return hit[1]
    out = {"fingerprint": "", "allowlist": 0, "custom_rules": 0, "mask_off": [], "ignored_allowlist": [], "error": "",
           "never": [], "always": [], "always_values": [], "never_patterns": [], "in_apps": {}}
    p = config.ruleset_path()
    if stamp is not None:
        try:
            raw = p.read_bytes()
            out["fingerprint"] = hashlib.sha256(raw).hexdigest()[:16]
            data = json.loads(raw)
            if isinstance(data, dict):
                out["allowlist"] = len(data.get("allowlist") or [])
                out["custom_rules"] = len(data.get("custom_rules") or [])
                out["mask_off"] = [str(c) for c in (data.get("mask_off") or [])]
                out["never_patterns"] = [str(x) for x in data.get("allowlist") or [] if str(x) not in _BUILT_IN]
                out["never"] = [_shown(x) for x in out["never_patterns"]]
                out["always_values"] = [_shown(str(r.get("pattern", ""))) for r in data.get("custom_rules") or []
                                        if isinstance(r, dict)]
                out["always"] = [_shown(str(r.get("pattern", ""))) + ("" if r.get("label") == "CLIENT" else f" (as {r.get('label')})")
                                 for r in data.get("custom_rules") or [] if isinstance(r, dict)]
                out["in_apps"] = _in_apps(data)
        except (OSError, ValueError):
            out["error"] = "cannot be read"
        check = getattr(omna_pii_mask, "ruleset_check", None)
        if check is not None and not out["error"]:
            try:
                out["ignored_allowlist"] = [str(x) for x in check(str(p)).get("ignored_allowlist", [])]
            except ValueError as e:
                out["error"] = str(e)
    _cache[home] = (stamp, out)
    return out


# The entries every install starts with (engine.DEFAULT_ALLOWLIST): not the person's list.
_BUILT_IN = {r"127\.0\.0\.1", r"0\.0\.0\.0", r"::1", r"localhost"}


def _in_apps(data: dict) -> dict[str, list[str]]:
    """The app-only Never hide entries, as ``{app: [pattern, ...]}``. Anything
    hand-edited into another shape is left out, never raised."""
    raw = data.get(IN_APPS)
    if not isinstance(raw, dict):
        return {}
    return {app: [x for x in pats if isinstance(x, str) and x]
            for app, pats in raw.items()
            if isinstance(app, str) and app and isinstance(pats, list) and any(isinstance(x, str) and x for x in pats)}


_app_files: dict[tuple[str, str, str], str] = {}


def for_app(app: str | None) -> str | None:
    """The rules file the engine reads for a request from ``app``: the
    person's ruleset with that app's Never hide entries added to the
    allowlist, or None when the app has none (then the ruleset itself is
    read). Rewritten only when the ruleset changed."""
    if not app:
        return None
    s = summary()
    extra = s["in_apps"].get(app)
    if not extra or s["error"]:
        return None
    key = (str(config.home()), s["fingerprint"], app)
    hit = _app_files.get(key)
    if hit and os.path.exists(hit):
        return hit
    try:
        data = json.loads(config.ruleset_path().read_text())
    except (OSError, ValueError):
        return None
    data.pop(IN_APPS, None)
    allow = list(data.get("allowlist") or [])
    data["allowlist"] = allow + [x for x in extra if x not in allow]
    p = config.home() / f"ruleset.app-{hashlib.sha256(app.encode()).hexdigest()[:12]}.json"
    _write_to(p, data)
    _app_files[key] = str(p)
    return str(p)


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
    """The ruleset exactly as the masking engine reads it (the file), or the
    one every install starts with when there is no file yet."""
    try:
        return config.ruleset_path().read_text()
    except OSError:
        from .engine import DEFAULT_ALLOWLIST
        return json.dumps({"allowlist": DEFAULT_ALLOWLIST, "custom_rules": []}, indent=2) + "\n"


def check_value(value: str) -> str | None:
    """The menu bar's rule for a list entry: one line, 2 to 200 characters.
    Returns the problem as a plain sentence, or None."""
    if not isinstance(value, str) or "\n" in value or "\r" in value or not 2 <= len(value.strip()) <= 200:
        return "Type one word or value, 2 to 200 characters, on one line."
    return None


def change(which: str, op: str, value) -> str | None:
    """Add a word to, or remove it from, one of the two lists. Returns a plain
    sentence when nothing changed because of a problem, or None."""
    if which not in (NEVER_HIDE, ALWAYS_MASK) or op not in ("add", "remove"):
        return "Choose the Never hide or Always mask list, and add or remove."
    err = check_value(value)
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
        def keep(x) -> bool:
            return str(x) in _BUILT_IN or (_shown(str(x)) != value and x != value)
        data["allowlist"] = [x for x in data.get("allowlist") or [] if keep(x)]
        # Taken off Never hide means taken off it in every app too (#197).
        apps = {app: [x for x in pats if keep(x)] for app, pats in _in_apps(data).items()}
        if IN_APPS in data:
            data[IN_APPS] = {app: pats for app, pats in apps.items() if pats}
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
    s = summary()
    pats = s["never_patterns"] + [x for x in s["in_apps"].get(current_app() or "", []) if x not in s["never_patterns"]]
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


def status_lines() -> list[str]:
    """For ``omna status``: one calm line, plus a loud one per problem."""
    s = summary()
    if not s["fingerprint"]:
        return ["ruleset:      none (built-in rules only)"]
    lines = [f"ruleset:      {s['allowlist']} allowlist entr{'y' if s['allowlist'] == 1 else 'ies'}, "
             f"{s['custom_rules']} custom rule(s)"
             + (f", switched off: {', '.join(s['mask_off'])}" if s["mask_off"] else "")
             + f"  ·  fingerprint {s['fingerprint']} (on every receipt)"]
    if s["always"]:
        lines.append(f"              Always mask: {', '.join(s['always'])}")
    if s["never"]:
        lines.append(f"              Never hide:  {', '.join(s['never'])}")
    for app, pats in sorted(s["in_apps"].items()):
        lines.append(f"              Never hide in {app} only:  {', '.join(_shown(x) for x in pats)}")
    for pat in s["ignored_allowlist"]:
        lines.append(f"              IGNORED allowlist entry {pat!r}: it matches everything, so it would switch masking off. "
                     f"Remove it from {config.ruleset_path()}")
    if s["error"]:
        lines.append(f"              PROBLEM: {config.ruleset_path()} {s['error']} — requests are refused until it is fixed or removed")
    return lines
