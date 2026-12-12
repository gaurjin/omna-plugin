"""Issue 9 (owner 2026-12-07): ONE shape check per kind — "does this value
look like its kind?" — used at every door of Omna's list of hidden values:

  * NOT when something is caught: a catch stays hidden where it was found
    (lesson 98: a name written in code, "maria = our new hire", must stay
    hidden there);
  * when the list is loaded (engine._merge): values that are PROVABLY not
    their kind (``junk``) are left out, so every Mac is cleaned by the update
    itself, no command needed;
  * before a kept value is hidden again in other text (engine._spreading).

Before this, one wrong smart guess ("open" as a person's name, "next" as an
email, "12" as an address) was kept for good and then hidden in every command
Claude Code wrote, in every chat, every day.

Each rule only says "provably not this kind" (lesson 98): a name has a capital
letter and is not only everyday words; an email has a local part, an @ and a
domain; a phone has at least 7 digits; an address is more than numbers and
everyday words; an ID or money number has enough digits; a link is a site
address, not a folder path. Kinds with no rule always fit.
"""
from __future__ import annotations

import re

_EXTRA_COMMON = frozenset("""
json jsonl yaml toml html css js ts py sh md txt csv pdf png jpg api url urls http https www com org net io ai
dev app apps cli ui os macos linux unix mac pc wifi usb cpu gpu ram github gitlab google chrome gemini grok
claude anthropic openai chatgpt copilot perplexity omna pytest npm pip uv brew venv repo git diff grep sed
awk bash zsh curl sudo stdin stdout stderr config env localhost proxy plugin pid ok id ids tmp src lib bin
login logout email true false none null pass fail todo
""".split())
_NOT_PEOPLE = frozenset({"True", "False", "None", "Null", "PASS", "FAIL", "OK", "TODO"})


# Claude Code's own tool names (owner 2026-12-12: "ToolSearch" was hidden as a
# person everywhere). They are the AI's own words, never a person.
_TOOL_NAMES = frozenset("""
Bash BashOutput KillShell Read Edit Write MultiEdit Glob Grep Agent Task TaskStop TaskOutput Skill ToolSearch
Workflow Monitor WebFetch WebSearch NotebookEdit TodoWrite AskUserQuestion EnterPlanMode ExitPlanMode
EnterWorktree ExitWorktree CronCreate CronDelete CronList ScheduleWakeup RemoteTrigger SendMessage ListAgents
ReadNotifications ReportFindings PushNotification SendUserFile EndConversation LSP SlashCommand
""".split())
_CAMEL = re.compile(r"(?:[A-Z][a-z]{2,}){2,}|[a-z]{3,}(?:[A-Z][a-z]{2,})+")     # ToolSearch, getUserName
_SHOUTING = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")                          # IDENT_KEYS, API_KEY


def code_identifier(v: str) -> bool:
    """A word that is code, not a person: a tool name, ``CamelCase`` (two or
    more parts of 3+ letters, so "McDonald" and "DeShawn" stay names),
    ``ALL_CAPS_WITH_UNDERSCORES``, or an ``mcp__tool__name``."""
    v = v.strip()
    if v in _TOOL_NAMES or "__" in v:
        return True
    if not (_CAMEL.fullmatch(v) or _SHOUTING.fullmatch(v)):
        return False
    # Reviewer 2026-12-12: "JohnSmith", "JOHN_SMITH" are names written as one word.
    _, names = _lists()
    return not any(p.lower() in names for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", v))


def is_tool_name(v: str) -> bool:
    """Exactly one of Claude Code's own tool names: never a person, not even once."""
    v = v.strip()
    return v in _TOOL_NAMES or v.startswith("mcp__")


def _read(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return [w.strip() for w in f if w.strip()]
    except OSError:
        return []


_COMMON: frozenset[str] | None = None
_NAMES: frozenset[str] | None = None


def _lists() -> tuple[frozenset[str], frozenset[str]]:
    """Everyday words and first names from this computer's own word lists
    (macOS /usr/share/dict, read here, never copied into Omna). Elsewhere the
    lists are empty and only the plain rules apply."""
    global _COMMON, _NAMES
    if _COMMON is None:
        _NAMES = frozenset(w.lower() for w in _read("/usr/share/dict/propernames"))
        _COMMON = frozenset(w for w in _read("/usr/share/dict/words") if w.islower()) | _EXTRA_COMMON
    return _COMMON, _NAMES


def _everyday(word: str) -> bool:
    """An everyday word or a bare number — not a first name."""
    w = word.strip(".,;:!?'\"()-")
    if not w or w.isdigit():
        return True
    common, names = _lists()
    return w.lower() in _EXTRA_COMMON or (w.lower() in common and w.lower() not in names)


def _named_parts(v: str) -> bool:
    """Two or more parts, one a first name: "maria_lopez", "john.smith_88"."""
    parts = [p.lower() for p in re.split(r"[\s_.\-]+", v) if p]
    _, names = _lists()
    if sum(p.isalpha() for p in parts) >= 3:
        return False                                      # "never_touch_names": code, not a user name
    return len(parts) >= 2 and any(p in names and p not in _EXTRA_COMMON for p in parts)


# AI products: "Claude Duet", "Gemini Diagnose" are product or folder names, not people,
# even though Claude and Gemini are also first names (owner 2026-[GOV_ID_11]).
_AI_PRODUCTS = frozenset({"claude", "gemini", "chatgpt", "copilot", "muse", "cursor", "codex", "grok", "perplexity",
                          "mistral", "deepseek", "llama", "poe", "kimi"})      # not "omna": "Omna Tiwari" stays a person


def _person(v: str) -> bool:
    if v in _NOT_PEOPLE or code_identifier(v) or "@" in v or "/" in v:
        return False
    if len(v.split()) >= 2 and v.split()[0].lower() in _AI_PRODUCTS:
        return False
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9]*(?:[_.\-][A-Za-z0-9]+)+", v) and _named_parts(v):
        return True                                       # a name written as a user name (issue 14 probes)
    if re.search(r"[\d\\_=<>{}\[\]|#$%^*+~`]", v):
        return False
    if re.search(r"[a-z]\.[a-z]{2,}", v):               # claude.ai, self.load
        return False
    words = v.split()
    if len(words) == 1 and v.isupper() and len(v) <= 3:  # "IP", "OK"
        return False
    if not any(w[:1].isupper() for w in words):           # "open", "next month"
        return False
    if len(words) == 2 and all(w[:1].isupper() and w[1:].islower() for w in words):
        return True                                       # "Rose Baker": two words in name case
    return not all(_everyday(w) for w in words)           # "Menu", "Check", "MASTER", "Chrome Web Store"


def _email(v: str) -> bool:
    return bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[A-Za-z]{2,}", v))


def _phone(v: str) -> bool:
    digits, letters = len(re.findall(r"\d", v)), len(re.findall(r"[A-Z]", v))
    if letters and digits < 3:
        return False
    return (digits + letters >= 7                         # "+1-800-FLOWERS" (letters on the keypad)
            and bool(re.fullmatch(r"\+?[\dA-Z\s().\-/]+(?:\s*(?i:x|ext\.?)\s*\d+)?", v)))


def _address(v: str) -> bool:
    if not re.search(r"[^\W\d_]{2,}", v):                 # "12", "94607", "+0"
        return False
    if re.search(r"\d", v):
        return True                                       # "1 Infinite Loop", "Flat 4, Park Lane"
    words = v.replace(",", " ").split()
    if len(words) == 1:
        return False                                      # one word, no number: "Spain", "Seattle"
    return not all(_everyday(w) for w in words)           # "New York" spreads only if not everyday words


def _id_number(v: str) -> bool:
    return len(re.findall(r"\d", v)) >= 4 and "/" not in v


def _money_number(v: str) -> bool:
    return (len(re.findall(r"\d", v)) >= 6
            or bool(re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9 ]{11,}", v)))   # IBAN


def _link_or_device(v: str) -> bool:
    if len(v) < 6 or re.search(r"[\s`'\"]", v) or v.startswith(("/", "~", ".")):
        return False
    rest = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", v)
    host = rest.split("/", 1)[0]
    if v.endswith("/") and not re.fullmatch(r"(?:[\w-]+\.)+[A-Za-z]{2,24}(?::\d+)?", host):
        return False                                      # "plugin/": a folder
    rest = rest.rstrip("/")                               # "linkedin.com/in/maria/" as copied from a browser
    if rest != v and "." not in rest.split("/", 1)[0]:
        return False                                      # "https://docs": a cut-off link
    if "/" in rest:
        head, path = rest.split("/", 1)
        if not re.fullmatch(r"(?:[\w-]+\.)+[A-Za-z]{2,24}(?::\d+)?", head):
            return False                                  # a folder path: src/x.py
        # A web link is not private (owner 2026-12-05) — a profile link is.
        from .engine import _HOSTING_SITES, _PERSON_PATHS, _PROFILE_SITES
        labels = [x.lower() for x in head.split(":")[0].split(".")[:-1]]
        words = [w for w in path.split("/") if w]
        if not words or len(words) > 2 or re.search(r"\.[A-Za-z0-9]{1,5}$", words[-1]):
            return False                                  # a repo, a download, a page: not the profile
        return (any(x in _PROFILE_SITES or x in _HOSTING_SITES for x in labels)
                or words[0].lower() in _PERSON_PATHS)
    if re.fullmatch(r"(?:[\w-]+\.)+[A-Za-z]{2,24}(?::\d+)?", rest):
        # A bare site or a file name ("https://www.muse.ai/", "notes.jsonl"):
        # never spread — `curl` and `cat` commands break (G34, 2026-12-07).
        # A personal site ("johnsmith.me") stays hidden where it is caught.
        return False
    return True                                           # handles, device and IP addresses


def _birth(v: str) -> bool:
    nums = re.findall(r"\d+", v)
    months = re.search(r"(?i)\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b", v)
    return len(nums) >= 3 or (bool(months) and len(nums) >= 2)


_CHECKS = {
    "PERSON": _person, "EMAIL": _email, "PHONE": _phone, "ADDRESS": _address,
    "GOV_ID": _id_number, "FINANCIAL": _money_number, "DIGITAL": _link_or_device, "BIRTH": _birth,
}


# "Provably not its kind" — the only values deleted from the list when it is
# loaded (lesson 98: a filter that removes masks is one-way; a value that is
# only doubtful, like "Smith" or "New York", stays in the list and keeps its
# stand-in, it just does not spread).
def _junk_person(v: str) -> bool:
    if code_identifier(v):
        return True                                       # "ToolSearch", "IDENT_KEYS": the AI's own words
    if v in _NOT_PEOPLE or not re.search(r"[^\W\d_]", v):
        return True                                       # "False", "12"
    if re.search(r"[A-Z]", v) or re.search(r"[^\x00-\x7f]", v) or _named_parts(v):
        return False                                      # "Smith", "Анна", "maria_lopez"
    words = re.findall(r"[A-Za-z]+", v)
    return bool(words) and all(_everyday(w) for w in words)   # "open", "next month" (not "lopez")


_SHORT_NUMBER = re.compile(r"[+\-]?[\d.,%:\s]{1,4}")
_JUNK = {
    "PERSON": _junk_person,
    "EMAIL": lambda v: "@" not in v,                                            # "next", "claude"
    "PHONE": lambda v: len(re.findall(r"\d", v)) < 7 and len(re.findall(r"[A-Za-z]", v)) < 3,   # "22", "+7"
    "ADDRESS": lambda v: not re.search(r"[^\W\d_]", v),                         # "12", "94607"
    "GOV_ID": lambda v: len(v) < 2 or bool(_SHORT_NUMBER.fullmatch(v) and len(re.findall(r"\d", v)) <= 3),
    "FINANCIAL": lambda v: bool(_SHORT_NUMBER.fullmatch(v) and len(re.findall(r"\d", v)) <= 3),   # "10"
    "BIRTH": lambda v: not re.search(r"\d", v),                                 # "Monday"
}


def junk(kind: str, value: str) -> bool:
    """True when ``value`` is provably not a ``kind``: deleted from the list on load."""
    v = value.strip()
    check = _JUNK.get(kind)
    return not v or (check is not None and check(v))


def fits(kind: str, value: str) -> bool:
    """True when ``value`` looks like a ``kind`` (a stand-in kind: PERSON,
    EMAIL…): only then is it hidden again wherever it appears. Kinds with no
    rule (CLIENT from "always mask", HEALTH…) always fit."""
    v = value.strip()
    check = _CHECKS.get(kind)
    return bool(v) and (check is None or check(v))
