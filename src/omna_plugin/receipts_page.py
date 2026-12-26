"""The Receipts page (owner 2026-12-22, open item 53): 1 message you send = 1
line, on 127.0.0.1 only, behind the dashboard token.

The receipts only ever get new lines; this page adds them up. It reads the log
once, then only what was written since (``receipts.Follower``). The numbers on
top follow ``report.plain`` record by record, so the page, the report and the
menu bar agree. It holds counts and kinds, never a value: there is none in a
receipt."""

from __future__ import annotations

import bisect
import re
import threading
import time
from datetime import date, datetime, timedelta
from importlib import resources

from . import config, receipts, report

PERIODS = {1: "Today", 7: "Last 7 days", 30: "Last 30 days", 90: "Last 90 days", 365: "Last 1 year"}
FILTERS = {"all": None, "fields": "fields", "uploads": "uploads", "as_is": "as_is"}
PAGE = 25
_FULL_CHECK_SECONDS = 15 * 60
# shortcut: a receipt does not say that the agent is done, so a message counts as
# working until this long after its last request; write an end line if that matters.
_WORKING_SECONDS = 90
# Omna for Chrome writes what it hid, a file and the send as records of their own:
# they belong to the send right beside them, else to the next one on that site.
_BESIDE, _LATER = 20, 900

_COMPANY = {"Claude": "Anthropic", "Anthropic API": "Anthropic", "Anthropic": "Anthropic", "ChatGPT": "OpenAI",
            "OpenAI API": "OpenAI", "OpenAI": "OpenAI", "Gemini": "Google", "Gemini API": "Google", "AI Studio": "Google",
            "Antigravity": "Google", "Copilot": "Microsoft", "Le Chat": "Mistral", "Mistral API": "Mistral", "Grok": "xAI",
            "Meta AI": "Meta", "DeepSeek API": "DeepSeek", "GitHub Copilot API": "GitHub"}
_FROM = {"typed": "you typed", "file": "from a file", "helper": "from a helper", "app": "from a connected app"}
_FROM_LONG = {"typed": "You typed", "file": "A file", "helper": "A file its helper read", "app": "A connected app"}


def count_words(kind: str, n: int) -> str:
    """"1 email", "2 phone numbers", "1 API key"."""
    word = "email" if kind == "EMAIL" else report.kind_words(kind)
    if (word[1:2].islower() or word[1:2] == " ") and kind != "SSN":
        word = word[0].lower() + word[1:]
    word, paren, rest = word.partition(" (")
    if n != 1:
        word = word[:-1] + "ies" if re.search(r"[^aeiou]y$", word) else word + ("es" if word.endswith("s") else "s")
    return f"{n:,} {word}{paren}{rest}"


class _Line:
    """One message (or one record that is not part of any), a part per day: a
    period that begins in the middle of a message counts only its own part."""

    __slots__ = ("n", "id", "tool", "to", "site", "chat", "browser", "named", "last", "parts")

    def __init__(self, n: int, rec: dict, named: bool) -> None:
        host = str(rec.get("host") or rec.get("upstream") or rec.get("site") or "")
        self.n, self.named = n, named
        self.id = str((rec.get("msg") if named else "") or rec.get("hash") or n)[:16]
        app = report.app_words(rec.get("app"))
        self.tool = app if app in report._CODING_TOOLS and rec.get("door") != "chrome" else report.tool_words(rec)[0]
        self.site = report._site_words(host)
        self.to = _COMPANY.get(self.site, self.site)
        self.chat = str(rec.get("session") or self.tool)
        self.browser = False
        self.last = 0.0
        self.parts: dict[date, _Part] = {}


class _Part:
    __slots__ = ("at", "message", "sends", "fields", "again", "files", "pictures", "as_is", "why", "blocked")

    def __init__(self, at: float) -> None:
        self.at = at
        self.message = False                              # a message, by the report's rule
        self.sends: list[dict] = []                       # sends Omna for Chrome wrote down: a message unless the door saw it
        self.fields: dict[tuple[str, bool, str], int] = {}
        self.again = self.files = self.pictures = self.as_is = 0
        self.why: dict[str, int] = {}
        self.blocked = False


class _Book:
    """Every receipt so far, as lines."""

    def __init__(self) -> None:
        self.lines: list[_Line] = []
        self.by_msg: dict[str, _Line] = {}
        self.control: list[tuple[datetime, dict]] = []
        self.sends: list[tuple[date, dict]] = []         # what cli.chrome_messages reads
        self.old: list[tuple[date, _Part, list]] = []     # receipts from before 1.21: a detail once per period
        self.version = 0

    def _line(self, rec: dict, msg: str) -> _Line:
        line = self.by_msg.get(msg) if msg else None
        if line is None:
            line = _Line(len(self.lines), rec, bool(msg))
            self.lines.append(line)
            if msg:
                self.by_msg[msg] = line
        return line

    @staticmethod
    def _part(line: _Line, t: datetime) -> _Part:
        at = t.timestamp()
        line.last = max(line.last, at)
        return line.parts.setdefault(t.date(), _Part(at))

    def add(self, rec: dict) -> None:
        from .cli import _is_message
        from .system_door import _is_browser

        self.version += 1
        t = report._parse_ts(str(rec.get("ts", "")))
        note = str(rec.get("note") or "")
        if t is None:
            return
        t = t.astimezone()                               # this Mac's day now, as the report has it, wherever it was written
        if note in report.CONTROL_NOTES:
            self.control.append((t, rec))
            return
        if note == "tls-refused":
            return
        chrome = rec.get("door") == "chrome"
        message = not chrome and _is_message(rec)
        send = chrome and rec.get("kind") in ("sent", "file", "picture", "not_read")     # cli.chrome_messages picks
        sent = receipts.sent_in(rec)
        old = sent is None and (rec.get("finds") or rec.get("masked"))
        as_is = receipts.as_is_count(rec)
        files = (1 if rec.get("kind") in ("file", "picture") else 0) if chrome else int(rec.get("files") or 0)
        blocked = receipts.was_blocked(rec)
        if not (message or send or sent or old or as_is or files or blocked or rec.get("again")):
            return                                       # a website's own side request
        msg = rec.get("msg") if isinstance(rec.get("msg"), str) else ""
        line = self._line(rec, msg)
        part = self._part(line, t)
        browser = rec.get("door") in ("system", "deep") and _is_browser(rec.get("app"))
        line.browser = line.browser or chrome or browser
        part.message = part.message or message
        part.blocked = part.blocked or blocked
        if browser and message:
            line.last = part.at = t.timestamp() - (rec.get("ms") or 0) / 1000     # written when the reply ended
        if send or (browser and message):
            slim = {k: rec[k] for k in ("door", "kind", "ts", "host", "upstream", "app", "ms", "route", "status", "note",
                                        "bytes_in") if k in rec}
            self.sends.append((t.date(), slim))
            if send:
                part.sends.append(slim)
        for f in sent or []:
            kind = str(f.get("entity") or "?")
            to = part if f.get("msg") in (None, msg) else self._part(self._line(rec, str(f["msg"])), t)
            key = (kind, report._secret(kind, f.get("layer")), str(f.get("from") or ""))
            to.fields[key] = to.fields.get(key, 0) + f["n"]
        if old:
            self.old.append((t.date(), part, self._old_finds(rec)))
        part.again += sum(n for n in (rec.get("again") or {}).values() if isinstance(n, int))
        if chrome and rec.get("kind") == "picture":
            part.pictures += files
        else:
            part.files += files
        if as_is:
            part.as_is += as_is
            for word in self._as_is_words(rec):
                part.why[word] = part.why.get(word, 0) + 1

    @staticmethod
    def _old_finds(rec: dict) -> list[tuple]:
        """[(kind, is it a secret, its fingerprints, its number)], as report.plain reads them."""
        finds = [f for f in (rec.get("finds") or []) if isinstance(f, dict)]
        if finds:
            out = []
            for f in finds:
                kind = str(f.get("entity") or f.get("kind") or "?")
                fps = tuple(map(str, report._fps(f)))
                n = f["n"] if isinstance(f.get("n"), int) and f["n"] > 0 else 0
                if fps or n:
                    out.append((kind, report._secret(kind, f.get("layer")), fps, n))
            return out
        return [(k, report._secret(k), (), n) for k, n in (rec.get("masked") or {}).items() if isinstance(n, int) and n > 0]

    @staticmethod
    def _as_is_words(rec: dict) -> list[str]:
        if rec.get("kind") == "sent_as_is":
            kinds = rec.get("as_is") if isinstance(rec.get("as_is"), dict) else {}
            what = " and ".join(count_words(k, n) for k, n in sorted(kinds.items())) or "Private details"
            return [f"{what} sent as {'it was' if sum(kinds.values()) == 1 else 'they were'}, your choice"]
        kinds = [k for k in receipts.not_masked_kinds(rec.get("note")) if k in receipts.WHOLE_UNREAD and k != "could-not-read"]
        what = receipts.NOT_MASKED_WORDS.get(kinds[0], kinds[0]) if kinds else "a message or file"
        return [f"{what[0].upper()}{what[1:]} sent as it was, Omna could not read it"]


def _spoken(d: date) -> str:
    return f"{d.strftime('%A, %B')} {d.day}"


def _hour(h: int) -> str:
    return f"{h % 12 or 12} {'AM' if h < 12 else 'PM'}"


def _clock(t: datetime) -> str:
    return f"{t.hour % 12 or 12}:{t.minute:02d} {'AM' if t.hour < 12 else 'PM'}"


class _View:
    """The lines of one period, newest first, and their sums."""

    def __init__(self, book: _Book, days: int, now: datetime) -> None:
        from .cli import chrome_messages

        self.since = report._window_start(now, days).date()
        self.today = now.date()
        self.days = days
        real = {id(r) for r in chrome_messages([r for d, r in book.sends if d >= self.since])}
        # Before 1.21 the report counts a detail once in the whole period.
        extra: dict[int, dict] = {}
        seen: set[str] = set()
        for d, part, finds in book.old:
            if d < self.since:
                continue
            got = extra.setdefault(id(part), {})
            for kind, secret, fps, n in finds:
                if fps:
                    fresh = [x for x in fps if x not in seen]
                    seen.update(fresh)
                    n = len(fresh)
                if n:
                    got[(kind, secret, "")] = got.get((kind, secret, ""), 0) + n
        rows, loose, sends = [], [], {}
        for line in book.lines:
            parts = [(d, p) for d, p in line.parts.items() if d >= self.since]
            if not parts:
                continue
            row = {"id": line.id, "n": line.n, "line": line, "at": parts[0][1].at, "message": False, "fields": {}, "again": 0,
                   "files": 0, "pictures": 0, "as_is": 0, "why": {}, "blocked": False}
            for _d, p in parts:
                row["message"] = row["message"] or p.message or any(id(r) in real for r in p.sends)
                self._sum(row, p, extra.get(id(p), {}))
            if row["message"]:
                rows.append(row)
                if line.browser:
                    sends.setdefault(line.site, []).append(row)
            elif row["fields"] or row["files"] or row["pictures"] or row["as_is"] or row["blocked"]:
                loose.append(row)
        for v in sends.values():
            v.sort(key=lambda r: r["at"])
        times = {site: [r["at"] for r in v] for site, v in sends.items()}
        for row in loose:
            home = self._home(row, sends, times) if row["line"].browser else None
            if home is None:
                rows.append(row)
            else:
                self._sum(home, row, row["fields"])
        rows.sort(key=lambda r: (r["at"], r["n"]), reverse=True)
        newest: dict[str, str] = {}
        for r in rows:
            if r["line"].named:
                newest.setdefault(r["line"].chat, r["id"])
        self.working = {i for i in newest.values()}
        self.rows = rows
        self.pauses = [p for p in report._off_periods(book.control, report._window_start(now, days), now)]

    @staticmethod
    def _sum(row: dict, p, fields: dict) -> None:
        """Add a part of a line, or a whole loose row, to ``row``."""
        get = (lambda k: p[k]) if isinstance(p, dict) else (lambda k: getattr(p, k))
        for more in ([fields] if isinstance(p, dict) else [p.fields, fields]):
            for k, n in more.items():
                row["fields"][k] = row["fields"].get(k, 0) + n
        for k in ("again", "files", "pictures", "as_is"):
            row[k] += get(k)
        for k, n in get("why").items():
            row["why"][k] = row["why"].get(k, 0) + n
        row["blocked"] = row["blocked"] or get("blocked")

    @staticmethod
    def _home(row: dict, sends: dict, times: dict) -> dict | None:
        """The message a file or a hidden detail of Omna for Chrome went out with."""
        site, at = row["line"].site, row["at"]
        ts = times.get(site, [])
        i = bisect.bisect_left(ts, at - 2)
        if i < len(ts) and ts[i] <= at + _BESIDE:
            return sends[site][i]
        if i and ts[i - 1] >= at - _BESIDE:
            return sends[site][i - 1]
        return sends[site][i] if i < len(ts) and ts[i] <= at + _LATER else None

    # ---- what the page shows

    @staticmethod
    def numbers(rows) -> dict:
        rows = list(rows)
        return {"messages": sum(1 for r in rows if r["message"]), "fields": sum(sum(r["fields"].values()) for r in rows),
                "uploads": sum(r["files"] + r["pictures"] for r in rows), "as_is": sum(r["as_is"] for r in rows)}

    def kept(self, only: str, q: str) -> list[dict]:
        rows = self.rows
        if only == "fields":
            rows = [r for r in rows if r["fields"]]
        elif only == "uploads":
            rows = [r for r in rows if r["files"] or r["pictures"]]
        elif only == "as_is":
            rows = [r for r in rows if r["as_is"]]
        q = q.strip().lower()
        if q:
            rows = [r for r in rows if q in " ".join([r["line"].tool, r["line"].to, *r["why"], *(
                f"{report.kind_words(k)} {count_words(k, 2)}" for k, _s, _f in r["fields"])]).lower()]
        return rows

    def show(self, r: dict, now: float) -> dict:
        kinds: dict[tuple, int] = {}
        froms: dict[str, int] = {}
        for (kind, secret, src), n in r["fields"].items():
            kinds[(kind, secret)] = kinds.get((kind, secret), 0) + n
            froms[src] = froms.get(src, 0) + n
        n = sum(froms.values())
        small = []
        named = {k: v for k, v in froms.items() if k}
        if len(named) == 1 and len(froms) == 1 and "typed" not in named:
            small.append(self._from(next(iter(named))))
        elif len(named) > 1:
            small.append(", ".join(f"{v:,} {self._from(k)}" for k, v in sorted(named.items(), key=lambda kv: (kv[0] != "typed", -kv[1]))))
        for word, c in (("file", r["files"]), ("picture", r["pictures"])):
            if c:
                small.append(f"{c:,} {word}{'s' if c != 1 else ''} checked")
        if r["again"]:
            small.append(count_words("DUPLICATE", r["again"]) + " hidden again")
        line = r["line"]
        if r["id"] in self.working and now - line.last < _WORKING_SECONDS:
            status = "Working"
        elif r["blocked"]:
            status = "Blocked"
        else:
            status = report._row_status({"fields_masked": n or r["again"], "uploads_protected": r["files"] + r["pictures"],
                                         "sent_as_is": r["as_is"], "messages": 1})
        t = datetime.fromtimestamp(r["at"])
        return {"id": r["id"], "time": _clock(t), "day": "today" if t.date() == self.today else _spoken(t.date()),
                "tool": line.tool, "to": line.to, "status": status, "fields": n,
                "kinds": [{"words": count_words(k, v), "secret": s} for (k, s), v in sorted(kinds.items(), key=lambda kv: -kv[1])],
                "small": ", ".join(small), "as_is": [f"{w}{f' ({c:,} times)' if c > 1 else ''}" for w, c in r["why"].items()],
                "from": [{"words": _FROM_LONG.get(k, k) if k else "Made before Omna 1.21", "n": v}
                         for k, v in sorted(froms.items(), key=lambda kv: (kv[0] != "typed", -kv[1]))],
                "again": r["again"], "uploads": r["files"] + r["pictures"]}

    @staticmethod
    def _from(src: str) -> str:
        return _FROM.get(src, f"from {src}")

    def tree(self, rows: list[dict], open_: dict[str, int], now: float, pauses: bool) -> list[dict]:
        """Days, hours, then messages, newest first. Only what is open is sent."""
        by_day: dict[date, dict[int, list]] = {}
        for r in rows:
            t = datetime.fromtimestamp(r["at"])
            by_day.setdefault(t.date(), {}).setdefault(t.hour, []).append((r["at"], r))
        for p in self.pauses if pauses else []:
            t = p["start"].astimezone()
            by_day.setdefault(t.date(), {}).setdefault(t.hour, []).append((t.timestamp(), p))
        days = sorted(by_day, reverse=True)
        single = days if self.days <= 7 else [d for d in days if d >= self.today - timedelta(days=2)]
        out = [self._day(d, by_day[d], open_, now) for d in single]
        months: dict[tuple, list[date]] = {}
        for d in days[len(single):]:
            months.setdefault((d.year, d.month), []).append(d)
        for (y, m), ds in months.items():
            first, last = ds[-1], ds[0]
            name = f"{last.strftime('%B')} {y}" if (y, m) != (self.today.year, self.today.month) else (
                f"{last.strftime('%B')} {first.day} to {last.day}" if first != last else f"{last.strftime('%B')} {last.day}")
            key = f"m{y}-{m:02d}"
            g = {"id": key, "level": 0, "label": name, "sub": f"{len(ds)} day{'s' if len(ds) != 1 else ''}",
                 **self.numbers(self._messages(h for d in ds for h in by_day[d].values()))}
            if key in open_:
                g["groups"] = [self._day(d, by_day[d], open_, now, 1) for d in ds]
            out.append(g)
        return out

    @staticmethod
    def _messages(hours) -> list[dict]:
        return [x for h in hours for _at, x in h if "line" in x]

    def _day(self, d: date, hours: dict[int, list], open_: dict[str, int], now: float, level: int = 0) -> dict:
        key = f"d{d.isoformat()}"
        ago = (self.today - d).days
        g = {"id": key, "level": level, "label": {0: "Today", 1: "Yesterday"}.get(ago, _spoken(d)),
             "sub": _spoken(d) if ago in (0, 1) else "", **self.numbers(self._messages(hours.values()))}
        if key in open_:
            g["groups"] = [self._one_hour(d, h, hours[h], open_, now, level + 1) for h in sorted(hours, reverse=True)]
        return g

    def _one_hour(self, d: date, h: int, items: list, open_: dict[str, int], now: float, level: int) -> dict:
        key = f"h{d.isoformat()}-{h}"
        rows = self._messages([items])
        g = {"id": key, "level": level, "label": _hour(h), "sub": "", **self.numbers(rows)}
        if key in open_:
            items = sorted(items, key=lambda x: x[0], reverse=True)
            shown = items[:max(PAGE, open_[key])]
            g["lines"] = [self.show(x, now) if "line" in x else {"pause": self._pause(x)} for _at, x in shown]
            g["left"] = len(items) - len(shown)
        return g

    @staticmethod
    def _pause(p: dict) -> str:
        a, b = p["start"].astimezone(), p["end"].astimezone() if p["end"] else None
        if b is None:
            when = f"since {_clock(a)}"
        else:
            start = _clock(a)
            if a.date() == b.date() and (a.hour < 12) == (b.hour < 12):
                start = start.rsplit(" ", 1)[0]          # "2:00 to 2:15 PM"
            when = f"{start} to {_clock(b)}" + ("" if a.date() == b.date() else f", {_spoken(b.date())}")
        return f"{p['how']} {when}."


_LOCK = threading.Lock()
_state: dict = {"home": None, "full_at": 0.0, "checked": None, "follower": None, "book": None, "views": {}, "reader": None}
_QUICK_SECONDS = 0.7


def _read_all(home: str) -> None:
    """Read and check every receipt, on a thread of its own: a year of them
    takes seconds, and the page shows what it has meanwhile."""
    follower, book = receipts.Follower(), [_Book()]
    clock, checked = time.monotonic(), datetime.now().astimezone()
    try:
        with receipts.beside_the_loop():
            follower.catch_up(lambda rec: book[0].add(rec), lambda: book.__setitem__(0, _Book()))
        with _LOCK:
            if str(config.home()) == home:
                _state.update(home=home, follower=follower, book=book[0], full_at=clock, checked=checked, views={})
    finally:
        _state["reader"] = None


def _book(days: int, now: datetime) -> tuple[_Book | None, bool | None]:
    """(the lines, is the chain intact). While the first full read still runs: only
    the period's own files, chain None; or None for a long period, ask again."""
    home = str(config.home())
    if _state["home"] != home:
        _state.update(home=home, book=None, follower=None, views={})
    reader = _state["reader"]
    if reader is None and (_state["book"] is None or time.monotonic() - _state["full_at"] > _FULL_CHECK_SECONDS):
        # Again every 15 minutes: a line changed in the middle of the log is not seen by reading only its end.
        reader = _state["reader"] = threading.Thread(target=_read_all, args=(home,), daemon=True)
        reader.start()
    if _state["book"] is None and reader is not None:
        _LOCK.release()                                  # the reader needs it to hand the lines over
        try:
            reader.join(_QUICK_SECONDS)
        finally:
            _LOCK.acquire()
    if _state["book"] is not None:
        _state["follower"].catch_up(lambda rec: _state["book"].add(rec), lambda: _state.update(book=_Book(), views={}))
        return _state["book"], _state["follower"].verify()[0]
    if days > 30:
        return None, None
    part = _Book()
    for rec in receipts._iter_all(report._window_start(now, days).date() - timedelta(days=1)):
        part.add(rec)
    return part, None


def snapshot(days: int = 1, only: str = "all", q: str = "", open_: str = "", have: str = "") -> dict:
    """What the page shows now. ``open_``: the open rows, "id:how many lines"."""
    days = days if days in PERIODS else 1
    only = only if only in FILTERS else "all"
    wanted: dict[str, int] = {}
    for part in open_[:60000].split(","):
        m = re.fullmatch(r"([mdh][0-9-]{7,13})(?::(\d{1,6}))?", part)
        if m:
            wanted[m[1]] = int(m[2] or 0)
    with _LOCK, receipts.beside_the_loop():
        now = datetime.now().astimezone()
        book, ok = _book(days, now)
        if book is None:
            return {"wait": True}
        # The minute too: "Working" and a Pause still going on change without a new receipt.
        version = f"{book.version}.{int(now.timestamp()) // 30}.{int(_state['full_at'])}.{ok}"
        tag = f"{version}.{days}.{only}.{q}.{open_}"
        if have and have == tag:
            return {"same": True}
        key = (version, days, now.date())
        view = _state["views"].get(key)
        if view is None:
            view = _View(book, days, now)
            _state["views"] = {k: v for k, v in _state["views"].items() if k[0] == version} | {key: view}
        checked = _state["checked"]
    rows, all_ = view.kept(only, q), only == "all" and not q.strip()
    if not open_:                                        # first look: the newest day and its newest hour
        newest = [r["at"] for r in rows[:1]] + [p["start"].timestamp() for p in view.pauses[-1:] if all_]
        if newest:
            t = datetime.fromtimestamp(max(newest))
            wanted = {f"d{t.date().isoformat()}": 0, f"h{t.date().isoformat()}-{t.hour}": 0}
            if days > 7 and t.date() < now.date() - timedelta(days=2):
                wanted[f"m{t.year}-{t.month:02d}"] = 0       # its day is inside a month's row
    return {"tag": tag, "days": days, "period": PERIODS[days], "only": only,
            "total": view.numbers(view.rows), "again": sum(r["again"] for r in view.rows),
            "chain": {"intact": ok, "checked": _clock(checked) if ok is not None else ""},
            "open": sorted(wanted), "groups": view.tree(rows, wanted, now.timestamp(), all_)}


def render() -> str:
    """The page. It holds no data: it asks for it with the token."""
    page = resources.files("omna_plugin").joinpath("assets/receipts.html").read_text(encoding="utf-8")
    return page.replace("<!--LOGO-->", report.LOGO_SVG).replace("<!--PERIODS-->", "".join(
        f'<button role=menuitemradio data-d={d}>{w}</button>' for d, w in PERIODS.items()))
