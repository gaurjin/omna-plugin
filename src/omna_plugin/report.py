"""``omna report``: the weekly summary built from the local receipts.

This is the free, local seed of the paid evidence report: the same five beats
as the sample report (scan, protect, prove, trust, save) computed from what
this machine actually did. Counts only; no values ever enter a receipt, so
none can appear here.
"""

from __future__ import annotations

import html
import json
import math
import re
from collections import Counter
from pathlib import Path
from datetime import date, datetime, time, timedelta, timezone

from . import config, pause, receipts, ruleset, shared
from .engine import engine_version
from .screen import clean
from .screen import count as _n

SECRET_KINDS_HINT = ("KEY", "TOKEN", "SECRET", "PASSWORD", "JWT", "CONNECTION_STRING", "CREDENTIAL", "WEBHOOK")
WHAT_LEFT_THE_MACHINE = "masked requests only, to the AI provider you were already using; nothing to Omna"


def _parse_ts(ts: str) -> datetime | None:
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return None


def _pct(values: list[int], pct: float) -> int:
    """Nearest-rank percentile. An average hides the tail — if one request in
    twenty takes two seconds, the mean still reads fine and the person still
    feels it. p95 is the number that tells the truth about the slow ones."""
    if not values:
        return 0
    ordered = sorted(values)
    idx = max(0, math.ceil(pct * len(ordered)) - 1)
    return int(ordered[idx])


def _window_start(now: datetime, days: int) -> datetime:
    """Return local midnight ``max(days - 1, 0)`` days before ``now`` (N whole local calendar dates)."""
    start_date = now.date() - timedelta(days=max(days - 1, 0))
    return datetime.combine(start_date, time.min).astimezone()


def build(days: int = 7) -> dict:
    """Aggregate the last ``days`` whole local calendar dates of receipts into
    one dict, starting at local midnight on ``since`` (owner item 38,
    2026-12-09: Today starts at local midnight; applied to all N-day windows
    so they span N whole local calendar dates inclusive of today and agree
    with ``omna log --since``)."""
    all_recs = receipts.tail(0)
    now = datetime.now().astimezone()
    since = _window_start(now, days)
    recs = []
    period_recs: list[dict] = []          # every record of the period, in order (the exported report)
    control_recs: list[tuple[datetime, dict]] = []   # every pause/stop/back-on line, also from before the period (#212)
    for r in all_recs:
        t = _parse_ts(str(r.get("ts", "")))
        if t is None:
            continue
        if t.tzinfo is None:
            t = t.replace(tzinfo=now.tzinfo)
        if r.get("note") in CONTROL_NOTES:
            control_recs.append((t, r))
        if t >= since:
            period_recs.append(r)
        if t >= since and not (r.get("door") == "chrome" and r.get("kind") == "sent"):
            # Issue 18: a "sent" note only feeds `omna status`'s message count
            # (cli._chrome_sends_not_seen); here it would count a request twice.
            recs.append((t, r))
    by_day: Counter = Counter()
    by_upstream: Counter = Counter()
    by_app: Counter = Counter()
    by_door: Counter = Counter()
    tls_refused: Counter = Counter()
    bypassed_apps: set = set()
    sessions = set()
    ok = refused = failed = bypassed = 0
    failed_why: Counter = Counter()
    ms = []
    mask_ms = []
    distinct_secret: set = set()
    distinct_pii: set = set()
    n_validated = 0
    by_layer: Counter = Counter()
    # Requests that carried something Omna could not read, by what it was
    # (security review 2026-11-11, finding 7: never blocked, always reported).
    not_masked: Counter = Counter()
    n_not_masked = 0
    by_masking: Counter = Counter()   # fast / smart / fast-smart-not-ready, per request
    rulesets: list[str] = []          # ruleset fingerprints, in the order first seen (finding 15)
    # Protection switched off on purpose (Pause, `omna stop`) — finding 16.
    # These lines are not requests: they are taken out before anything is counted.
    # Each time protection was off: when, how it began, when it ended. The
    # count and the total below come from this one list (#212).
    pauses = _off_periods(control_recs, since, now)
    recs = [(t, r) for t, r in recs if r.get("note") not in CONTROL_NOTES]
    off_times = len(pauses)
    off_seconds = sum(p["seconds"] for p in pauses)
    for t, r in recs:
        n_validated += r.get("validated", 0) or 0
        by_day[t.strftime("%Y-%m-%d")] += 1
        by_upstream[r.get("upstream", "?")] += 1
        if r.get("app"):
            by_app[r["app"]] += 1
        # Older receipts (pre-Stage-2) have no "door" key at all; that is the
        # API door by definition, since it is the only door that existed then.
        by_door[r.get("door", "api")] += 1
        note = r.get("note")
        if r.get("masking"):
            by_masking[str(r["masking"])] += 1
        rs = r.get("ruleset")
        if isinstance(rs, str) and rs and rs not in rulesets:
            rulesets.append(rs)
        kinds = receipts.not_masked_kinds(note)
        if kinds or str(note or "").startswith("passthrough"):
            n_not_masked += 1
            not_masked.update(kinds or ["not-a-prompt"])
        if note == "bypassed-by-policy":
            bypassed += 1
            if r.get("app"):
                bypassed_apps.add(r["app"])
        if note == "tls-refused":
            tls_refused[(r.get("app") or "unknown app", r.get("host") or "?")] += 1
        if r.get("session"):
            sessions.add(r["session"])
        st = int(r.get("status", 0) or 0)
        if note in ("unparseable", "mask-failed"):
            refused += 1
        elif st == 101 or 200 <= st < 400:      # 101 = an open connection (WebSocket), no failure
            ok += 1
        else:
            failed += 1
            failed_why[_why_failed(st)] += 1
        if isinstance(r.get("ms"), int):
            ms.append(r["ms"])
        if isinstance(r.get("mask_ms"), int):
            mask_ms.append(r["mask_ms"])
        for tok in r.get("tokens") or []:
            (distinct_secret if str(tok).startswith("SECRET_") else distinct_pii).add(tok)
        if not r.get("tokens"):
            # A record with no stand-in names (Omna for Chrome's, #184): the
            # keyed value fingerprints say how many DIFFERENT values it held.
            for f in r.get("finds") or []:
                for fp in f.get("fp") or []:
                    (distinct_secret if f.get("layer") == "L2" else distinct_pii).add("fp:" + str(fp))
    tools: dict = {}
    for _, r in recs:
        name = _tool_name(r)
        row = tools.setdefault(name, {"tool": name, "how": DOOR_WORDS.get(str(r.get("door", "api")), str(r.get("door", "api"))),
                                      "requests": 0, "secrets": 0, "pii": 0})
        row["requests"] += 1
        row["secrets"] += int(r.get("secrets") or 0)
        row["pii"] += int(r.get("pii") or 0)
    example = None
    for _, r in reversed(recs):
        if r.get("finds") or r.get("masked"):
            example = {k: r.get(k) for k in ("ts", "door", "app", "host", "route", "status", "masked", "secrets", "pii",
                                             "finds", "prev", "hash") if r.get(k) not in (None, "", [], {})}
            break
    chain_ok, chain_n, chain_msg = receipts.verify()
    plain_numbers = plain([r for r in period_recs if r.get("note") not in CONTROL_NOTES], (chain_ok, chain_n))
    # The same rule as Fields masked everywhere (open item 50): every copy the
    # person sent, never the chat's history sent again.
    by_class = receipts.details_once([r for _, r in recs], by="class")
    by_kind = receipts.details_once([r for _, r in recs])
    by_layer = receipts.details_once([r for _, r in recs], by="layer")
    requests_with_catch = sum(1 for _, r in recs if (r.get("masked") or {}))
    # Fixed order (api, system, deep) so the report reads the same every week,
    # e.g. "deep 0" when no deep-capture app has been seen yet; any other
    # door name (future doors) is appended, largest first.
    door_order = ("api", "system", "deep")
    ordered_by_door = {name: by_door.get(name, 0) for name in door_order}
    for name, count in by_door.most_common():
        if name not in ordered_by_door:
            ordered_by_door[name] = count
    refused_breakdown = sorted(
        ({"app": app, "host": host, "count": count} for (app, host), count in tls_refused.items()),
        key=lambda x: (-x["count"], x["app"], x["host"]),
    )
    refused_struct = {"count": sum(tls_refused.values()), "by_app_host": refused_breakdown}
    return {
        "generated": now.strftime("%Y-%m-%d %H:%M %Z"),
        "generated_at": now.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "period_days": days,
        "since": since.strftime("%Y-%m-%d"),
        "engine": engine_version(),
        "home": str(config.home()),
        "requests": len(recs),
        "requests_ok": ok,
        "requests_refused": refused,
        "requests_failed": failed,
        # Why the provider said no, in plain words (Muse QA 2026-11-17: the
        # count had no reason anywhere).
        "failed_why": dict(failed_why.most_common()),
        "requests_with_catch": requests_with_catch,
        "requests_not_masked": n_not_masked,
        "not_masked": dict(not_masked.most_common()),
        "rulesets": rulesets,
        "by_masking": dict(by_masking.most_common()),
        "pauses": [{"start": p["start"].strftime("%Y-%m-%d %H:%M"), "end": p["end"].strftime("%Y-%m-%d %H:%M") if p["end"] else None,
                    "seconds": p["seconds"], "how": p["how"],
                    **({"began": p["began"].strftime("%Y-%m-%d %H:%M")} if p.get("began") else {})} for p in pauses],
        "protection_off_times": off_times,
        "protection_off_seconds": off_seconds,
        "sessions": len(sessions),
        "secrets_caught": by_class.get("secret", 0),
        "pii_caught": by_class.get("personal", 0),
        "distinct_secrets": len(distinct_secret),
        "distinct_pii": len(distinct_pii),
        # Checksum-proven catches. Deliberately NOT an average confidence
        # score: our L1/L2 confidences are fixed per-rule weights, so
        # averaging them with L3's real model probabilities would produce a
        # number that looks meaningful and isn't. "Proved by arithmetic" is
        # the honest statistic.
        "validated": n_validated,
        "by_layer": by_layer,
        "avg_mask_ms": int(sum(mask_ms) / len(mask_ms)) if mask_ms else 0,
        "p95_mask_ms": _pct(mask_ms, 0.95),
        "p50_ms": _pct(ms, 0.50),
        "p95_ms": _pct(ms, 0.95),
        "by_kind": by_kind,
        "by_day": dict(sorted(by_day.items())),
        "by_upstream": dict(by_upstream.most_common()),
        "by_app": dict(by_app.most_common()),
        "by_door": ordered_by_door,
        "bypassed": bypassed,
        "bypassed_apps": sorted(bypassed_apps),
        "refused": refused_struct,
        "avg_ms": int(sum(ms) / len(ms)) if ms else 0,
        "chain": {"intact": chain_ok, "receipts": chain_n, "message": chain_msg},
        "tools": sorted(tools.values(), key=lambda x: (-x["requests"], x["tool"])),
        "example": example,
        "what_left_the_machine": WHAT_LEFT_THE_MACHINE,
        # The exported Proof Report's numbers (PDF / CSV / JSON — issue 10).
        "plain": plain_numbers,
        # Owner item 53: the person's two lists — the counts of words now, and
        # how often each list was used in this period (never the words).
        "lists": {k: len(v) for k, v in ruleset.lists().items()},
        "left_visible": sum(int(r.get("left_visible") or 0) for _, r in recs),
        "always_masked": sum(int(r.get("always_masked") or 0) for _, r in recs),
    }


def _masking_line(d: dict) -> str:
    m = d.get("by_masking") or {}
    parts = [f"{k} for {_n(m[k], 'request')}" for k in ("smart", "fast") if m.get(k)]
    line = f"Masking used: {', '.join(parts)}." if parts else ""
    if m.get("fast-smart-not-ready"):
        line += (f"{' ' if line else ''}FAST ONLY for {_n(m['fast-smart-not-ready'], 'request')}: smart masking was on, "
                 "but its model had not arrived yet.")
    return line


CONTROL_NOTES = ("protection-paused", "protection-stopped", "protection-resumed")


def _off_periods(control: list[tuple[datetime, dict]], since: datetime, now: datetime) -> list[dict]:
    """Each time protection was off, cut to the report's period (#212).

    ``control`` is every pause / stop / back-on line of the whole log, in
    order. A time off is paired with its "back on" BEFORE the period is
    applied, so a pause that began before the period (paused 23:55, back on
    00:05) shows the part inside it, and one that is still going on runs to
    ``now``. ``began`` is set when the start shown is the period's start.
    """
    periods: list[dict] = []
    cur: dict | None = None
    for t, r in control:
        note = r.get("note")
        if note == "protection-resumed":
            secs = int(r.get("off_seconds") or 0)
            if cur is None:
                if not secs:
                    continue
                # Its start line is not in the log; the line itself says how long.
                cur = {"start": t - timedelta(seconds=secs), "how": "Paused or stopped"}
                periods.append(cur)
            cur["end"] = t
            cur["full"] = secs or max(0, int((t - cur["start"]).total_seconds()))
            cur = None
        elif cur is not None and cur["how"] == "Paused" and note == "protection-stopped":
            continue            # `omna stop` during a Pause: off without a break (pause._pause_becomes_stop)
        else:
            cur = {"start": t, "end": None, "full": 0, "how": "Paused" if note == "protection-paused" else "Stopped"}
            periods.append(cur)
    # No "back on" line: still off only if the pause note of that very pause is
    # there now. Otherwise the line was never written (Local Reports off at the
    # time) and nobody knows the end: listed in its own period, no time made up.
    live = pause.state() if cur is not None else None
    if live and abs(live["since"] - cur["start"].timestamp()) < 300 and 0 < live["until"] <= now.timestamp():
        # A timed Pause whose note stayed behind ended at its own end time.
        cur["end"] = cur["start"] + timedelta(seconds=live["until"] - cur["start"].timestamp())
        cur["full"] = int(live["until"] - cur["start"].timestamp())
        live = None
    going_on = cur if live and abs(live["since"] - cur["start"].timestamp()) < 300 else None
    out = []
    for p in periods:
        start, end = p["start"], p["end"]
        if p is going_on:
            first = max(start, since)
            seconds = max(0, int((now - first).total_seconds()))
        elif end is None:
            if start < since:
                continue
            first, seconds = start, 0
        else:
            if end < since or (end == since and start < since):
                continue        # over before the period began
            first = max(start, since)
            seconds = p["full"] if start >= since else max(0, int((end - first).total_seconds()))
        row = {"start": first, "end": end, "seconds": seconds, "how": p["how"]}
        if first > start:
            row["began"] = start
        out.append(row)
    return out


def _off_total(seconds: int) -> str:
    """"under a minute", or "about N minutes" — a 4-second stop is never "about 1 min" (B29)."""
    if seconds < 60:
        return "under a minute"
    mins = (int(seconds) + 30) // 60
    return f"about {_n(mins, 'minute')}"


def _ruleset_line(d: dict) -> str:
    """One ruleset for the whole period is the calm case; more than one means
    somebody changed what is NOT masked, and when is in the receipts."""
    rs = d.get("rulesets") or []
    if not rs:
        return ""
    if len(rs) == 1:
        return "The same rules were in force the whole time."
    return f"YOUR RULES CHANGED: {len(rs)} versions were in force. Which message used which:  `omna log --json`"


def _why_failed(status: int) -> str:
    """A provider error's status code, in plain words."""
    if status == 0:
        return "no connection to the provider"
    if status in (401, 403):
        return "sign-in refused by the provider"
    if status == 429:
        return "provider rate limit"
    if status in (400, 404, 413, 422):
        return "request rejected by the provider"
    if status >= 500:
        return "provider or network error"
    return f"other ({status})"


def _ai_service(why: str) -> str:
    """"provider" is our word; people read "AI service"."""
    return why.replace("provider", "AI service")


def why_failed_words(status: int) -> str:
    return _ai_service(_why_failed(status))


# What each door covers, for people who never read the design notes.
DOOR_WORDS = {
    "api": "coding tools (api)",
    "system": "browsers and desktop apps (system)",
    "deep": "apps that ignore the proxy (deep)",
}


HEALTH_LINE = ("Health data: Omna hid who the patient is. Illnesses, medicines, lab results and visit dates "
               "were left visible on purpose.")


def _health_caught(d: dict) -> bool:
    """Was any health identifier masked in this report's window? (Hera pilot,
    2026-11-17: say plainly that medical facts are not hidden, by design.)"""
    return any(w in k.upper() for k in d.get("by_kind") or {} for w in ("HEALTH", "MEDICAL", "INSURANCE", "DIAGNOSIS"))


def messages_by_tool(p: dict) -> list[tuple[str, int]]:
    """One line per tool: the same site seen by Omna and by its Chrome extension is one."""
    n: Counter = Counter()
    for t in p["tools"]:
        n[t["tool"]] += t["messages"]
    return n.most_common()


def render_text(d: dict) -> str:
    """`omna report` in Terminal: the Proof Report's own numbers (``plain``),
    so the two can never disagree."""
    from .screen import Screen

    p = d["plain"]
    s = Screen()
    day = PERIOD_TITLE.get(d["period_days"], "Last " + _n(d["period_days"], "day"))
    s.topic("Omna report", f"{day} (since {d['since']})")
    w = max(len(f"{p[k]:,}") for k in ("fields_masked", "uploads_protected", "sent_as_is"))
    s.topic("The three numbers")
    for key, what in (("fields_masked", "Fields masked"), ("uploads_protected", "Uploads protected"), ("sent_as_is", "Sent as-is")):
        s.lines.append(f"      {s.B}{p[key]:>{w},}{s.R}   {what}")

    if p["fields_masked"]:
        s.ok("What Omna hid", f"{_n(p['secrets'], 'secret')} and {_n(p['personal_details'], 'personal detail')}")
        s.grid([f"{k['kind']} {k['fields_masked']:,}" for k in p["kinds"]])
    else:
        s.off("What Omna hid", "Nothing: no secret and no personal detail was in your messages.")
    if _health_caught(d):
        s.under(HEALTH_LINE)

    if p["sent_as_is"]:
        s.note(f"Sent as-is: {_n(p['sent_as_is'], 'time')}", "Omna could not read these, or you chose to send them as they are:",
               *(f"    {x['what']}: {x['count']:,}" for x in p["sent_as_is_detail"]))
    elif not p["partly_checked"]:
        s.ok("Sent as-is: nothing")
    if p["partly_checked"]:
        s.note("Omna could not check:", *(f"{x['what']}: {x['count']:,}" for x in p["partly_checked"]))

    s.topic("Where your messages went")
    if p["tools"]:
        s.rows([(tool, _n(n, "message")) for tool, n in messages_by_tool(p)])
        s.under(f"{_n(p['messages_checked'], 'message')} in all.")
    else:
        s.under("There were no messages in this time.")
    failed = sum(p["errors"].values())
    if failed:
        s.under(f"{failed:,} did not get through to the AI:", *(f"    {_ai_service(why)}: {n:,}" for why, n in p["errors"].items()))
    s.under(f"Omna blocked {p['blocked']:,}." if p["blocked"] else "Omna blocked none.")
    if d["bypassed_apps"]:
        s.under(f"These apps skipped Omna, because you said so: {', '.join(d['bypassed_apps'])}")
    if p["connections_closed"]:
        s.note("Some apps closed the connection themselves", "Nothing was sent those times, so nothing leaked.",
               *(f"    {x['app']}: {_n(x['count'], 'time')}" for x in p["connections_closed"]))

    (s.ok if p["record_chain_intact"] else s.bad)(
        "Proof", f"{_n(p['records_on_this_mac'], 'record')} on {config.this_computer()}, none changed." if p["record_chain_intact"]
        else f"A record was changed or is missing: {d['chain']['message']}")
    if p["records_not_written"]:
        s.under(f"{_n(p['records_not_written'], 'record')} could not be written.")
    off = d.get("protection_off_times", 0)
    s.under(*([] if off else ["Masking was never paused or stopped in this time."]),
            *(line for line in (_ruleset_line(d), _masking_line(d)) if line))
    if off:
        s.note(f"Protection was off {_n(off, 'time')}, {_off_total(d.get('protection_off_seconds', 0))} in total",
               "You paused or stopped Omna. In that time browsers and desktop apps went to the AI unmasked.")
    for x in d.get("pauses", []):
        began = f" (began {x['began']})" if x.get("began") else ""
        end = f"back on {x['end']}, {_duration(x['seconds'])}" if x["end"] else "not back on in this time" + _so_far(x, ", ")
        s.under(f"    {x['how']} {x['start']}{began}, {end}")

    if d["avg_mask_ms"] or d["avg_ms"]:
        s.topic("Speed", f"Masking took {d['avg_mask_ms']:,} ms per message on average, on {config.this_computer()}.",
                f"The AI then took {d['avg_ms'] / 1000:.1f} seconds on average to answer.")
    s.gap()
    s.rows([("Save or share it:", "`omna report --html report.html`"), ("Another period:", "`omna report --days 30`")], indent=2)
    return s.text()


_HOST_TOOLS = {"chatgpt.com": "ChatGPT (web)", "chat.openai.com": "ChatGPT (web)", "claude.ai": "Claude (web)",
               "gemini.google.com": "Gemini (web)", "api.anthropic.com": "Claude Code / Anthropic API",
               "api.openai.com": "OpenAI API", "copilot.microsoft.com": "Copilot (web)"}


def _tool_name(r: dict) -> str:
    """The AI tool a record belongs to, in plain words."""
    if r.get("door") == "chrome":
        return f"{_site_words(str(r.get('host') or r.get('site') or ''))} (Omna Chrome extension)"
    host = str(r.get("host") or r.get("upstream") or "")
    app = str(r.get("app") or "")
    if r.get("door", "api") == "api":
        return _HOST_TOOLS.get(host, "Coding tools") if host else "Coding tools"
    word = _HOST_TOOLS.get(host)
    if app and word:
        return f"{word} in {app}"
    return app or word or (_site_words(host) if host else "unknown")


# The page's layout, words and colours: ONE file for the one-person report made
# here and the team report made on omna.dev (open item 84). omna-website keeps
# a byte-for-byte copy (src/content/report-template.html); change both together.
_TEMPLATE = (Path(__file__).parent / "assets" / "report.html").read_text(encoding="utf-8")
_REPORT_CSS = _TEMPLATE.split("<style>", 1)[1].split("</style>", 1)[0]
_TAG = re.compile(r"\{\{\{(\w+)\}\}\}|\{\{([#^]?)(\w+)\}\}")


def fill(template: str, *views: dict) -> str:
    """Fill the layout with a view: the few rules of Mustache the page needs,
    the same in omna-website's report-layout.ts. ``{{name}}`` is escaped,
    ``{{{name}}}`` is not; ``{{#name}}…{{/name}}`` repeats for each item of a
    list, or shows once for anything else that is not empty; ``{{^name}}…``
    shows when it is empty. A name is looked up in the item first, then outside
    it. A block never sits inside a block of the same name."""
    def get(name: str):
        for view in reversed(views):
            if name in view:
                return view[name]
        return ""

    out, pos = [], 0
    while (m := _TAG.search(template, pos)) is not None:
        out.append(template[pos:m.start()])
        raw, kind, name = m.groups()
        if raw:
            out.append(str(get(raw)))
            pos = m.end()
        elif kind:
            close = "{{/" + name + "}}"
            stop = template.index(close, m.end())
            inner, value = template[m.end():stop], get(name)
            if kind == "^":
                out.append("" if value else fill(inner, *views))
            else:
                for item in value if isinstance(value, list) else [value] if value else []:
                    out.append(fill(inner, *views, item) if isinstance(item, dict) else fill(inner, *views))
            pos = stop + len(close)
        else:
            out.append(html.escape(str(get(name))))
            pos = m.end()
    out.append(template[pos:])
    return "".join(out)


def _is_secret_kind(kind: str) -> bool:
    return any(h in kind for h in SECRET_KINDS_HINT) or kind.startswith("SECRET")


# Keys from build() that are safe to hand to someone else. Everything outside
# this list is dropped by share() — not filtered "if it looks sensitive", but
# dropped unless it is named here, so a field added to build() later can never
# leak into an export by default. Notably absent: "home" (a filesystem path,
# which carries the username) and "by_app" (which app names a person runs is
# their business, not the company's).
SHAREABLE_KEYS = (
    "period_days", "since", "engine",
    "requests", "requests_ok", "requests_refused", "requests_failed",
    "requests_with_catch", "requests_not_masked", "not_masked", "protection_off_times", "protection_off_seconds", "by_masking", "sessions",
    "secrets_caught", "pii_caught", "distinct_secrets", "distinct_pii",
    "avg_mask_ms", "avg_ms",
    "by_kind", "by_day", "by_door", "bypassed",
)


def share(d: dict, pol=None) -> dict:
    """Counts-only view of a report, safe to send to a company admin.

    This is the piece that answers "how do 100 machines become one report"
    without anyone standing up a server: each machine writes one of these,
    an admin collects them however they already move files around, and
    merge() adds them up.

    What is in here is numbers, plus the org/department tags the machine was
    enrolled with. What is NOT in here: prompt text, tokens, real values,
    hostnames, usernames, file paths, app names. The device id is random and
    machine-local — it exists so two files can be told apart, and so the same
    file sent twice can be spotted, nothing else.
    """
    from .policy import Policy

    pol = pol or Policy.load()
    out = {k: d[k] for k in SHAREABLE_KEYS if k in d}
    out["org"] = pol.org
    out["dept"] = pol.dept
    out["device_id"] = pol.device_id
    out["generated"] = d.get("generated", "")
    if d.get("generated_at"):
        out["generated_at"] = d["generated_at"]
    out["format"] = "omna-share-1"
    return out


_LEGACY_TZ_OFFSETS = {
    "UTC": timedelta(0),
    "GMT": timedelta(0),
    "Z": timedelta(0),
    "EST": timedelta(hours=-5),
    "EDT": timedelta(hours=-4),
    "CST": timedelta(hours=-6),
    "CDT": timedelta(hours=-5),
    "MST": timedelta(hours=-7),
    "MDT": timedelta(hours=-6),
    "PST": timedelta(hours=-8),
    "PDT": timedelta(hours=-7),
    "IST": timedelta(hours=5, minutes=30),
    "BST": timedelta(hours=1),
    "CET": timedelta(hours=1),
    "CEST": timedelta(hours=2),
    "EET": timedelta(hours=2),
    "EEST": timedelta(hours=3),
    "JST": timedelta(hours=9),
    "AEDT": timedelta(hours=11),
    "AEST": timedelta(hours=10),
    "ACDT": timedelta(hours=10, minutes=30),
    "ACST": timedelta(hours=9, minutes=30),
    "AWST": timedelta(hours=8),
    "NZDT": timedelta(hours=13),
    "NZST": timedelta(hours=12),
    "HKT": timedelta(hours=8),
    "SAST": timedelta(hours=2),
    "PKT": timedelta(hours=5),
    "AKST": timedelta(hours=-9),
    "AKDT": timedelta(hours=-8),
    "HST": timedelta(hours=-10),
}
_LEGACY_TS_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)\s+([A-Za-z]+|[+-]\d{2}:?\d{2})"
)


def _parse_share_ts(share: dict) -> datetime:
    """Parse an export's generation instant into a UTC-aware datetime."""
    raw_precise = share.get("generated_at")
    if raw_precise not in (None, ""):
        if not isinstance(raw_precise, str):
            raise ValueError(f"invalid generated_at timestamp: {raw_precise!r}")
        try:
            dt = datetime.fromisoformat(raw_precise.strip())
        except ValueError as exc:
            raise ValueError(f"invalid generated_at timestamp: {raw_precise!r}") from exc
        if dt.tzinfo is None:
            raise ValueError(f"generated_at timestamp must include a timezone: {raw_precise!r}")
        return dt.astimezone(timezone.utc)

    raw_legacy = share.get("generated")
    if raw_legacy in (None, ""):
        return datetime.min.replace(tzinfo=timezone.utc)
    if not isinstance(raw_legacy, str):
        raise ValueError(f"invalid generation timestamp: {raw_legacy!r}")
    text = raw_legacy.strip()
    try:
        dt = datetime.fromisoformat(text)
        return (dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except ValueError:
        pass
    m = _LEGACY_TS_RE.fullmatch(text)
    if not m:
        raise ValueError(f"invalid generation timestamp: {raw_legacy!r}")
    day, clock, tz_part = m.groups()
    try:
        base = datetime.fromisoformat(f"{day}T{clock}")
    except ValueError as exc:
        raise ValueError(f"invalid generation timestamp: {raw_legacy!r}") from exc
    if tz_part[0] in "+-":
        tz = datetime.strptime(tz_part.replace(":", ""), "%z").tzinfo
        return base.replace(tzinfo=tz).astimezone(timezone.utc)
    # A zone not in the list reads as UTC: only exports of one device are compared, and they share its zone
    # (merge() compares an old and a new export by the Mac's own clock).
    offset = _LEGACY_TZ_OFFSETS.get(tz_part.upper(), timedelta(0))
    return base.replace(tzinfo=timezone(offset)).astimezone(timezone.utc)


def _canonical_share(share: dict) -> str:
    normalized = dict(share)
    if share.get("generated_at"):
        normalized["generated_at"] = _parse_share_ts(share).isoformat()
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"))


def _is_share(d: dict) -> bool:
    return d.get("format") == "omna-share-1"


def merge(shares: list[dict]) -> dict:
    """Add up exported reports into a company view plus a per-department view.

    A device that appears twice (the same file collected from two places, or
    an admin re-running a collection) is counted ONCE — the latest generation
    instant wins. Without that, a rollup silently double-counts, which is
    the sort of error nobody catches because the number still looks plausible.
    """
    bad = [s for s in shares if not _is_share(s)]
    if bad:
        raise ValueError(
            f"{len(bad)} file(s) are not Omna share exports "
            "(expected \"format\": \"omna-share-1\" — did you pass a plain `--json` report?)"
        )

    by_device: dict[str, list[tuple[datetime, dict]]] = {}
    anonymous: list[dict] = []
    for s in shares:
        ts = _parse_share_ts(s)
        did = str(s.get("device_id") or "")
        if not did:
            # A machine that was never enrolled still has numbers worth adding;
            # it just cannot be de-duplicated, so keep every one of them.
            anonymous.append(s)
            continue
        by_device.setdefault(did, []).append((ts, s))

    latest: list[dict] = []
    for did, entries in by_device.items():
        if len({bool(s.get("generated_at")) for _, s in entries}) == 2:
            # A daylight saving transition can move the local clock backwards. Use
            # instants when the precise export confirms the displayed zone offset.
            labels = [str(s.get("generated") or "") for _, s in entries]
            matches = [_LEGACY_TS_RE.fullmatch(label) for label in labels]
            known = all(m and m[3].upper() in _LEGACY_TZ_OFFSETS for m in matches)
            try:
                confirmed = known and all(
                    0 <= (ts - _parse_share_ts({"generated": label})).total_seconds() < 60
                    for (ts, s), label in zip(entries, labels) if s.get("generated_at")
                )
            except ValueError:
                confirmed = False
            if confirmed:
                # A legacy label only has minute precision. Prefer the precise
                # export when both resolve to the start of the same minute.
                entries = [((ts, bool(s.get("generated_at"))), s) for ts, s in entries]
            else:
                # Older exports can use ambiguous zone names. Compare the Mac's
                # own clock when the precise export cannot confirm the offset.
                no_instant = datetime.min.replace(tzinfo=timezone.utc)
                entries = [((str(s.get("generated") or "")[:16], ts if s.get("generated_at") else no_instant), s) for ts, s in entries]
        max_ts = max(ts for ts, _ in entries)
        at_max = [s for ts, s in entries if ts == max_ts]
        unique: dict[str, dict] = {}
        for s in at_max:
            unique.setdefault(_canonical_share(s), s)
        if len(unique) > 1:
            label = at_max[0].get("generated_at") or at_max[0].get("generated") or "an unknown time"
            raise ValueError(
                f"ambiguous exports for device {did!r} at {label!r}: "
                "multiple differing reports share the same generation timestamp"
            )
        latest.append(next(iter(unique.values())))
    used = latest + anonymous

    def totals(group: list[dict]) -> dict:
        by_kind: Counter = Counter()
        by_day: Counter = Counter()
        by_door: Counter = Counter()
        not_masked: Counter = Counter()
        acc = {k: 0 for k in (
            "requests", "requests_ok", "requests_refused", "requests_failed",
            "requests_with_catch", "requests_not_masked", "protection_off_times", "protection_off_seconds", "sessions", "secrets_caught", "pii_caught",
            "distinct_secrets", "distinct_pii", "bypassed",
        )}
        for s in group:
            for k in acc:
                acc[k] += int(s.get(k, 0) or 0)
            by_kind.update(s.get("by_kind") or {})
            by_day.update(s.get("by_day") or {})
            by_door.update(s.get("by_door") or {})
            not_masked.update(s.get("not_masked") or {})
        acc["not_masked"] = dict(not_masked.most_common())
        acc["devices"] = len(group)
        acc["by_kind"] = dict(by_kind.most_common())
        acc["by_day"] = dict(sorted(by_day.items()))
        acc["by_door"] = dict(by_door.most_common())
        return acc

    by_dept: dict[str, list[dict]] = {}
    for s in used:
        by_dept.setdefault(str(s.get("dept") or "(no department)"), []).append(s)

    orgs = sorted({str(s.get("org") or "") for s in used} - {""})
    return {
        "format": "omna-merge-1",
        "org": orgs[0] if len(orgs) == 1 else ", ".join(orgs) if orgs else "(no organisation)",
        "devices": len(used),
        "files_read": len(shares),
        "duplicates_dropped": len(shares) - len(used),
        "company": totals(used),
        "departments": {d: totals(g) for d, g in sorted(by_dept.items())},
    }


def render_merge_text(m: dict) -> str:
    from .screen import Screen

    c = m["company"]
    s = Screen()
    s.topic(f"Omna company report: {clean(m['org'])}", f"{_n(m['devices'], 'computer')}"
            + (f" ({_n(m['duplicates_dropped'], 'duplicate file')} left out)" if m["duplicates_dropped"] else ""))
    s.ok("The whole company")
    s.rows([("Requests to AI", f"{c['requests']:,}"), ("Secrets hidden", f"{c['secrets_caught']:,}"),
            ("Personal details hidden", f"{c['pii_caught']:,}")])
    s.topic("By department")
    s.rows([(clean(dept), f"{_n(t['devices'], 'computer')}, {_n(t['requests'], 'request')}, {_n(t['secrets_caught'], 'secret')}, "
                   f"{_n(t['pii_caught'], 'personal detail')}") for dept, t in m["departments"].items()])
    s.say("Counts only: no messages, no real values, no names of people.")
    return s.text()


def to_json(d: dict) -> str:
    return json.dumps(d, indent=2)


# The Omna wordmark: Space Grotesk Bold (SIL Open Font Licence) letter outlines,
# the gradient O 1.3x as on omna.dev — drawn, so the report needs no font or
# internet (issue 10a: the system font drew the O wrong).
LOGO_SVG = re.search(r"<svg class=logo.*?</svg>", _TEMPLATE).group(0)


# ============================================================================
# The Proof Report people export from the menu bar (PDF, CSV, JSON) — issue 10,
# owner 2026-12-08: the design of omna.dev/sample-report, plain words, and ONE
# set of numbers in all three formats. Every number below comes from one pass
# over the period's records (``plain``): every copy the person
# sent is counted (receipts.sent_in), under its kind and the tool that sent it, so the
# kinds table, the tools table and the headline add up to the same number.

KIND_WORDS = {
    "CRYPTO_ADDRESS": "Crypto wallet", "MEDICAL_RECORD_NUMBER": "Medical record number",
    "INSURANCE_ID": "Health insurance ID", "MEDICAL_LICENSE": "Medical licence number",
    "DIAGNOSIS_CODE": "Diagnosis code", "NATIONAL_ID": "National ID number", "TAX_ID": "Tax ID number",
    "EMAIL": "Email address", "PHONE": "Phone number", "PERSON": "Name", "ADDRESS": "Street address",
    "PERSONAL_URL": "Personal profile link", "DATE_OF_BIRTH": "Date of birth", "BIRTH": "Date of birth",
    "SSN": "Social Security number", "SALARY": "Salary", "GOV_ID": "Government ID number",
    "FINANCIAL": "Bank or card number", "CREDIT_CARD": "Card number", "IBAN": "Bank account (IBAN)",
    "BANK_ACCOUNT": "Bank account number", "HEALTH": "Health identifier", "EMPLOYMENT": "Work detail",
    "DIGITAL": "Online ID", "IP_ADDRESS": "IP address", "PASSPORT": "Passport number",
    "DRIVER_LICENSE": "Driver's licence number", "GENERIC_SECRET": "Secret (other kind)", "PASSWORD": "Password",
    "PRIVATE_KEY": "Private key", "JWT": "Sign-in token (JWT)", "CONNECTION_STRING": "Database connection string",
}
_UPPER = {"AWS", "API", "ID", "URL", "SSN", "JWT", "IBAN", "IP", "SSH", "GCP", "NPM", "PAT", "OAUTH", "PGP", "DB",
          "HMAC", "SMTP", "GST", "PAN", "UPI", "IFSC", "TFN", "NHS", "SIN", "EIN", "ITIN"}

_SITE_WORDS = {h: name for name, hosts in shared.EXTENSION_SITES.items() for h in hosts} | {
    "api.anthropic.com": "Anthropic", "api.openai.com": "OpenAI", "generativelanguage.googleapis.com": "Gemini API",
    # Grok's box on x.com: the Omna Chrome extension masks there (shared.json keeps x.com apart: no file handling).
    "x.com": "Grok on X"}
_APP_WORDS = {"claude": "Claude Code", "node": "Claude Code", "Google Chrome": "Chrome", "Arc": "Arc",
              "Google Chrome for Testing": "Chrome", "Google Chrome Canary": "Chrome",
              # Safari's own network process (WebKit), item 55.
              "com.apple.WebKit.Networking": "Safari", "com.apple.Safari": "Safari",
              "Safari": "Safari", "Firefox": "Firefox", "Microsoft Edge": "Edge", "Brave Browser": "Brave",
              "Claude": "Claude desktop app", "ChatGPT": "ChatGPT desktop app", "Codex": "Codex",
              "python": "a Python program", "python3": "a Python program", "Cursor": "Cursor", "Code": "VS Code"}


def _site_words(host: str) -> str:
    """The AI product a web address belongs to, by name — never the raw address
    (owner item 39, 2026-12-09: "sdmntprcentralus.oaiusercontent.com" is
    ChatGPT's file storage). A site Omna really does not know (open item 90:
    one a person added with `omna hosts add`) keeps the plain "an AI service"."""
    if host in _SITE_WORDS:
        return _SITE_WORDS[host]
    from . import sites
    s = sites._site(host)
    if s is not None:
        return s.name
    named = {**sites.OTHER_SITES, **_SITE_WORDS}
    return next((name for h, name in named.items() if sites.on(host, h)), "an AI service")


def kind_words(kind: str) -> str:
    """A kind of private detail in plain words: EMAIL → "Email address"."""
    k = str(kind or "?").upper()
    if k in KIND_WORDS:
        return KIND_WORDS[k]
    words = [w if w in _UPPER else w.lower() for w in k.replace("-", "_").split("_") if w]
    text = " ".join(words) or "Other"
    return text[0].upper() + text[1:]


def _secret(kind: str, layer: str | None = None) -> bool:
    return layer == "L2" or _is_secret_kind(str(kind or "").upper())


def _fps(f: dict) -> list:
    """A find's value fingerprints (one may be written as a bare string)."""
    fps = f.get("fp")
    return [fps] if isinstance(fps, str) else list(fps or [])


# A macOS process or bundle name ("com.apple.WebKit.Networking") is never shown
# (owner item 55, 2026-12-09): it is named, or called "an app on this Mac".
_BUNDLE_ID = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+){2,}")
UNNAMED_APP = "an app on this Mac"
# Claude Code reaches Omna's own API door on this Mac; the Mac-wide door sees
# that hop as a request to 127.0.0.1 (owner item 56: a second "Claude Code" row).
_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_CODING_TOOLS = ("Claude Code", "Codex", "Cursor", "VS Code")


def app_words(raw: str | None, known_only: bool = False) -> str | None:
    """An app's name in plain words; None when Omna could not tell which app.
    ``known_only``: a name Omna does not know itself is never passed on (what a
    computer sends its company, open item 85: a program's name can be a project's)."""
    raw = clean(raw or "")
    if not raw or raw == "unknown app":
        return None
    if raw in _APP_WORDS:
        return _APP_WORDS[raw]
    if known_only or _BUNDLE_ID.fullmatch(raw):
        return UNNAMED_APP
    return raw


def tool_words(r: dict, known_only: bool = False) -> tuple[str, str]:
    """(the AI tool, what checked it) for one record, in plain words."""
    host = str(r.get("host") or r.get("upstream") or r.get("site") or "")
    site = _site_words(host)
    if r.get("door") == "chrome":
        return f"{site} in Chrome", "Omna Chrome extension"
    app = app_words(r.get("app"), known_only)
    if r.get("door", "api") == "api" or host in ("api.anthropic.com", "api.openai.com") or host in _LOCAL_HOSTS:
        if app is None and r.get("door", "api") != "api":
            return f"{site} (app not identified)", "Omna on this Mac"
        if app is None or app in _CODING_TOOLS:
            name = app or ("Claude Code" if host in ("api.anthropic.com", "") or host in _LOCAL_HOSTS
                           else "A coding tool")
            same = host in ("api.anthropic.com", "") or host in _LOCAL_HOSTS or app == "Codex"
            return (name if same else f"{name} → {site}"), "Omna on this Mac"
        return f"{app[0].upper() + app[1:]} → {site}", "Omna on this Mac"
    if app is None:
        return f"{site} (app not identified)", "Omna on this Mac"
    if app.endswith("desktop app"):
        return app, "Omna on this Mac"
    return f"{site} in {app}", "Omna on this Mac"


def plain(recs: list[dict], chain: tuple, known_only: bool = False) -> dict:
    """Every number of the exported report, from one pass (records in time order).
    A message is counted by the SAME rule as `omna status` and the menu bar
    (cli._is_message: no background pings, no empty or refused requests; an
    Omna for Chrome send only when the door did not see it already)."""
    from .cli import _is_message, chrome_messages
    chrome_sends = {id(r) for r in chrome_messages(recs)}
    seen: set[str] = set()
    messages: set[str] = set()
    failed: set[str] = set()
    by_masking: dict[str, set[str]] = {}
    kinds: dict[str, dict] = {}
    tools: dict[tuple, dict] = {}
    unread: Counter = Counter()
    partly: Counter = Counter()          # read, with one part not checked (a formula, a PDF's comments …)
    masking: Counter = Counter()
    errors: Counter = Counter()
    refused: Counter = Counter()
    blocked = 0
    for r in recs:
        tool, how = tool_words(r, known_only)
        note = str(r.get("note") or "")
        if note == "tls-refused":
            app = app_words(r.get("app"))
            refused[app if app and app != UNNAMED_APP else "an app Omna could not identify"] += 1
            continue
        row = tools.setdefault((tool, how), {"tool": tool, "checked_by": how, "messages": 0, "fields_masked": 0,
                                             "uploads_protected": 0, "sent_as_is": 0})
        is_msg = id(r) in chrome_sends if r.get("door") == "chrome" else _is_message(r)
        if is_msg and receipts.new_message(r, messages):
            row["messages"] += 1
        finds = [f for f in (r.get("finds") or []) if isinstance(f, dict)]
        new = Counter()
        sent = receipts.sent_in(r)
        if sent is not None:
            for f in sent:
                kind = str(f.get("entity") or "?")
                new[(kind, _secret(kind, f.get("layer")))] += f["n"]
        elif finds:
            for f in finds:
                kind = str(f.get("entity") or f.get("kind") or "?")
                fps = _fps(f)
                if fps:
                    fresh = [x for x in map(str, fps) if x not in seen]
                    seen.update(fresh)
                    if fresh:
                        new[(kind, _secret(kind, f.get("layer")))] += len(fresh)
                elif isinstance(f.get("n"), int) and f["n"] > 0:
                    new[(kind, _secret(kind, f.get("layer")))] += f["n"]
        else:
            for kind, n in (r.get("masked") or {}).items():
                if isinstance(n, int) and n > 0:
                    new[(kind, _secret(kind))] += n
        for (kind, is_secret), n in new.items():
            k = kinds.setdefault(kind, {"kind": kind_words(kind), "category": "secret" if is_secret else "personal",
                                        "fields_masked": 0})
            k["fields_masked"] += n
            row["fields_masked"] += n
        blocked += receipts.was_blocked(r)
        as_is = receipts.as_is_count(r)
        row["sent_as_is"] += as_is
        if r.get("door") == "chrome":
            if r.get("kind") in ("file", "picture"):
                row["uploads_protected"] += 1
            elif as_is:
                unread["your choice: Send as-is" if r.get("kind") == "sent_as_is"
                       else receipts.NOT_MASKED_WORDS.get(note.split(":", 1)[-1], "a file Omna could not read")] += as_is
        else:
            row["uploads_protected"] += int(r.get("files") or 0)
            kinds_here = receipts.not_masked_kinds(note)
            whole = [k for k in kinds_here if k in receipts.WHOLE_UNREAD and k != "could-not-read"]
            if as_is:
                what = (receipts.NOT_MASKED_WORDS.get(whole[0], whole[0]) if whole
                        else "a message Omna could not read")
                unread[what] += as_is
            for k in kinds_here:
                if k not in receipts.WHOLE_UNREAD:
                    partly[receipts.NOT_MASKED_WORDS.get(k, k)] += 1
            if note == "websocket-binary-not-masked":
                partly["data Omna cannot read (voice, for example)"] += 1
        if is_msg and r.get("masking") and r.get("door") != "chrome" \
                and receipts.new_message(r, by_masking.setdefault(str(r["masking"]), set())):
            masking[str(r["masking"])] += 1
        st = int(r.get("status", 200) or 0)
        if is_msg and r.get("door") != "chrome" and note not in ("unparseable", "mask-failed") and st != 101 and not 200 <= st < 400 \
                and receipts.new_message(r, failed):
            errors[_why_failed(st)] += 1
    rows = sorted(tools.values(), key=lambda x: (-x["messages"], -x["fields_masked"], x["tool"]))
    rows = [t for t in rows if t["messages"] or t["fields_masked"] or t["uploads_protected"] or t["sent_as_is"]]
    for t in rows:
        t["status"] = _row_status(t)
    kind_rows = sorted(kinds.values(), key=lambda x: (-x["fields_masked"], x["kind"]))
    fields = sum(k["fields_masked"] for k in kind_rows)
    return {
        "messages_checked": sum(t["messages"] for t in rows),
        "fields_masked": fields,
        "secrets": sum(k["fields_masked"] for k in kind_rows if k["category"] == "secret"),
        "personal_details": sum(k["fields_masked"] for k in kind_rows if k["category"] == "personal"),
        "uploads_protected": sum(t["uploads_protected"] for t in rows),
        "sent_as_is": sum(t["sent_as_is"] for t in rows),
        "record_chain_intact": bool(chain[0]),
        "records_on_this_mac": int(chain[1]),
        "records_not_written": int((receipts.missed() or {}).get("n", 0)),   # #186: a gap in the record
        "tools": rows,
        "kinds": kind_rows,
        "sent_as_is_detail": [{"what": w, "count": n} for w, n in unread.most_common()],
        "partly_checked": [{"what": w, "count": n} for w, n in partly.most_common()],
        "masking_used": dict(masking.most_common()),
        "errors": dict(errors.most_common()),
        "connections_closed": [{"app": a, "count": n} for a, n in refused.most_common()],
        "blocked": blocked,
    }


def _row_status(t: dict) -> str:
    """One status for every tool row, the same in the PDF, CSV and JSON (owner
    item 40, 2026-12-09: a row with only uploads and Sent as-is had none)."""
    if t["fields_masked"] or t["uploads_protected"]:
        return "Masked"            # item 57: a protected upload was masked, whatever else went as-is
    if t["sent_as_is"] and t["sent_as_is"] >= t["messages"]:
        return "Sent as-is"        # nothing else happened: everything went as it was
    return "Checked · nothing found"


_STATUS_PILL = {"Masked": "fixed", "Checked · nothing found": "corp", "Sent as-is": "open"}


def _duration(seconds: int) -> str:
    """'2 hours 5 minutes', '15 minutes', 'under a minute' — plain words."""
    mins = max(0, int(seconds)) // 60
    if mins < 1:
        return "under a minute"
    h, m = divmod(mins, 60)
    parts = ([f"{h} hour{'s' if h != 1 else ''}"] if h else []) + ([f"{m} minute{'s' if m != 1 else ''}"] if m else [])
    return " ".join(parts)


def _so_far(p: dict, lead: str = "") -> str:
    """'10 minutes so far' for a time off that is still going on (#212), else ''."""
    return f"{lead}{_duration(p['seconds'])} so far" if not p["end"] and p["seconds"] else ""


def list_lines(d: dict) -> list[str]:
    """The person's two lists, side by side (owner item 53, 2026-12-09): how
    many words each holds now and how often they were used in this period.
    Never the words themselves; the built-in entries are not the person's."""
    lists = d.get("lists") or {}
    return [f"Never hide: {_n(int(lists.get('never_hide') or 0), 'word')}, "
            f"left visible {_n(int(d.get('left_visible') or 0), 'time')}.",
            f"Always mask: {_n(int(lists.get('always_mask') or 0), 'word')}, "
            f"hidden {_n(int(d.get('always_masked') or 0), 'time')}."]


def period_range(d: dict) -> str:
    """Today: "2026-12-09, until 19:18 EST" — one date (owner item 59). Other
    periods: "from 2026-12-02 to 2026-12-09 19:18 EST"."""
    if d.get("period_days") == 1:
        day, _, clock = str(d["generated"]).partition(" ")
        return f"{day}, until {clock}" if clock else day
    return f"from {d['since']} to {d['generated']}"


def _blocked_words(n: int) -> str:
    if not n:
        return ", and none was blocked"
    return f"; Omna stopped {n} of them rather than send {'it' if n == 1 else 'them'} unmasked"


def _notes(d: dict) -> list[str]:
    """The "Good to know" lines, in plain sentences."""
    p, out = d["plain"], []
    n = d.get("protection_off_times", 0)
    if n:
        out.append(f"Omna was paused or stopped {_n(n, 'time')}, {_off_total(d.get('protection_off_seconds', 0))} in total. "
                   "In that time, messages went to AI without masking.")
    m = p["masking_used"]
    if m.get("smart") or m.get("fast"):
        parts = []
        if m.get("smart"):
            parts.append(f"smart masking (rules plus small AI models on this Mac) for {_n(m['smart'], 'message')}")
        if m.get("fast"):
            parts.append(f"fast masking (rules only) for {_n(m['fast'], 'message')}")
        out.append("Omna used " + " and ".join(parts) + ".")
    if m.get("fast-smart-not-ready"):
        out.append(f"{_n(m['fast-smart-not-ready'], 'message')} had fast masking only, because the smart masking models "
                   "were still downloading.")
    if d.get("avg_mask_ms"):
        out.append(f"Masking took {d['avg_mask_ms']} ms per message on average, on this Mac.")
    out += list_lines(d)
    if p["errors"]:
        why = ", ".join(f"{_ai_service(k)} {v}"
                        for k, v in p["errors"].items())
        out.append(f"The AI service answered {_n(sum(p['errors'].values()), 'message')} with an error ({why}).")
    closed = p["connections_closed"]
    if closed:
        total = sum(c["count"] for c in closed)
        who = ", ".join(f"{c['app']} {c['count']}" for c in closed)
        out.append(f"{_n(total, 'connection')} {'was' if total == 1 else 'were'} closed by the app before any message was sent ({who}). This happens "
                   "for a few seconds when Omna restarts. An app that does it every time does not let Omna check it.")
    if p["partly_checked"]:
        out.append("Omna could not check: " + ", ".join(f"{u['what']} ×{u['count']}" for u in p["partly_checked"]) + ".")
    if _health_caught(d):
        out.append("Health data: Omna hid who the patient is. Illnesses, medicines, lab results and visit dates "
                   "stay visible on purpose.")
    return out


def _example_rows(ex: dict | None) -> list[tuple[str, str]]:
    if not ex:
        return []
    tool, _how = tool_words(ex)
    hidden = Counter()
    for f in ex.get("finds") or []:
        if isinstance(f, dict):
            fps = _fps(f)
            hidden[kind_words(f.get("entity") or f.get("kind"))] += len(fps) if fps else int(f.get("n") or 0)
    if not hidden:
        for k, v in (ex.get("masked") or {}).items():
            hidden[kind_words(k)] += int(v or 0)
    when = str(ex.get("ts") or "").replace("T", " ")[:16]
    return [("When", when), ("Tool", tool), ("What Omna hid", ", ".join(f"{n} × {k}" for k, n in hidden.items()) or "—"),
            ("What the record keeps", "The time, the tool, the kinds and counts above. Never the message or the values."),
            ("Record code", str(ex.get("hash") or "")[:16] + "…"),
            ("Linked to the record before it", "Yes — changing or deleting any record breaks the chain")]


PERIOD_TITLE = {1: "Today", 7: "Last 7 days", 30: "Last 30 days"}


# The laws page (open item 86). On since the owner's yes of 2026-12-30.
# The lines only say "supports", never "compliant".
LAWS_ON = True


def laws_view(v: dict) -> dict:
    """The laws page for a report whose numbers are in ``v``: every line names
    numbers of this same report. The same file and rule as omna-website's team report."""
    doc = json.loads((Path(__file__).parent / "assets" / "report-laws.json").read_text(encoding="utf-8"))
    shown = {**{k: (label, v[k]) for k, label in doc["labels"].items()}, "proof": (v["proof_label"], v["proof_big"])}
    return {"has_laws": True, "laws_words": doc["words"], "laws_limit": doc["limit"],
            "laws": [{**law, "number": " · ".join(f"{shown[k][0]}: {shown[k][1]}" for k in law["numbers"])} for law in doc["laws"]]}


def view(d: dict) -> dict:
    """What the layout shows for this Mac: every word and number, ready to print."""
    v = _view(d)
    from . import stamp
    if stamp.on():                                  # the outside stamp (open item 89)
        v.update(stamps_view(stamp.summary(date.fromisoformat(str(d["since"])[:10]), date.today())))
        v["trust"].insert(1, {"a": "Sent to DigiCert", "b": "Once a day, and for each report you save from the menu bar: one 32-byte code made from the records "
                                                         "or the report file, and a random number. Nothing about you or this Mac. "
                                                         "The same setting turns it off."})
    if LAWS_ON:
        v.update(laws_view(v))
    return v


def stamps_view(s: dict) -> dict:
    """The outside stamps of the period, and the days that have none."""
    days = s["days_without"]
    return {"has_stamps": True,
            "stamps_words": ("Once a day an independent time-stamping service signs a code made from the records, with the date. "
                             "Only the code is sent. A record changed after its stamp no longer matches it, "
                             "also when someone with this Mac's password made every record code again."),
            "stamps": [{"day": x["day"], "n": x["n"], "at": str(x["at"]).replace("T", " ").replace("Z", " UTC"),
                        "status": "AS STAMPED" if x["ok"] else "DOES NOT CHECK OUT", "pill": "fixed" if x["ok"] else "open"}
                       for x in s["stamps"]],
            "stamps_missing": (f"No stamp on {_n(len(days), 'day')}: {', '.join(days)}. "
                               "No stamp was made on those days; the next stamp covers those records too.") if days else ""}


def _view(d: dict) -> dict:
    p = d["plain"]
    period = PERIOD_TITLE.get(d["period_days"], f"Last {d['period_days']} days")
    chain_ok = p["record_chain_intact"]
    notes = _notes(d)
    ex_rows = _example_rows(d.get("example"))
    return {
        "team": False,
        "title": f"Omna Proof Report · This Mac · {period}",
        "scope": "AI Protection Report · This Mac",
        "period": f"{period} · {period_range(d)}",
        "messages_checked": p["messages_checked"],
        "messages_sub": f"in this period · {p['blocked']} blocked",
        "fields_masked": p["fields_masked"],
        "fields_sub": f"{_n(p['secrets'], 'secret')} · {_n(p['personal_details'], 'personal detail')} · every copy you sent",
        "uploads_protected": p["uploads_protected"],
        "uploads_sub": "files and pictures checked",
        "sent_as_is": p["sent_as_is"],
        "as_is_cls": "warn" if p["sent_as_is"] else "",
        "as_is_sub": "you chose to, or Omna could not read it",
        "proof_label": "Record chain",
        "proof_big": "intact" if chain_ok else "BROKEN",
        "proof_cls": "ok" if chain_ok else "bad",
        "proof_sub": (f"{'all ' if p['records_on_this_mac'] != 1 else ''}{_n(p['records_on_this_mac'], 'record')} on this Mac"
                      f"{', none changed' if chain_ok else ''}"
                      + (f" · ⚠ {_n(p['records_not_written'], 'record')} could not be written"
                         if p.get("records_not_written") else "")),
        "summary": (f"{_n(p['messages_checked'], 'message')} went from this Mac to AI in this period{_blocked_words(p['blocked'])}. "
                    f"Omna hid {_n(p['fields_masked'], 'private detail')} on this Mac before they were sent, "
                    "and every message has a record."),
        "tools": [{**t, "status": t["status"].upper(), "pill": _STATUS_PILL[t["status"]]} for t in p["tools"]],
        "tools_none": "No AI messages in this period.",
        "tools_words": "Every AI tool this Mac sent a message to in this period, and what checked it. Fields masked counts every copy you sent; what an AI tool sends again by itself is hidden too, but not counted.",
        "catches_words": "Every copy you sent is counted. None of them left this Mac, so there is nothing to report as a leak.",
        "trust_words": "The exact list of what Omna sends to omna.dev, and what never leaves this Mac.",
        "catches": [{"kind": k["kind"], "cat": "secret" if k["category"] == "secret" else "pii",
                     "cat_word": "SECRET" if k["category"] == "secret" else "PERSONAL", "fields_masked": k["fields_masked"]}
                    for k in p["kinds"]],
        "unread": [{"what": u["what"][0].upper() + u["what"][1:], "count": u["count"]} for u in p["sent_as_is_detail"]],
        "unread_none": ("Nothing whole. One part was not checked: see Good to know." if p["partly_checked"]
                        else "Nothing. Every message and file was read."),
        "off_times": d.get("protection_off_times", 0),
        "has_pauses": bool(d.get("pauses")),
        "pauses": [{"how": x["how"], "start": x["start"] + (" (began " + x["began"] + ")" if x.get("began") else ""),
                    "end": x["end"] or "not back on in this period",
                    "long": _duration(x["seconds"]) if x["end"] else _so_far(x) or "—"} for x in d.get("pauses", [])],
        "has_notes": bool(notes),
        "notes": [{"text": n} for n in notes],
        "has_example": bool(ex_rows),
        "example": [{"a": a, "b": b} for a, b in ex_rows],
        "trust": [
            {"a": "Sent to omna.dev", "b": "Once a day: how many of each kind of private detail were hidden, plus a random install ID. "
                                           "Counts only. Turn it off with <code>OMNA_NO_TELEMETRY=1</code>."},
            {"a": "Only read, never sent", "b": 'Once a day Omna reads the newest version number from GitHub, so it can say '
                                                '"Update available". Nothing about you or this Mac is sent. The same setting turns it off.'},
            {"a": "Never leaves this Mac", "b": "Your messages and files, the hidden values themselves, the masked text, the AI's replies, "
                                               "and the list that maps a stand-in back to its value."}],
        "foot": [{"text": f"Omna {_public_version()} · masking engine (omna-pii-mask) {str(d['engine']).split('+')[0]}"},
                 {"text": "made on this Mac · your messages never reach Omna"}, {"text": f"made {d['generated']}"}],
    }


def render_html(d: dict) -> str:
    """The Proof Report in the design of omna.dev/sample-report (owner decision
    16, 2026-12-07; issue 10, 2026-12-08): same look, plain words, this Mac's
    real numbers. The layout is the one a team's report uses (open item 84).
    Nothing here loads from the internet."""
    return fill(_TEMPLATE, view(d))


def _public_version() -> str:
    from .menupanel import _version
    return _version()


def export_dict(d: dict) -> dict:
    """The JSON export: the same numbers and words as the PDF — no home folder,
    no layer names, no fingerprints."""
    p = d["plain"]
    return {
        "report": "Omna Proof Report",
        "computer": "This Mac",
        "period": {"name": PERIOD_TITLE.get(d["period_days"], f"Last {d['period_days']} days"),
                   "from": d["since"], "to": d["generated"], "shown_as": period_range(d)},
        "protection_was_off": d.get("pauses", []),
        "summary": {k: p[k] for k in ("messages_checked", "fields_masked", "secrets", "personal_details",
                                      "uploads_protected", "sent_as_is", "record_chain_intact",
                                      "records_on_this_mac")},
        "tools": p["tools"],
        "hidden_by_kind": p["kinds"],
        "sent_as_is": p["sent_as_is_detail"],
        "your_lists": {"never_hide": {"words": int((d.get("lists") or {}).get("never_hide") or 0),
                                      "left_visible_times": int(d.get("left_visible") or 0)},
                       "always_mask": {"words": int((d.get("lists") or {}).get("always_mask") or 0),
                                       "hidden_times": int(d.get("always_masked") or 0)}},
        "good_to_know": _notes(d),
        "omna": _public_version(),
        "masking_engine": "omna-pii-mask " + str(d["engine"]).split("+")[0],
    }


def to_export_json(d: dict) -> str:
    return json.dumps(export_dict(d), indent=2, ensure_ascii=False)


def to_csv(d: dict) -> str:
    """The CSV export: the PDF's tables, one after the other, plain words."""
    import csv
    import io

    x = export_dict(d)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Omna Proof Report", "This Mac", x["period"]["name"], x["period"]["shown_as"]])
    w.writerow([])
    w.writerow(["Summary", "Number"])
    words = {"messages_checked": "AI messages checked", "fields_masked": "Fields masked", "secrets": "Secrets",
             "personal_details": "Personal details", "uploads_protected": "Uploads protected",
             "sent_as_is": "Sent as-is", "record_chain_intact": "Record chain intact",
             "records_on_this_mac": "Records on this Mac (all time)"}
    for k, v in x["summary"].items():
        w.writerow([words[k], "yes" if v is True else "no" if v is False else v])
    w.writerow([])
    w.writerow(["Tool", "Checked by", "Messages", "Fields masked", "Uploads protected", "Sent as-is", "Status"])
    for t in x["tools"]:
        w.writerow([t["tool"], t["checked_by"], t["messages"], t["fields_masked"], t["uploads_protected"], t["sent_as_is"],
                    t["status"]])
    w.writerow([])
    w.writerow(["Kind", "Category", "Fields masked"])
    for k in x["hidden_by_kind"]:
        w.writerow([k["kind"], k["category"], k["fields_masked"]])
    w.writerow([])
    w.writerow(["Sent as-is", "Times"])
    nothing = "nothing whole; one part was not checked, see Good to know" if d["plain"]["partly_checked"] else "nothing"
    for u in x["sent_as_is"] or [{"what": nothing, "count": 0}]:
        w.writerow([u["what"], u["count"]])
    if x["good_to_know"]:
        w.writerow([])
        w.writerow(["Good to know"])
        for n in x["good_to_know"]:
            w.writerow([n])
    return out.getvalue()
