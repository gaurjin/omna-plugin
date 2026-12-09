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
from collections import Counter
from datetime import datetime, timedelta

from . import config, receipts, shared
from .engine import engine_version

SECRET_KINDS_HINT = ("KEY", "TOKEN", "SECRET", "PASSWORD", "JWT", "CONNECTION_STRING", "CREDENTIAL", "WEBHOOK")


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


def build(days: int = 7) -> dict:
    """Aggregate the last ``days`` days of receipts into one dict."""
    all_recs = receipts.tail(0)
    now = datetime.now().astimezone()
    since = now - timedelta(days=days)
    recs = []
    period_recs: list[dict] = []          # every record of the period, in order (the exported report)
    for r in all_recs:
        t = _parse_ts(str(r.get("ts", "")))
        if t is None:
            continue
        if t.tzinfo is None:
            t = t.replace(tzinfo=now.tzinfo)
        if t >= since:
            period_recs.append(r)
        if t >= since and not (r.get("door") == "chrome" and r.get("kind") == "sent"):
            # Issue 18: a "sent" note only feeds `omna status`'s message count
            # (cli._chrome_sends_not_seen); here it would count a request twice.
            recs.append((t, r))
    by_kind: Counter = Counter()
    by_day: Counter = Counter()
    by_upstream: Counter = Counter()
    by_app: Counter = Counter()
    by_door: Counter = Counter()
    tls_refused: Counter = Counter()
    bypassed_apps: set = set()
    sessions = set()
    n_secret = n_pii = 0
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
    control = [r for _, r in recs if r.get("note") in CONTROL_NOTES]
    recs = [(t, r) for t, r in recs if r.get("note") not in CONTROL_NOTES]
    off_times = sum(1 for r in control if r.get("note") != "protection-resumed")
    off_seconds = sum(int(r.get("off_seconds") or 0) for r in control if r.get("note") == "protection-resumed")
    for t, r in recs:
        for k, v in (r.get("masked") or {}).items():
            by_kind[k] += v
        n_secret += r.get("secrets", 0)
        n_pii += r.get("pii", 0)
        n_validated += r.get("validated", 0) or 0
        by_layer.update(r.get("by_layer") or {})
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
        elif 200 <= st < 400:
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
    # If the receipts carry no per-layer totals (older lines), fall back to a name hint.
    if n_secret == 0 and n_pii == 0 and by_kind:
        for k, v in by_kind.items():
            if any(h in k for h in SECRET_KINDS_HINT):
                n_secret += v
            else:
                n_pii += v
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
        "protection_off_times": off_times,
        "protection_off_seconds": off_seconds,
        "sessions": len(sessions),
        "secrets_caught": n_secret,
        "pii_caught": n_pii,
        "distinct_secrets": len(distinct_secret),
        "distinct_pii": len(distinct_pii),
        # Checksum-proven catches. Deliberately NOT an average confidence
        # score: our L1/L2 confidences are fixed per-rule weights, so
        # averaging them with L3's real model probabilities would produce a
        # number that looks meaningful and isn't. "Proved by arithmetic" is
        # the honest statistic.
        "validated": n_validated,
        "by_layer": dict(by_layer.most_common()),
        "avg_mask_ms": int(sum(mask_ms) / len(mask_ms)) if mask_ms else 0,
        "p95_mask_ms": _pct(mask_ms, 0.95),
        "p50_ms": _pct(ms, 0.50),
        "p95_ms": _pct(ms, 0.95),
        "by_kind": dict(by_kind.most_common()),
        # The same thing the status screen and the daily count show (#19, #14-15):
        # a detail resent in every turn of a chat is one detail, not one per turn.
        "by_kind_once": receipts.details_once([r for _, r in recs]),
        "by_layer_once": receipts.details_once([r for _, r in recs], by="layer"),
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
        "what_left_the_machine": "masked requests only, to the AI provider you were already using; nothing to Omna",
        # The exported Proof Report's numbers (PDF / CSV / JSON — issue 10).
        "plain": plain_numbers,
    }


def _not_masked_words(d: dict) -> str:
    words = {**receipts.NOT_MASKED_WORDS, "not-a-prompt": "a request that is not a prompt Omna can read"}
    return ", ".join(f"{words.get(k, k)} ×{v}" for k, v in (d.get("not_masked") or {}).items())


def _masking_line(d: dict) -> str:
    m = d.get("by_masking") or {}
    if not m:
        return "masking used: not recorded in this period"
    parts = []
    if m.get("smart"):
        parts.append(f"smart (rules + the on-device model) ×{m['smart']}")
    if m.get("fast"):
        parts.append(f"fast (rules only) ×{m['fast']}")
    line = "masking used: " + " · ".join(parts) if parts else "masking used:"
    if m.get("fast-smart-not-ready"):
        line += (f"{' · ' if parts else ' '}FAST ONLY ×{m['fast-smart-not-ready']} — smart masking was on, "
                 "but its model had not arrived yet")
    return line


CONTROL_NOTES = ("protection-paused", "protection-stopped", "protection-resumed")


def _protection_off_line(d: dict) -> str:
    n = d.get("protection_off_times", 0)
    if not n:
        return "masking was never paused or stopped in this period"
    mins = (d.get("protection_off_seconds", 0) + 59) // 60
    return (f"PROTECTION OFF: paused or stopped {n} time(s), about {mins} min in total — "
            "in that time browsers and desktop apps went to the AI unmasked")


def _ruleset_line(d: dict) -> str:
    """One ruleset for the whole period is the calm case; more than one means
    somebody changed what is NOT masked, and when is in the receipts."""
    rs = d.get("rulesets") or []
    if not rs:
        return "rules: no ruleset recorded in this period"
    if len(rs) == 1:
        return f"rules: one ruleset in force the whole period (fingerprint {rs[0]})"
    return (f"RULES CHANGED: {len(rs)} different rulesets were in force in this period "
            f"(fingerprints {', '.join(rs)}) — `omna log --json` shows which request used which")


def _not_masked_line(d: dict) -> str:
    n = d.get("requests_not_masked", 0)
    if not n:
        return "nothing was sent unread"
    return f"SENT UNREAD: {n} request(s) carried something Omna could not read — {_not_masked_words(d)}"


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


# What each door covers, for people who never read the design notes.
DOOR_WORDS = {
    "api": "coding tools (api)",
    "system": "browsers and desktop apps (system)",
    "deep": "apps that ignore the proxy (deep)",
}


HEALTH_LINE = ("health: Omna hid who the patient is; illnesses, medicines, lab results and visit dates "
               "were left visible on purpose")


def _health_caught(d: dict) -> bool:
    """Was any health identifier masked in this report's window? (Hera pilot,
    2026-11-17: say plainly that medical facts are not hidden, by design.)"""
    return any(w in k.upper() for k in d.get("by_kind") or {} for w in ("HEALTH", "MEDICAL", "INSURANCE", "DIAGNOSIS"))


def _speed_sentence(d: dict) -> str:
    """The two speed numbers, measured on different clocks (Muse QA 2026-11-17:
    "masking added 151 ms" next to "round trip 11 ms" read as a contradiction).
    The provider clock starts AFTER masking, and a quick refusal (for example a
    sign-in error) is answered in a few ms."""
    return (f"masking took {d['avg_mask_ms']} ms per request on average, before the request leaves this computer "
            "(the first request after a start also loads the masking model, so it is slower); "
            f"the AI provider then took {d['avg_ms']} ms on average to answer")


def render_text(d: dict) -> str:
    lines = [
        f"Omna weekly report  ·  last {d['period_days']} days (since {d['since']})  ·  generated {d['generated']}",
        "",
        f"PROTECT   {d['requests']} AI requests enabled, 0 blocked  ·  {d['requests_refused']} refused (unparseable)  ·  {d['requests_failed']} provider errors"
        + (" (" + ", ".join(f"{k} ×{v}" for k, v in (d.get("failed_why") or {}).items()) + ")" if d.get("failed_why") else ""),
        f"          {d['distinct_secrets']} distinct secrets kept off the wire ({d['secrets_caught']} occurrences)  ·  {d['distinct_pii']} distinct personal values tokenised ({d['pii_caught']} occurrences)  ·  {d['requests_with_catch']} requests had at least one catch",
    ]
    if d["by_kind"]:
        lines.append("          by kind: " + ", ".join(f"{k} ×{v}" for k, v in d["by_kind"].items()))
    if _health_caught(d):
        lines.append("          " + HEALTH_LINE)
    lines.append("          " + _not_masked_line(d))
    lines.append("          " + _ruleset_line(d))
    lines.append("          " + _protection_off_line(d))
    lines.append("          " + _masking_line(d))
    apps_str = " · ".join(
        f"{k} {v}" + (" (bypassed)" if k in d["bypassed_apps"] else "") for k, v in d["by_app"].items()
    ) or "none seen"
    refused = d["refused"]
    if refused["count"]:
        refused_str = "refused: " + " · ".join(f"{e['app']} → {e['host']} ×{e['count']}" for e in refused["by_app_host"])
    else:
        refused_str = "no refusals"
    lines += [
        f"SCAN      {len(d['by_upstream'])} AI destination(s): " + ", ".join(f"{k} ({v})" for k, v in d["by_upstream"].items()) + f"  ·  {d['sessions']} Claude Code session(s)",
        f"          apps: {apps_str}  ·  {refused_str}",
        f"PROVE     receipt chain {'INTACT' if d['chain']['intact'] else 'BROKEN'} ({d['chain']['receipts']} receipts, {d['chain']['message']})",
        f"TRUST     {d['what_left_the_machine']}",
        f"COST      {_speed_sentence(d)}",
        "",
        "by day:   " + (", ".join(f"{k}: {v}" for k, v in d["by_day"].items()) or "no requests"),
        "by door:  " + " · ".join(f"{DOOR_WORDS.get(k, k)} {v}" for k, v in d["by_door"].items()),
        f"engine {d['engine']}  ·  receipts in {d['home']}",
    ]
    return "\n".join(lines)


_HOST_TOOLS = {"chatgpt.com": "ChatGPT (web)", "chat.openai.com": "ChatGPT (web)", "claude.ai": "Claude (web)",
               "gemini.google.com": "Gemini (web)", "api.anthropic.com": "Claude Code / Anthropic API",
               "api.openai.com": "OpenAI API", "copilot.microsoft.com": "Copilot (web)"}


def _tool_name(r: dict) -> str:
    """The AI tool a record belongs to, in plain words."""
    if r.get("door") == "chrome":
        return f"{r.get('host') or r.get('site') or 'a website'} (Omna for Chrome)"
    host = str(r.get("host") or r.get("upstream") or "")
    app = str(r.get("app") or "")
    if r.get("door", "api") == "api":
        return _HOST_TOOLS.get(host, "Coding tools") if host else "Coding tools"
    word = _HOST_TOOLS.get(host)
    if app and word:
        return f"{word} in {app}"
    return app or word or host or "unknown"


_REPORT_CSS = """
:root{--ink:#16233B;--paper:#FBFBF8;--card:#FFFFFF;--teal:#0E9594;--teal-soft:#E3F2F1;--amber:#B96A08;--amber-soft:#FBF0DF;
--red:#B3402F;--red-soft:#F9E9E6;--gray:#67718A;--line:#E6E4DC;
--mono:ui-monospace,"SF Mono",Menlo,monospace;--disp:-apple-system,"SF Pro Display",Helvetica,Arial,sans-serif;--body:-apple-system,"SF Pro Text",Helvetica,Arial,sans-serif}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--paper);color:var(--ink);font-family:var(--body);font-size:14px;line-height:1.55}
.wrap{max-width:1080px;margin:0 auto;padding:0 28px 64px}
.topbar{display:flex;align-items:baseline;justify-content:space-between;padding:26px 0 16px;border-bottom:2px solid var(--ink)}
.brand{font-family:var(--disp);font-weight:700;font-size:22px;color:#0a0a0a}
.brand .logo{height:21px;width:auto;display:block}
.callout b{font-family:var(--disp);display:block;margin-bottom:4px;font-size:13px}
.brand small{display:block;font-family:var(--mono);font-weight:400;font-size:9.5px;letter-spacing:.14em;color:var(--gray);margin-top:2px}
.scope{text-align:right;font-family:var(--mono);font-size:12px;color:var(--gray)} .scope b{color:var(--ink);font-weight:500}
.exec{display:grid;grid-template-columns:repeat(5,1fr);border-bottom:1px solid var(--line)}
.exec>div{padding:18px 14px 16px;border-right:1px solid var(--line)} .exec>div:last-child{border-right:none}
.k-label{font-family:var(--mono);font-size:9.5px;text-transform:uppercase;letter-spacing:.11em;color:var(--gray);margin-bottom:7px}
.k-big{font-family:var(--disp);font-weight:700;font-size:27px;line-height:1} .k-sub{font-size:11px;color:var(--gray);margin-top:6px}
.ok{color:var(--teal)} .warn{color:var(--amber)} .bad{color:var(--red)}
.unlock{margin-top:18px;background:var(--teal-soft);border:1px solid #CFE7E5;border-left:4px solid var(--teal);padding:14px 20px;font-size:13px}
.unlock .utag{font-family:var(--mono);font-size:9.5px;letter-spacing:.14em;color:var(--teal);display:block;margin-bottom:4px}
section{margin-top:44px}
.sec-tag{display:inline-block;font-family:var(--mono);font-size:10px;letter-spacing:.16em;padding:4px 12px;border-radius:3px;color:#fff;margin-bottom:10px}
.s1{background:var(--ink)} .s2{background:var(--teal)} .s3{background:var(--amber)}
h2{font-family:var(--disp);font-weight:700;font-size:18px;margin-bottom:4px} h3{font-family:var(--disp);font-weight:700;font-size:14px;margin:22px 0 4px}
.h-sub{font-size:12px;color:var(--gray);margin-bottom:14px;max-width:680px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line)}
th{font-family:var(--mono);font-size:10px;text-transform:uppercase;letter-spacing:.09em;color:var(--gray);text-align:left;padding:9px 13px;border-bottom:1px solid var(--line);font-weight:500}
td{padding:10px 13px;border-bottom:1px solid var(--line);vertical-align:middle} tr:last-child td{border-bottom:none}
.num{font-family:var(--mono);font-size:12px} .toolname{font-weight:600}
.pill{display:inline-block;font-family:var(--mono);font-size:10px;padding:3px 9px;border-radius:20px;font-weight:500}
.pill.fixed{background:var(--teal-soft);color:var(--teal)} .pill.open{background:var(--red-soft);color:var(--red)} .pill.corp{background:#EEF0F5;color:var(--ink)}
.cat{display:inline-block;padding:2px 8px;border-radius:4px;font-size:10px;font-family:var(--mono)}
.cat.secret{background:var(--amber-soft);color:var(--amber);font-weight:500} .cat.pii{background:var(--teal-soft);color:var(--teal)}
.callout{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--teal);padding:15px 20px;margin-top:20px;font-size:12.5px;max-width:780px}
.callout p{margin:4px 0}
.code{font-family:var(--mono);font-size:11px;line-height:1.75;background:#F7F7F3;border:1px solid var(--line);border-radius:6px;padding:12px 14px;white-space:pre-wrap;word-break:break-all}
.foot{margin-top:28px;padding-top:13px;border-top:1px solid var(--line);font-family:var(--mono);font-size:9.5px;color:var(--gray);display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px}
"""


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
    out["format"] = "omna-share-1"
    return out


def _is_share(d: dict) -> bool:
    return d.get("format") == "omna-share-1"


def merge(shares: list[dict]) -> dict:
    """Add up exported reports into a company view plus a per-department view.

    A device that appears twice (the same file collected from two places, or
    an admin re-running a collection) is counted ONCE — the later `generated`
    timestamp wins. Without that, a rollup silently double-counts, which is
    the sort of error nobody catches because the number still looks plausible.
    """
    bad = [s for s in shares if not _is_share(s)]
    if bad:
        raise ValueError(
            f"{len(bad)} file(s) are not Omna share exports "
            "(expected \"format\": \"omna-share-1\" — did you pass a plain `--json` report?)"
        )

    latest: dict[str, dict] = {}
    anonymous: list[dict] = []
    for s in shares:
        did = str(s.get("device_id") or "")
        if not did:
            # A machine that was never enrolled still has numbers worth adding;
            # it just cannot be de-duplicated, so keep every one of them.
            anonymous.append(s)
            continue
        prev = latest.get(did)
        if prev is None or str(s.get("generated", "")) >= str(prev.get("generated", "")):
            latest[did] = s
    used = list(latest.values()) + anonymous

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
    c = m["company"]
    lines = [
        f"Omna company report  ·  {m['org']}",
        f"{m['devices']} machines reporting"
        + (f"  ·  {m['duplicates_dropped']} duplicate file(s) ignored" if m["duplicates_dropped"] else ""),
        "",
        f"COMPANY   {c['requests']} AI requests  ·  {c['secrets_caught']} secrets kept off the wire  "
        f"·  {c['pii_caught']} personal values masked",
        "",
        "BY DEPARTMENT",
    ]
    width = max((len(d) for d in m["departments"]), default=10)
    for dept, t in m["departments"].items():
        lines.append(
            f"  {dept.ljust(width)}  {t['devices']:>3} machines  "
            f"{t['requests']:>6} requests  {t['secrets_caught']:>5} secrets  {t['pii_caught']:>5} personal"
        )
    lines += ["", "Counts only. No prompt text, no real values, no usernames — see `omna report --export`."]
    return "\n".join(lines)


def to_json(d: dict) -> str:
    return json.dumps(d, indent=2)


# The Omna wordmark: Space Grotesk Bold (SIL Open Font Licence) letter outlines,
# the gradient O 1.3x as on omna.dev — drawn, so the report needs no font or
# internet (issue 10a: the system font drew the O wrong).
LOGO_SVG = '<svg class=logo xmlns="http://www.w3.org/2000/svg" viewBox="0 -930 2926.8 950" role="img" aria-label="Omna"><defs><linearGradient id="omna-o" gradientUnits="userSpaceOnUse" x1="189.52" y1="806.96" x2="486.48" y2="-106.96"><stop offset="0%" stop-color="#2F5BFF"/><stop offset="46%" stop-color="#4A45FF"/><stop offset="100%" stop-color="#8636EF"/></linearGradient></defs><path transform="scale(1.3,-1.3)" d="M338 -14Q206 -14 128 58.5Q50 131 50 266V434Q50 569 128 641.5Q206 714 338 714Q470 714 548 641.5Q626 569 626 434V266Q626 131 548 58.5Q470 -14 338 -14ZM338 104Q412 104 453 147Q494 190 494 262V438Q494 510 453 553Q412 596 338 596Q265 596 223.5 553Q182 510 182 438V262Q182 190 223.5 147Q265 104 338 104Z" fill="url(#omna-o)"/><path transform="translate(878.8,0) scale(1,-1)" d="M70 0V496H194V442H212Q225 467 255 485.5Q285 504 334 504Q387 504 419 483.5Q451 463 468 430H486Q503 462 534 483Q565 504 622 504Q668 504 705.5 484.5Q743 465 765.5 425.5Q788 386 788 326V0H662V317Q662 358 641 378.5Q620 399 582 399Q539 399 515.5 371.5Q492 344 492 293V0H366V317Q366 358 345 378.5Q324 399 286 399Q243 399 219.5 371.5Q196 344 196 293V0Z" fill="#0a0a0a"/><path transform="translate(1732.8,0) scale(1,-1)" d="M70 0V496H194V431H212Q224 457 257 480.5Q290 504 357 504Q415 504 458.5 477.5Q502 451 526 404.5Q550 358 550 296V0H424V286Q424 342 396.5 370Q369 398 318 398Q260 398 228 359.5Q196 321 196 252V0Z" fill="#0a0a0a"/><path transform="translate(2348.8,0) scale(1,-1)" d="M224 -14Q171 -14 129 4.5Q87 23 62.5 58.5Q38 94 38 145Q38 196 62.5 230.5Q87 265 130.5 282.5Q174 300 230 300H366V328Q366 363 344 385.5Q322 408 274 408Q227 408 204 386.5Q181 365 174 331L58 370Q70 408 96.5 439.5Q123 471 167.5 490.5Q212 510 276 510Q374 510 431 461Q488 412 488 319V134Q488 104 516 104H556V0H472Q435 0 411 18Q387 36 387 66V67H368Q364 55 350 35.5Q336 16 306 1Q276 -14 224 -14ZM246 88Q299 88 332.5 117.5Q366 147 366 196V206H239Q204 206 184 191Q164 176 164 149Q164 122 185 105Q206 88 246 88Z" fill="#0a0a0a"/></svg>'


# ============================================================================
# The Proof Report people export from the menu bar (PDF, CSV, JSON) — issue 10,
# owner 2026-12-08: the design of omna.dev/sample-report, plain words, and ONE
# set of numbers in all three formats. Every number below comes from one pass
# over the period's records (``plain``): each different private detail is
# counted once, under the first kind and the first tool that sent it, so the
# kinds table, the tools table and the headline add up to the same number.

KIND_WORDS = {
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
    "api.anthropic.com": "Anthropic", "api.openai.com": "OpenAI", "generativelanguage.googleapis.com": "Gemini API"}
_APP_WORDS = {"claude": "Claude Code", "node": "Claude Code", "Google Chrome": "Chrome", "Arc": "Arc",
              "Safari": "Safari", "Firefox": "Firefox", "Microsoft Edge": "Edge", "Brave Browser": "Brave",
              "Claude": "Claude desktop app", "ChatGPT": "ChatGPT desktop app", "Codex": "Codex",
              "python": "a Python program", "python3": "a Python program", "Cursor": "Cursor", "Code": "VS Code"}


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


def tool_words(r: dict) -> tuple[str, str]:
    """(the AI tool, what checked it) for one record, in plain words."""
    host = str(r.get("host") or r.get("upstream") or r.get("site") or "")
    site = _SITE_WORDS.get(host, host or "an AI service")
    if r.get("door") == "chrome":
        return f"{site} in Chrome", "Omna for Chrome"
    raw = str(r.get("app") or "")
    app = _APP_WORDS.get(raw, raw)
    if r.get("door", "api") == "api" or host in ("api.anthropic.com", "api.openai.com"):
        if not raw or app in ("Claude Code", "Codex", "Cursor", "VS Code"):
            name = app or ("Claude Code" if host == "api.anthropic.com" else "A coding tool")
            return (name if host in ("api.anthropic.com", "") or app == "Codex" else f"{name} → {site}"), "Omna on this Mac"
        return f"{app[0].upper() + app[1:]} → {site}", "Omna on this Mac"
    if not raw or raw == "unknown app":
        return f"{site} (app not identified)", "Omna on this Mac"
    if app.endswith("desktop app"):
        return app, "Omna on this Mac"
    return f"{site} in {app}", "Omna on this Mac"


def plain(recs: list[dict], chain: tuple) -> dict:
    """Every number of the exported report, from one pass (records in time order).
    A message is counted by the SAME rule as `omna status` and the menu bar
    (cli._is_message: no background pings, no empty or refused requests; an
    Omna for Chrome send only when the door did not see it already)."""
    from .cli import _is_message, chrome_sends_not_seen
    chrome_sends = {id(r) for r in chrome_sends_not_seen(recs)}
    seen: set[str] = set()
    kinds: dict[str, dict] = {}
    tools: dict[tuple, dict] = {}
    unread: Counter = Counter()
    partly: Counter = Counter()          # read, with one part not checked (a formula, a PDF's comments …)
    masking: Counter = Counter()
    errors: Counter = Counter()
    refused: Counter = Counter()
    blocked = 0
    for r in recs:
        tool, how = tool_words(r)
        note = str(r.get("note") or "")
        if note == "tls-refused":
            app = _APP_WORDS.get(str(r.get("app") or ""), str(r.get("app") or ""))
            refused[app if app and app != "unknown app" else "an app Omna could not identify"] += 1
            continue
        row = tools.setdefault((tool, how), {"tool": tool, "checked_by": how, "messages": 0, "fields_masked": 0,
                                             "uploads_protected": 0, "sent_as_is": 0})
        is_msg = (id(r) in chrome_sends) if r.get("door") == "chrome" else _is_message(r)
        if is_msg:
            row["messages"] += 1
        finds = [f for f in (r.get("finds") or []) if isinstance(f, dict)]
        new = Counter()
        if finds:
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
        if is_msg and r.get("masking") and r.get("door") != "chrome":
            masking[str(r["masking"])] += 1
        st = int(r.get("status", 200) or 0)
        if is_msg and r.get("door") != "chrome" and note not in ("unparseable", "mask-failed") and not 200 <= st < 400:
            errors[_why_failed(st)] += 1
    rows = sorted(tools.values(), key=lambda x: (-x["messages"], -x["fields_masked"], x["tool"]))
    rows = [t for t in rows if t["messages"] or t["fields_masked"] or t["uploads_protected"] or t["sent_as_is"]]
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
        "tools": rows,
        "kinds": kind_rows,
        "sent_as_is_detail": [{"what": w, "count": n} for w, n in unread.most_common()],
        "partly_checked": [{"what": w, "count": n} for w, n in partly.most_common()],
        "masking_used": dict(masking.most_common()),
        "errors": dict(errors.most_common()),
        "connections_closed": [{"app": a, "count": n} for a, n in refused.most_common()],
        "blocked": blocked,
    }


def _blocked_words(n: int) -> str:
    if not n:
        return ", and none was blocked"
    return f"; Omna stopped {n} of them rather than send {'it' if n == 1 else 'them'} unmasked"


def _notes(d: dict) -> list[str]:
    """The "Good to know" lines, in plain sentences."""
    p, out = d["plain"], []
    n = d.get("protection_off_times", 0)
    if n:
        mins = (d.get("protection_off_seconds", 0) + 59) // 60
        out.append(f"Omna was paused or stopped {n} time{'s' if n != 1 else ''}, about {mins} minutes in total. "
                   "In that time, messages went to AI without masking.")
    m = p["masking_used"]
    if m.get("smart") or m.get("fast"):
        parts = []
        if m.get("smart"):
            parts.append(f"smart masking (rules plus small AI models on this Mac) for {m['smart']} messages")
        if m.get("fast"):
            parts.append(f"fast masking (rules only) for {m['fast']} messages")
        out.append("Omna used " + " and ".join(parts) + ".")
    if m.get("fast-smart-not-ready"):
        out.append(f"{m['fast-smart-not-ready']} messages had fast masking only, because the smart masking models "
                   "were still downloading.")
    if d.get("avg_mask_ms"):
        out.append(f"Masking took {d['avg_mask_ms']} ms per message on average, on this Mac.")
    rs = d.get("rulesets") or []
    if len(rs) > 1:
        out.append(f"Your list of exceptions (words Omna never hides) changed {len(rs) - 1} "
                   f"time{'s' if len(rs) > 2 else ''} in this period.")
    if p["errors"]:
        why = ", ".join(f"{k.replace('the provider', 'the AI service').replace('provider', 'AI service')} {v}"
                        for k, v in p["errors"].items())
        out.append(f"The AI service answered {sum(p['errors'].values())} messages with an error ({why}).")
    closed = p["connections_closed"]
    if closed:
        total = sum(c["count"] for c in closed)
        who = ", ".join(f"{c['app']} {c['count']}" for c in closed)
        out.append(f"{total} connections were closed by the app before any message was sent ({who}). This happens "
                   "for a few seconds when Omna restarts. An app that does it every time does not let Omna check it.")
    if p["partly_checked"]:
        out.append("Read, with one part not checked: " + ", ".join(f"{u['what']} ×{u['count']}" for u in p["partly_checked"]) + ".")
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


def render_html(d: dict) -> str:
    """The Proof Report in the design of omna.dev/sample-report (owner decision
    16, 2026-12-07; issue 10, 2026-12-08): same look, plain words, this Mac's
    real numbers. Team-only parts (machines, roster, alerts) wait for a team
    client. Nothing here loads from the internet."""
    e = html.escape
    p = d["plain"]
    period = PERIOD_TITLE.get(d["period_days"], f"Last {d['period_days']} days")
    status = lambda t: ("<span class='pill fixed'>MASKED</span>" if t["fields_masked"]  # noqa: E731
                        else "<span class='pill corp'>CHECKED · NOTHING FOUND</span>" if t["messages"] else "")
    tools = "".join(
        f"<tr><td class=toolname>{e(t['tool'])}</td><td>{e(t['checked_by'])}</td><td class=num>{t['messages']}</td>"
        f"<td class=num>{t['fields_masked']}</td><td class=num>{t['uploads_protected']}</td>"
        f"<td class=num>{t['sent_as_is']}</td><td>{status(t)}</td></tr>" for t in p["tools"]
    ) or "<tr><td colspan=7>No AI messages in this period.</td></tr>"
    catches = "".join(
        f"<tr><td>{e(k['kind'])}</td><td><span class='cat {'secret' if k['category'] == 'secret' else 'pii'}'>"
        f"{'SECRET' if k['category'] == 'secret' else 'PERSONAL'}</span></td><td class=num>{k['fields_masked']}</td>"
        f"<td><span class='pill fixed'>HIDDEN BEFORE SENDING</span></td></tr>" for k in p["kinds"]
    ) or "<tr><td colspan=4>Nothing to hide in this period.</td></tr>"
    unread = "".join(
        f"<tr><td>{e(u['what'][0].upper() + u['what'][1:])}</td><td class=num>{u['count']}</td>"
        f"<td><span class='pill open'>SENT AS-IS</span></td></tr>" for u in p["sent_as_is_detail"]
    ) or "<tr><td colspan=3>Nothing. Every message and file was read.</td></tr>"
    ex_rows = _example_rows(d.get("example"))
    example = ("<table>" + "".join(f"<tr><th style='width:34%'>{e(a)}</th><td>{e(b)}</td></tr>" for a, b in ex_rows)
               + "</table>") if ex_rows else "<p class=h-sub>No record with something hidden in this period yet.</p>"
    notes = _notes(d)
    callout = (f"<div class=callout><b>Good to know</b>{''.join(f'<p>{e(n)}</p>' for n in notes)}</div>"
               if notes else "")
    chain_ok = p["record_chain_intact"]
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Omna Proof Report · This Mac · {e(period)}</title><style>{_REPORT_CSS}</style></head><body><div class=wrap>
<div class=topbar><div class=brand>{LOGO_SVG}<small>MASK IT. PROVE IT.</small></div>
<div class=scope><b>AI Protection Report · This Mac</b><br>{e(period)} · {e(d['since'])} to {e(d['generated'])}</div></div>
<div class=exec>
<div><div class=k-label>AI messages checked</div><div class=k-big>{p['messages_checked']}</div><div class=k-sub>in this period · {p['blocked']} blocked</div></div>
<div><div class=k-label>Fields masked</div><div class=k-big>{p['fields_masked']}</div><div class=k-sub>{p['secrets']} secrets · {p['personal_details']} personal details · each counted once</div></div>
<div><div class=k-label>Uploads protected</div><div class=k-big>{p['uploads_protected']}</div><div class=k-sub>files and pictures checked</div></div>
<div><div class=k-label>Sent as-is</div><div class="k-big {'warn' if p['sent_as_is'] else ''}">{p['sent_as_is']}</div><div class=k-sub>you chose to, or Omna could not read it</div></div>
<div><div class=k-label>Record chain</div><div class="k-big {'ok' if chain_ok else 'bad'}">{'intact' if chain_ok else 'BROKEN'}</div><div class=k-sub>all {p['records_on_this_mac']} records on this Mac{', none changed' if chain_ok else ''}</div></div>
</div>
<div class=unlock>{p['messages_checked']} messages went from this Mac to AI in this period{_blocked_words(p['blocked'])}. Omna hid {p['fields_masked']} private details on this Mac before they were sent, and every message has a record.</div>
<section><span class="sec-tag s1">1 · WHAT WAS USED</span><h2>AI tools on this Mac</h2>
<p class=h-sub>Every AI tool this Mac sent a message to in this period, and what checked it. Each private detail is counted once, for the first tool that sent it.</p>
<table><tr><th>Tool</th><th>Checked by</th><th>Messages</th><th>Fields masked</th><th>Uploads protected</th><th>Sent as-is</th><th>Status</th></tr>{tools}</table></section>
<section><span class="sec-tag s2">2 · WHAT WAS HIDDEN</span><h2>Private details, by kind</h2>
<p class=h-sub>Each different detail is counted once. None of them left this Mac, so there is nothing to report as a leak.</p>
<table><tr><th>Kind</th><th>Category</th><th>Fields masked</th><th>Result</th></tr>{catches}</table>
<h3>Sent as-is</h3><p class=h-sub>When Omna cannot read something, it does not pretend it was checked. Each of these went to the AI as it was, and its record says so.</p>
<table><tr><th>What</th><th>Times</th><th>Status</th></tr>{unread}</table>
{callout}</section>
<section><span class="sec-tag s3">3 · THE PROOF</span><h2>One record, in plain words</h2>
<p class=h-sub>Every message has a record like this. Records keep counts only, never what you wrote. Each record is linked to the one before it, so a changed or deleted record shows. Check it yourself in Terminal: <code>omna log --verify</code>.</p>
{example}</section>
<div class=foot><span>Omna {e(_public_version())} · masking engine (omna-pii-mask) {e(str(d['engine']).split('+')[0])}</span><span>made on this Mac · your messages never reach Omna</span><span>made {e(d['generated'])}</span></div>
</div></body></html>"""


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
                   "from": d["since"], "to": d["generated"]},
        "summary": {k: p[k] for k in ("messages_checked", "fields_masked", "secrets", "personal_details",
                                      "uploads_protected", "sent_as_is", "record_chain_intact",
                                      "records_on_this_mac")},
        "tools": p["tools"],
        "hidden_by_kind": p["kinds"],
        "sent_as_is": p["sent_as_is_detail"],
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
    w.writerow(["Omna Proof Report", "This Mac", x["period"]["name"], f"{x['period']['from']} to {x['period']['to']}"])
    w.writerow([])
    w.writerow(["Summary", "Number"])
    words = {"messages_checked": "AI messages checked", "fields_masked": "Fields masked", "secrets": "Secrets",
             "personal_details": "Personal details", "uploads_protected": "Uploads protected",
             "sent_as_is": "Sent as-is", "record_chain_intact": "Record chain intact",
             "records_on_this_mac": "Records on this Mac (all time)"}
    for k, v in x["summary"].items():
        w.writerow([words[k], "yes" if v is True else "no" if v is False else v])
    w.writerow([])
    w.writerow(["Tool", "Checked by", "Messages", "Fields masked", "Uploads protected", "Sent as-is"])
    for t in x["tools"]:
        w.writerow([t["tool"], t["checked_by"], t["messages"], t["fields_masked"], t["uploads_protected"], t["sent_as_is"]])
    w.writerow([])
    w.writerow(["Kind", "Category", "Fields masked"])
    for k in x["hidden_by_kind"]:
        w.writerow([k["kind"], k["category"], k["fields_masked"]])
    w.writerow([])
    w.writerow(["Sent as-is", "Times"])
    for u in x["sent_as_is"] or [{"what": "nothing", "count": 0}]:
        w.writerow([u["what"], u["count"]])
    if x["good_to_know"]:
        w.writerow([])
        w.writerow(["Good to know"])
        for n in x["good_to_know"]:
            w.writerow([n])
    return out.getvalue()
