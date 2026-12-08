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

from . import config, receipts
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
    for r in all_recs:
        t = _parse_ts(str(r.get("ts", "")))
        if t is None:
            continue
        if t.tzinfo is None:
            t = t.replace(tzinfo=now.tzinfo)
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
    # Decision 16/19 (2026-12-07): the three counts of the menu bar, for the period.
    uploads = sum(int(r.get("files") or 0) for _, r in recs) + sum(
        1 for _, r in recs if r.get("door") == "chrome" and r.get("kind") in ("file", "picture"))
    sent_as_is = sum(int(r.get("files_unread") or 0) or (1 if "could-not-read" in str(r.get("note") or "") else 0)
                     for _, r in recs if r.get("door") != "chrome") + sum(
        int(r.get("count") or 1) for _, r in recs if r.get("door") == "chrome" and r.get("kind") in ("not_read", "sent_as_is"))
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
        "uploads_protected": uploads,
        "sent_as_is": sent_as_is,
        "tools": sorted(tools.values(), key=lambda x: (-x["requests"], x["tool"])),
        "example": example,
        "what_left_the_machine": "masked requests only, to the AI provider you were already using; nothing to Omna",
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
.brand .o{font-size:1.3em;line-height:1;display:inline-block;background:linear-gradient(162deg,#2f5bff 0%,#4a45ff 46%,#8636ef 100%);-webkit-background-clip:text;background-clip:text;color:transparent}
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


def render_html(d: dict) -> str:
    """One computer's report in the design of omna.dev/sample-report (owner
    decision 16, 2026-12-07): same look and sections, real numbers. Team-only
    parts (machines, roster, alerts) wait for a team client. Nothing here
    loads from the internet."""
    e = html.escape
    once = d.get("by_kind_once") or d["by_kind"]
    details = sum(once.values()) if once else 0
    chain_ok = d["chain"]["intact"]
    tools = "".join(
        f"<tr><td class=toolname>{e(t['tool'])}</td><td><span class='pill corp'>{e(t['how'])}</span></td>"
        f"<td class=num>{t['requests']}</td><td class=num>{t['secrets']} secrets · {t['pii']} personal</td>"
        f"<td><span class='pill fixed'>PROTECTED</span></td></tr>" for t in d.get("tools") or []
    ) or "<tr><td colspan=5>No AI messages in this period.</td></tr>"
    catches = "".join(
        f"<tr><td>{e(k)}</td><td><span class='cat {'secret' if _is_secret_kind(k) else 'pii'}'>"
        f"{'SECRET' if _is_secret_kind(k) else 'PERSONAL'}</span></td><td class=num>{v}</td>"
        f"<td><span class='pill fixed'>MASKED AT SOURCE</span></td></tr>" for k, v in once.items()
    ) or "<tr><td colspan=4>Nothing caught in this period.</td></tr>"
    unread = "".join(
        f"<tr><td>{e(receipts.NOT_MASKED_WORDS.get(k, k))}</td><td class=num>{v}</td>"
        f"<td><span class='pill open'>SENT AS-IS</span></td></tr>" for k, v in (d.get("not_masked") or {}).items()
    ) or "<tr><td colspan=3>Nothing was sent unread.</td></tr>"
    ex = d.get("example")
    example = (f"<div class=code>{e(json.dumps(ex, indent=1, sort_keys=True))}</div>" if ex else
               "<p class=h-sub>No record with a catch in this period yet.</p>")
    why = ", ".join(f"{k} ×{v}" for k, v in (d.get("failed_why") or {}).items())
    notes = [_not_masked_line(d), _protection_off_line(d), _ruleset_line(d), _masking_line(d),
             f"{d['what_left_the_machine']}. {_speed_sentence(d)[:1].upper() + _speed_sentence(d)[1:]}"]
    if why:
        notes.append(f"{d['requests_failed']} provider errors: {why}")
    if _health_caught(d):
        notes.append(HEALTH_LINE)
    if d.get("bypassed") or d["refused"]["count"]:
        notes.append(f"{d['bypassed']} bypassed by policy · {d['refused']['count']} refused by a pinned app's own certificate (never forwarded)")
    refused_rows = "".join(f"<tr><td>{e(r['app'])}</td><td>{e(r['host'])}</td><td class=num>{r['count']}</td></tr>"
                           for r in d["refused"]["by_app_host"])
    refused = (f"<h3>Apps that refused Omna's certificate</h3><table><tr><th>App</th><th>Host</th><th>Refused</th></tr>{refused_rows}</table>"
               if refused_rows else "")
    doors = " · ".join(f"{e(DOOR_WORDS.get(k, k))} door {v}" for k, v in d["by_door"].items())
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Omna — AI Protection Report · This Mac · last {d['period_days']} days</title><style>{_REPORT_CSS}</style></head><body><div class=wrap>
<div class=topbar><div class=brand><span class=o>O</span>mna<small>MASK IT. PROVE IT.</small></div>
<div class=scope><b>AI Protection Report · This computer</b><br>{e(d['since'])} → {e(d['generated'])} · last {d['period_days']} days</div></div>
<div class=exec>
<div><div class=k-label>AI messages checked</div><div class=k-big>{d['requests']}</div><div class=k-sub>0 blocked · masked on this computer</div></div>
<div><div class=k-label>Details hidden</div><div class=k-big>{details}</div><div class=k-sub>{d['distinct_secrets']} secrets · {d['distinct_pii']} personal (different values)</div></div>
<div><div class=k-label>Uploads protected</div><div class=k-big>{d.get('uploads_protected', 0)}</div><div class=k-sub>files and pictures checked</div></div>
<div><div class=k-label>Sent as-is</div><div class="k-big {'warn' if d.get('sent_as_is') else ''}">{d.get('sent_as_is', 0)}</div><div class=k-sub>Omna could not read it, or you chose to</div></div>
<div><div class=k-label>Record chain</div><div class="k-big {'ok' if chain_ok else 'bad'}">{'intact' if chain_ok else 'BROKEN'}</div><div class=k-sub>{d['chain']['receipts']} records</div></div>
</div>
<div class=unlock><span class=utag>THE UNLOCK</span>{d['requests']} AI messages went out from this computer, 0 blocked — the private details in them were hidden here first, and every message has a record.</div>
<section><span class="sec-tag s1">1 · SCAN — WHAT WE SEE</span><h2>AI tools used</h2>
<p class=h-sub>Every AI tool this computer sent a message to in this period, and how Omna covered it ({doors}).</p>
<table><tr><th>Tool</th><th>Inspection</th><th>Messages</th><th>Caught</th><th>Status</th></tr>{tools}</table>{refused}</section>
<section><span class="sec-tag s2">2 · PROTECT — SAVES, NOT CITATIONS</span><h2>Catches by kind</h2>
<p class=h-sub>Each different private detail counted once. Each one never left this computer — there is no incident to blame anyone for.</p>
<table><tr><th>Kind</th><th>Category</th><th>Different values</th><th>Remediation</th></tr>{catches}</table>
<h3>Sent unread — what Omna could not read</h3><p class=h-sub>Honest by design: when Omna cannot read something, it does not pretend it was checked. Each of these went out as-is, and its record says so.</p>
<table><tr><th>What</th><th>Count</th><th>Status</th></tr>{unread}</table>
<div class=callout>{''.join(f'<p>{e(n)}.</p>' for n in notes if n)}</div></section>
<section><span class="sec-tag s3">3 · PROVE — ONE RECORD</span><h2>One example record</h2>
<p class=h-sub>Records hold counts and keyed fingerprints — never a hidden value. Each one carries the hash of the one before it, so a deleted or changed line breaks the chain. Check it yourself: <code>omna log --verify</code>.</p>
{example}</section>
<div class=foot><span>masking engine (omna-pii-mask) {e(d['engine'])}</span><span>records in {e(d['home'])}</span><span>generated {e(d['generated'])}</span></div>
</div></body></html>"""


def to_csv(d: dict) -> str:
    """The report's tables as CSV (menu bar → Export → CSV)."""
    import csv
    import io

    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["section", "name", "value"])
    for key in ("generated", "period_days", "requests", "uploads_protected", "sent_as_is", "distinct_secrets", "distinct_pii"):
        w.writerow(["summary", key, d.get(key)])
    w.writerow(["summary", "chain_intact", d["chain"]["intact"]])
    for k, v in (d.get("by_kind_once") or d["by_kind"]).items():
        w.writerow(["catches", k, v])
    for t in d.get("tools") or []:
        w.writerow(["tools", t["tool"], t["requests"]])
    for k, v in (d.get("not_masked") or {}).items():
        w.writerow(["sent_unread", k, v])
    return out.getvalue()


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
