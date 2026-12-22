"""The live dashboard: `omna dashboard`, served at 127.0.0.1:7788/omna/dashboard.

Why a served page rather than a desktop app: the plugin is already an HTTP
server, so a dashboard costs one route and opens in the browser you already
have. A desktop window (Electron) to show the same numbers would be a second
process and ~100 MB of runtime for a page.

Everything here is inline: no CDN, no framework, no webfont, no external
request of any kind. That is not stinginess, it is the product's own claim —
a privacy tool whose dashboard phones out to a CDN to render is not one. The
page can be opened with the network unplugged and looks identical.

`report.build()` already computes every number. This adds the live surface
and the two things an average hides: the p95 tail and the deliberate-override
count.

`report.build()` reads the whole log. The page asks again every 3 s, so it
must not do that each time (#208): it keeps a running tally (`live`) and reads
only the log lines written since its last poll. The JSON form (`snapshot`) is
still the whole report, rebuilt only after the log changed. Both run on a
worker thread, never on the loop that masks.
"""

from __future__ import annotations

import json
import threading
import time
from collections import Counter

from . import config, receipts, report
from .engine import engine_version

# `snapshot` (the JSON form) is the whole report. It is rebuilt when a record
# was written since the last one, and at least once a minute so its clock and
# list counts stay current. Before #208 this was a 2 s timer under a 3 s poll:
# it never held, and every poll re-read the whole log.
_CACHE_MAX_SECONDS = 60.0
_cache: dict = {"at": 0.0, "days": None, "data": None, "stamp": None}
_SNAPSHOT_LOCK = threading.Lock()


def snapshot(days: int = 7, sent_as_is: int = 0) -> dict:
    """The whole report, for /omna/dashboard.json. Kept until the log changes."""
    with _SNAPSHOT_LOCK:
        now = time.time()
        path = config.receipts_path()
        stamp = (str(path), receipts._stamp(path))
        if (_cache["data"] is not None and _cache["days"] == days and _cache.get("stamp") == stamp
                and 0 <= now - _cache["at"] < _CACHE_MAX_SECONDS):
            d = _cache["data"]
        else:
            with receipts.beside_the_loop():
                d = report.build(days=days)
            _cache.update(at=now, days=days, data=d, stamp=stamp)
    out = dict(d)
    out["sent_as_is"] = sent_as_is
    return out


class _Tally:
    """The numbers the page shows, added up one record at a time (#208).

    Each number is counted exactly as `report.build` counts it (lesson 95:
    every count that reaches the person counts the same thing). The two are
    held side by side in tests/test_dashboard_reads_only_new.py: the page made
    from this tally must be the same page, to the letter, as one made from a
    full `report.build`. Change a count there, change it here.
    """

    def __init__(self, days: int, since, tz) -> None:
        self.days, self.since, self.tz = days, since, tz
        self.requests = self.refused = self.validated = self.n_secret = self.n_pii = 0
        self.by_kind: Counter = Counter()
        self.by_layer: Counter = Counter()
        self.by_day: Counter = Counter()
        self.by_upstream: Counter = Counter()
        self.by_app: Counter = Counter()
        self.by_door: Counter = Counter()
        self.ms: list[int] = []                  # sorted in result(): quick when only the end is new
        self.mask_ms: list[int] = []
        self.mask_ms_sum = 0
        self.distinct_secret: set = set()
        self.distinct_pii: set = set()
        self.kind_once = receipts.DetailsOnce()
        self.layer_once = receipts.DetailsOnce(by="layer")
        # "By app" falls back to the report's tool rows while no record names
        # an app (render's _apps). Kept only until the first app is seen.
        self.tools: dict | None = {}
        self.tool_fps: set = set()
        self.chrome: list[dict] = []             # Omna for Chrome's send and file records (cli.chrome_messages)
        self._chrome_msgs: tuple[int, list] = (0, [])

    def add(self, r: dict) -> None:
        t = report._parse_ts(str(r.get("ts", "")))
        if t is None:
            return
        if t.tzinfo is None:
            t = t.replace(tzinfo=self.tz)
        if t < self.since:
            return
        note = r.get("note")
        if note in report.CONTROL_NOTES:
            return                               # a Pause's own lines are not requests
        if self.tools is not None:
            self._tool_row(r, note)
        if r.get("door") == "chrome" and r.get("kind") == "sent":
            return                               # issue 18: it would count a request twice
        self.requests += 1
        for k, v in (r.get("masked") or {}).items():
            self.by_kind[k] += v
        self.n_secret += r.get("secrets", 0)
        self.n_pii += r.get("pii", 0)
        self.validated += r.get("validated", 0) or 0
        self.by_layer.update(r.get("by_layer") or {})
        self.by_day[t.strftime("%Y-%m-%d")] += 1
        self.by_upstream[r.get("upstream", "?")] += 1
        if r.get("app"):
            self.by_app[r["app"]] += 1
            self.tools = None                    # "By app" has real app names from here on
            self.chrome = []
        self.by_door[r.get("door", "api")] += 1
        if note in ("unparseable", "mask-failed"):
            self.refused += 1
        if isinstance(r.get("ms"), int):
            self.ms.append(r["ms"])
        if isinstance(r.get("mask_ms"), int):
            self.mask_ms.append(r["mask_ms"])
            self.mask_ms_sum += r["mask_ms"]
        for tok in r.get("tokens") or []:
            (self.distinct_secret if str(tok).startswith("SECRET_") else self.distinct_pii).add(tok)
        if not r.get("tokens"):
            for f in r.get("finds") or []:
                for fp in f.get("fp") or []:
                    (self.distinct_secret if f.get("layer") == "L2" else self.distinct_pii).add("fp:" + str(fp))
        self.kind_once.add(r)
        self.layer_once.add(r)

    def _tool_row(self, r: dict, note) -> None:
        """One record's part in report.plain's tool rows: messages, and the
        newly seen details that order the rows."""
        if str(note or "") == "tls-refused":
            return
        tool, how = report.tool_words(r)
        row = self.tools.setdefault((tool, how), {"tool": tool, "messages": 0, "fields_masked": 0})
        if r.get("door") == "chrome":
            if r.get("kind") in ("sent", "file", "picture", "not_read"):
                self.chrome.append({k: r[k] for k in ("door", "kind", "ts", "host", "upstream", "site", "app", "ms") if k in r})
        else:
            from .cli import _is_message

            if _is_message(r):
                row["messages"] += 1
        finds = [f for f in (r.get("finds") or []) if isinstance(f, dict)]
        seen = self.tool_fps
        sent = receipts.sent_in(r)
        if sent is not None:
            row["fields_masked"] += sum(f["n"] for f in sent)
        elif finds:
            for f in finds:
                fps = report._fps(f)
                if fps:
                    fresh = [x for x in map(str, fps) if x not in seen]
                    seen.update(fresh)
                    row["fields_masked"] += len(fresh)
                elif isinstance(f.get("n"), int) and f["n"] > 0:
                    row["fields_masked"] += f["n"]
        else:
            for n in (r.get("masked") or {}).values():
                if isinstance(n, int) and n > 0:
                    row["fields_masked"] += n

    def _tool_rows(self) -> list[dict]:
        """report.plain's "tools", as far as the page reads it: tool and messages, in its order."""
        from .cli import chrome_messages

        if self._chrome_msgs[0] != len(self.chrome):         # only when a Chrome record was added
            self._chrome_msgs = (len(self.chrome), chrome_messages(self.chrome))
        rows = {key: dict(row) for key, row in self.tools.items()}
        for r in self._chrome_msgs[1]:
            rows[report.tool_words(r)]["messages"] += 1
        return sorted(rows.values(), key=lambda x: (-x["messages"], -x["fields_masked"], x["tool"]))

    def result(self, chain: tuple[bool, int, str], sent_as_is: int = 0) -> dict:
        n_secret, n_pii = self.n_secret, self.n_pii
        if n_secret == 0 and n_pii == 0 and self.by_kind:    # older lines: no per-layer totals
            for k, v in self.by_kind.items():
                if any(h in k for h in report.SECRET_KINDS_HINT):
                    n_secret += v
                else:
                    n_pii += v
        self.ms.sort()
        self.mask_ms.sort()
        by_door = {name: self.by_door.get(name, 0) for name in ("api", "system", "deep")}
        for name, count in self.by_door.most_common():
            if name not in by_door:
                by_door[name] = count
        return {
            "period_days": self.days,
            "engine": engine_version(),
            "requests": self.requests,
            "requests_refused": self.refused,
            "secrets_caught": n_secret,
            "pii_caught": n_pii,
            "distinct_secrets": len(self.distinct_secret),
            "distinct_pii": len(self.distinct_pii),
            "validated": self.validated,
            "by_layer": dict(self.by_layer.most_common()),
            "avg_mask_ms": int(self.mask_ms_sum / len(self.mask_ms)) if self.mask_ms else 0,
            "p95_mask_ms": report._pct(self.mask_ms, 0.95),
            "p50_ms": report._pct(self.ms, 0.50),
            "p95_ms": report._pct(self.ms, 0.95),
            "by_kind": dict(self.by_kind.most_common()),
            "by_kind_once": self.kind_once.result(),
            "by_layer_once": self.layer_once.result(),
            "by_day": dict(sorted(self.by_day.items())),
            "by_upstream": dict(self.by_upstream.most_common()),
            "by_app": dict(self.by_app.most_common()),
            "by_door": by_door,
            "chain": {"intact": chain[0], "receipts": chain[1], "message": chain[2]},
            "what_left_the_machine": report.WHAT_LEFT_THE_MACHINE,
            "plain": {"tools": self._tool_rows() if self.tools is not None else []},
            "sent_as_is": sent_as_is,
        }


# The tally is started again, from the whole log, when the period's first day
# changes (local midnight) and every 15 minutes: a line changed in the middle
# of the log cannot be seen by reading only its end, and the page says whether
# the chain is intact.
_FULL_CHECK_SECONDS = 15 * 60
_LIVE_LOCK = threading.Lock()
_live: dict = {"key": None, "full_at": 0.0, "follower": None, "tally": None}


def live(days: int = 7, sent_as_is: int = 0) -> dict:
    """The page's numbers. After the first call it reads only the log lines
    written since the last one; with nothing new it reads nothing."""
    with _LIVE_LOCK:
        now = report.datetime.now().astimezone()
        since = report._window_start(now, days)
        key = (str(config.receipts_path()), days, since)
        clock = time.monotonic()

        def restart() -> None:
            _live.update(tally=_Tally(days, since, now.tzinfo), full_at=clock)

        if _live["key"] != key or clock - _live["full_at"] > _FULL_CHECK_SECONDS:
            _live.update(key=key, follower=receipts.Follower())
            restart()
        with receipts.beside_the_loop():
            _live["follower"].catch_up(lambda rec: _live["tally"].add(rec), restart)
        return _live["tally"].result(_live["follower"].verify(), sent_as_is)


def _bars(by_day: dict) -> str:
    """A timeline without a charting library: divs sized by percentage."""
    if not by_day:
        return '<p class="empty">No requests yet. Use an AI tool and this fills in.</p>'
    peak = max(by_day.values()) or 1
    cells = []
    for day, n in by_day.items():
        pct = max(4, round(100 * n / peak))
        label = day[5:]  # MM-DD; the year is in the header
        cells.append(
            f'<div class="bar-col" title="{day}: {n} requests">'
            f'<div class="bar-val">{n}</div>'
            f'<div class="bar" style="height:{pct}%"></div>'
            f'<div class="bar-day">{label}</div></div>'
        )
    return f'<div class="bars">{"".join(cells)}</div>'


def _share(part: int, whole: int) -> int:
    return max(2, round(100 * part / whole)) if whole else 2


def _rows(d: dict, limit: int = 8) -> str:
    items = list(d.items())[:limit]
    if not items:
        return '<p class="empty">Nothing caught yet.</p>'
    peak = max(v for _, v in items) or 1
    out = []
    for k, v in items:
        pct = max(2, round(100 * v / peak))
        out.append(
            f'<div class="row"><span class="row-k">{k}</span>'
            f'<span class="row-bar"><i style="width:{pct}%"></i></span>'
            f'<span class="row-v">{v}</span></div>'
        )
    return "".join(out)


def _apps(d: dict) -> dict:
    """Which app or tool sent the messages. A coding tool comes through the API door, which names
    no app, so fall back to the report's own tool names (the same ones as the Proof Report)."""
    if d.get("by_app"):
        return d["by_app"]
    return {t["tool"]: t["messages"] for t in (d.get("plain") or {}).get("tools", []) if t["messages"]}


def render(d: dict) -> str:
    chain_ok = d["chain"]["intact"]
    chain_cls = "ok" if chain_ok else "bad"
    chain_txt = "intact" if chain_ok else "BROKEN"
    doors = " · ".join(f"{k} {v}" for k, v in d["by_door"].items())
    override = d.get("sent_as_is", 0)
    override_cls = "warn" if override else "muted"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Omna — live</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{{--bg:#fdfcfa;--ink:#1c1917;--muted:#78716c;--line:rgba(28,25,21,.08);
--brand:#6c5ce7;--ok:#2f7d5d;--bad:#a13838;--warn:#b45309;--card:#fff}}
@media(prefers-color-scheme:dark){{:root{{--bg:#16150f;--ink:#f5f4f1;--muted:#a8a29e;
--line:rgba(245,244,241,.12);--card:#211f1a}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}}
.wrap{{max-width:960px;margin:0 auto;padding:28px 16px 56px}}
header{{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:4px}}
h1{{font-size:21px;margin:0;letter-spacing:-.01em}}
.live{{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--ok);
display:inline-flex;align-items:center;gap:6px}}
.dot{{width:7px;height:7px;border-radius:50%;background:var(--ok);animation:p 2s infinite}}
@keyframes p{{0%,100%{{opacity:1}}50%{{opacity:.25}}}}
.sub{{color:var(--muted);font-size:13px;margin:0 0 22px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:10px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:13px 15px}}
.card b{{display:block;font-size:27px;line-height:1.15;letter-spacing:-.02em}}
.card span{{display:block;font-size:12px;color:var(--muted);margin-top:3px}}
.ok{{color:var(--ok)}} .bad{{color:var(--bad)}} .warn{{color:var(--warn)}} .muted{{color:var(--muted)}}
h2{{font-size:13px;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);
margin:26px 0 10px;font-weight:600}}
.panel{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:15px 17px}}
.bars{{display:flex;align-items:flex-end;gap:7px;height:130px}}
.bar-col{{flex:1;display:flex;flex-direction:column;justify-content:flex-end;
align-items:center;height:100%;gap:5px}}
.bar{{width:100%;max-width:46px;background:var(--brand);border-radius:5px 5px 0 0;min-height:3px}}
.bar-day,.bar-val{{font-size:10.5px;color:var(--muted)}}
.row{{display:flex;align-items:center;gap:10px;padding:5px 0}}
.row-k{{flex:0 0 170px;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.row-bar{{flex:1;height:7px;background:var(--line);border-radius:4px;overflow:hidden}}
.row-bar i{{display:block;height:100%;background:var(--brand)}}
.row-v{{flex:0 0 52px;text-align:right;font-size:13px;color:var(--muted);font-variant-numeric:tabular-nums}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:10px}}
@media(max-width:700px){{.two{{grid-template-columns:1fr}}.row-k{{flex-basis:110px}}}}
.empty{{color:var(--muted);font-size:13px;margin:4px 0}}
footer{{margin-top:26px;color:var(--muted);font-size:12px;line-height:1.7}}
code{{background:var(--line);padding:1px 5px;border-radius:4px;font-size:11.5px}}
</style></head><body><div class="wrap">

<header><h1>Omna</h1><span class="live"><span class="dot"></span>live</span>
<a href="/omna/mappings" style="font-size:12px;color:var(--muted)">review mappings &rarr;</a></header>
<p class="sub">Last {d['period_days']} days · engine {d['engine']} · doors: {doors}</p>

<div class="grid">
  <div class="card"><b>{d['requests']}</b><span>AI requests · 0 blocked</span></div>
  <div class="card"><b class="ok">{d['distinct_secrets']}</b><span>secrets hidden before sending</span></div>
  <div class="card"><b class="ok">{d['distinct_pii']}</b><span>personal values masked</span></div>
  <div class="card"><b class="{override_cls}">{override}</b><span>sent as-is on purpose</span></div>
</div>
<div class="grid">
  <div class="card"><b>{d['avg_mask_ms']}<small style="font-size:13px"> ms</small></b><span>masking cost · p95 {d['p95_mask_ms']} ms</span></div>
  <div class="card"><b>{d['p95_ms']}<small style="font-size:13px"> ms</small></b><span>round trip p95 · median {d['p50_ms']} ms</span></div>
  <div class="card"><b class="{chain_cls}">{chain_txt}</b><span>receipt chain · {d['chain']['receipts']} receipts</span></div>
  <div class="card"><b>{d['requests_refused']}</b><span>refused, never forwarded</span></div>
</div>

<h2>How certain each catch was <small>(every copy you sent)</small></h2>
<div class="panel">
  <div class="row"><span class="row-k">checksum-proven</span>
    <span class="row-bar"><i style="width:{_share(d['validated'], d['secrets_caught'] + d['pii_caught'])}%"></i></span>
    <span class="row-v">{d['validated']}</span></div>
  {_rows(d.get('by_layer_once') or d['by_layer'])}
  <p class="empty">L1 deterministic (pattern + checksum) · L2 secret rules · L3 the contextual model.
  Checksum-proven means arithmetic confirmed it — a validated card number isn't a guess.
  We don't show an average confidence: blending fixed rule weights with model
  probabilities produces a number that reads meaningful and isn't.</p>
</div>

<h2>Requests per day</h2>
<div class="panel">{_bars(d['by_day'])}</div>

<div class="two">
  <div><h2>What was caught <small>(every copy you sent)</small></h2><div class="panel">{_rows(d.get('by_kind_once', d['by_kind']))}</div></div>
  <div><h2>Where it went</h2><div class="panel">{_rows(d['by_upstream'])}</div></div>
</div>

<div class="two">
  <div><h2>By door</h2><div class="panel">{_rows(d['by_door'])}</div></div>
  <div><h2>By app</h2><div class="panel">{_rows(_apps(d))}</div></div>
</div>

<footer>
Counts only — no prompt text, no real values, ever. {d['what_left_the_machine']}.<br>
Verify the chain yourself: <code>omna log --verify</code> · export the week: <code>omna report --html FILE</code><br>
This page loads nothing from the internet. Refreshes every 3s.
</footer>
</div>
<script>
// Re-fetch and swap the body rather than reloading, so scroll position holds.
setInterval(async () => {{
  try {{
    let k = ''; try {{ k = sessionStorage.getItem('omna_k') || ''; }} catch (e) {{}}
    const r = await fetch('/omna/dashboard', {{cache: 'no-store', headers: {{authorization: 'Bearer ' + k}}}});
    if (!r.ok) return;
    const doc = new DOMParser().parseFromString(await r.text(), 'text/html');
    const next = doc.querySelector('.wrap');
    if (next) document.querySelector('.wrap').replaceWith(next);
  }} catch (e) {{ /* daemon stopped; keep the last good view on screen */ }}
}}, 3000);
</script>
</body></html>"""


def render_json(d: dict) -> str:
    return json.dumps(d, indent=2, sort_keys=True)
