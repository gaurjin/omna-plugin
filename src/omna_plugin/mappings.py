"""The Mappings Review screen: every value Omna has masked, on 127.0.0.1
only, behind the dashboard token (#134 — never a second auth scheme, #144).

The review shows four columns (Entity Type / Original / Masked / Date) plus
delete-one and clear-all. It joins the registry (what a value
IS — kind, detection layer, whether a checksum validated it, which style it
was last written in) against the receipts (what HAPPENED to it — how many
times it was sent, when last, which provider, which app), because "what
was masked" alone answers a lot less than "what, how sure, and where it
went."

This is the most sensitive screen in the product: the only place in Omna
that ever puts a real personal value in front of a person. Real values are
NEVER embedded in the base page or the default JSON response — they are
disclosed only through an explicit `reveal` request (see `snapshot`'s
`reveal` parameter), so the value is simply absent from the wire until asked
for by name. Secrets are never in the registry (memory-only, see
`engine.py`), so they can never appear here either — that omission is
explained on the page itself, not left silent.
"""

from __future__ import annotations

import csv
import io
import json
import re
import threading
from collections import defaultdict
from datetime import datetime

from . import config, receipts, report, ruleset
from . import smart as smart_models
from .engine import MaskingSession

_LOCK = threading.Lock()
_usage_cache: dict = {"key": None, "data": None}
_INT_SORT_KEYS = frozenset({"times_sent"})
_BOOL_SORT_KEYS = frozenset({"validated"})
_STR_SORT_KEYS = frozenset({"label", "kind", "type", "value", "layer", "style", "last_sent", "created"})


def _when(ts: str) -> float | None:
    """A receipt or registry time ("2026-12-15T10:00:00+0000") as seconds,
    or None when it can't be read. Compared as times, not as text, so two
    different UTC offsets (summer and winter time) still order correctly."""
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except (TypeError, ValueError):
        return None


def _usage_by_label() -> dict[str, list[tuple[float | None, str, str | None, str | None]]]:
    """Scan receipts once: per label, every request that carried it, as
    (time, ISO timestamp, provider, app). A receipt only ever holds the
    label ("EMAIL_3"), never a real value — same guarantee `report.py`
    already relies on, reused here rather than re-derived. Cached until the
    receipts log or OMNA_HOME changes."""
    with _LOCK:
        key = (str(config.home()), receipts.stamp())
        if _usage_cache["data"] is not None and _usage_cache["key"] == key:
            return _usage_cache["data"]
        out: dict[str, list] = defaultdict(list)
        with receipts.beside_the_loop():
            for rec in receipts.tail(0):
                ts = str(rec.get("ts") or "")
                when = _when(ts)
                for label in rec.get("tokens") or []:
                    out[label].append((when, ts, rec.get("upstream"), rec.get("app")))
        data = dict(out)
        _usage_cache.update(key=key, data=data)
        return data


def _usage_since(uses: list, created: str | None) -> dict:
    """Times sent, last sent, providers and apps for ONE mapping.

    Stand-in numbers start again from 1 after each restart (owner, open item
    1), so "EMAIL_3" in an older receipt was a different value. Only receipts
    from when this mapping was made onward count; the 70–219 "Times sent"
    for a value sent once came from counting every older EMAIL_3 too. A row
    with no creation time (saved before rows kept one) counts them all, as
    before.
    """
    start = _when(created) if created else None
    times, last = 0, ""
    ups: set = set()
    apps: set = set()
    for when, ts, up, app in uses:
        if start is not None and (when is None or when < start):
            continue
        times += 1
        if ts > last:
            last = ts
        if up:
            ups.add(up)
        if app:
            apps.add(app)
    return {"times": times, "last": last, "upstreams": ups, "apps": apps}


def _entity_of(value: str) -> str | None:
    """The exact kind of a row saved before rows kept it (2026-12-15): ask fast masking again."""
    try:
        spans = smart_models.detect(value, False)
    except ValueError:
        return None
    return spans[0].get("entity") if spans else None


def _routing_number(value: str) -> bool:
    d = [int(c) for c in re.sub(r"\D", "", value)]
    return len(d) == 9 and (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + d[2] + d[5] + d[8]) % 10 == 0


def exact_type(kind: str, entity: str | None, value: str) -> str:
    """What a row is, in plain words: "Card number", "UPI ID", "Medical record
    number" — never just the group (owner 2026-12-15). The engine files a UPI
    ID and a routing number under bank account; the value's shape tells them apart."""
    if entity is None and kind in ("FINAN" "CIAL", "HEALTH"):
        entity = _entity_of(value)
    if entity == "BANK_ACCOUNT":
        if "@" in value:
            return "UPI ID"
        if _routing_number(value):
            return "Bank routing number"
    # A value from "always mask" keeps the person's own label (CLIENT, PROJECT).
    return report.kind_words(kind if entity in (None, "CUSTOM") else entity)


def _rows(session: MaskingSession) -> list[dict]:
    usage = _usage_by_label()
    rows = []
    for r in session.registry_rows():
        u = _usage_since(usage.get(r["label"], []), r.get("created"))
        rows.append({
            **r,
            "type": exact_type(r["kind"], r.get("entity"), r["value"]),
            "times_sent": u["times"],
            "last_sent": u["last"] or None,
            "providers": sorted(u["upstreams"]),
            "apps": sorted(u["apps"]),
        })
    rows.sort(key=lambda r: r["created"] or "", reverse=True)
    return rows


def invalidate_cache() -> None:
    # No lock: this runs on the loop that masks, and a page may hold the lock for a long read.
    _usage_cache["key"] = None


def _sort_key(field: str):
    if field in _INT_SORT_KEYS:
        return lambda r: int(r.get(field) or 0)
    if field in _BOOL_SORT_KEYS:
        return lambda r: bool(r.get(field))
    key = field if field in _STR_SORT_KEYS else "created"
    return lambda r: str(r.get(key) or "")


def snapshot(session: MaskingSession, *, q: str = "", kind: str = "", sort: str = "created",
             dir: str = "desc", page: int = 1, per_page: int = 50,
             reveal: str = "") -> dict:
    """Query the joined rows. `reveal` is "" (no values disclosed, the
    default), a single label ("EMAIL_3", disclose that one row's value) or
    "all" (the rows of THIS page, at most 200: the "Reveal all" button, owner
    2026-12-15 — it brings back what security review 2026-11-11 removed; the
    Export button with it on hands over the whole list, see render_csv). Every row's `value`/`fake` keys are present but `None`
    unless disclosed, so a caller can tell "hidden" from "no fake exists"
    apart.
    """
    all_rows = _rows(session)
    rows = all_rows
    if q:
        needle = q.lower()
        rows = [r for r in rows if needle in r["label"].lower() or needle in r["kind"].lower()
                or needle in r["type"].lower()]
    if kind:
        rows = [r for r in rows if r["kind"] == kind]
    reverse = dir != "asc"
    # Never leak the alphabetical order of undisclosed values via row ordering.
    sort_field = "created" if sort == "value" and reveal != "all" else sort
    rows = sorted(rows, key=_sort_key(sort_field), reverse=reverse)
    total = len(rows)
    per_page = max(1, min(per_page, 200))
    page = max(1, page)
    start = (page - 1) * per_page
    page_rows = rows[start:start + per_page]
    out_rows = []
    for r in page_rows:
        disclose = reveal == "all" or (bool(reveal) and reveal == r["label"])
        out_rows.append({**r, "value": r["value"] if disclose else None,
                          "fake": r["fake"] if disclose else None})
    return {
        "rows": out_rows,
        "total": total,
        "page": page,
        "per_page": per_page,
        "kinds": sorted({r["kind"] for r in all_rows}),
        "never": ruleset.lists()[ruleset.NEVER_HIDE],
    }


def never_hide(session: MaskingSession, label: str) -> tuple[bool, str]:
    """Put this row's value on Never hide, everywhere (owner 2026-12-15, from
    the idea in #200): the same list as the menu bar and `omna allow`. The page
    names the row by its label; the value is looked up here. The answer is
    what Omna then really does with the value, never a bare "done"."""
    rows = session.registry_rows()
    row = next((r for r in rows if r["label"] == label), None)
    if row is None:
        return False, "That row is gone. Reload the page."
    value = row["value"].strip()
    if ruleset.check_value(value):
        return False, "This value is too long, too short or on more than one line for Never hide. Nothing changed."
    was_listed = value in ruleset.lists()[ruleset.NEVER_HIDE]
    before = ruleset.text()
    err, moved = ruleset.change_and_tell(ruleset.NEVER_HIDE, "add", value)
    if not err:
        try:
            if value not in ruleset.lists()[ruleset.NEVER_HIDE]:
                err = "Omna's list file cannot be read, so nothing changed."
            # Checked inside a sentence, the way it is sent: smart masking can catch
            # part of a bare value that the exact-spelling entry covers in real text (#219).
            elif session.mask_text(f"Please see {value} today.").masked != f"Please see {value} today.":
                err = "Omna still hides this value (another Always mask entry covers it), so nothing changed."
        except ValueError:
            err = "Omna's list file cannot be read, so nothing changed."
        if err and moved:
            ruleset.write(json.loads(before))       # back on Always mask, label included
        elif err and not was_listed:
            ruleset.change(ruleset.NEVER_HIDE, "remove", value)      # take back only what this click added
    if err:
        return False, err if "nothing changed" in err else err + " Nothing changed."
    # No longer a hidden value: every row holding it goes (the same number can be a
    # phone and a bank row), or it would still be swapped in an agent's commands.
    for r in rows:
        if r["value"].strip() == value:
            session.delete_mapping(r["label"])
    invalidate_cache()
    if session.mask_known(value).masked != value:
        return False, "On Never hide now, but Omna still swaps this value in an agent's commands. Use Hide again to take it back."
    return True, (f"{moved} " if moved else "") + ("Now visible everywhere in this exact spelling, from the next message on. "
                  "Hide again (in the list above) hides it again, with a new stand-in.")


def hide_again(session: MaskingSession, value: str) -> tuple[bool, str]:
    """Take a word off Never hide: Omna hides it again from the next message on."""
    value = value or ""
    if value not in ruleset.lists()[ruleset.NEVER_HIDE]:
        return False, "That word is not on Never hide. Reload the page."
    err = ruleset.change(ruleset.NEVER_HIDE, "remove", value)
    if err or value in ruleset.lists()[ruleset.NEVER_HIDE]:
        return False, "This entry cannot be taken off from this page. Nothing changed. Use the menu bar: Settings, Never hide."
    with session._lock:
        session._cache.clear()
    invalidate_cache()
    if ruleset.never_hide_count(value):      # a wider hand-written entry still covers it (fresh reviewer)
        return False, "Taken off the list, but another Never hide entry still covers this value, so it stays visible."
    return True, "Hidden again, from the next message on."


def render_csv(session: MaskingSession, reveal: bool = False) -> str:
    """Every row as a CSV file (the Export button). Real values only when the
    person had "Reveal all" on. A cell never starts with a formula sign: a
    spreadsheet would run "=..." or "+1 415..." as a formula."""
    safe = lambda v: ("'" + v) if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v   # noqa: E731
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Type", "Original", "Masked as", "Found by", "Checksum", "Times sent", "Last sent", "Apps", "First seen"])
    for r in _rows(session):
        w.writerow([safe(str(c)) for c in (
            r["type"], r["value"] if reveal else "", r["fake"] if reveal and r["fake"] else "[" + r["label"] + "]",
            r["layer"] or "", "yes" if r["validated"] else "no", r["times_sent"], r["last_sent"] or "",
            ", ".join(r["apps"]), r["created"] or "")])
    return out.getvalue()


def render_json(d: dict) -> str:
    return json.dumps(d, indent=2, sort_keys=True)


def render(d: dict) -> str:
    empty_registry = d["total"] == 0 and not d["kinds"]
    body_note = (
        '<p class="empty">Omna hasn\'t masked any personal values on this machine yet. '
        "Once it does, they show up here for review.</p>"
        if empty_registry else ""
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Omna — mappings</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{{--bg:#fdfcfa;--ink:#1c1917;--muted:#78716c;--line:rgba(28,25,21,.08);
--brand:#6c5ce7;--ok:#2f7d5d;--bad:#a13838;--warn:#b45309;--card:#fff}}
@media(prefers-color-scheme:dark){{:root{{--bg:#16150f;--ink:#f5f4f1;--muted:#a8a29e;
--line:rgba(245,244,241,.12);--card:#211f1a}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}}
.wrap{{max-width:1080px;margin:0 auto;padding:28px 16px 56px}}
header{{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:4px}}
h1{{font-size:21px;margin:0;letter-spacing:-.01em}}
.sub{{color:var(--muted);font-size:13px;margin:0 0 18px}}
.controls{{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}}
.controls input,.controls select,.controls button{{font:13px -apple-system,sans-serif;
padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink)}}
.controls button{{cursor:pointer}}
.controls button.primary{{background:var(--brand);color:#fff;border-color:var(--brand)}}
table{{width:100%;border-collapse:collapse;font-size:13px;background:var(--card);
border:1px solid var(--line);border-radius:12px;overflow:hidden}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}}
th{{cursor:pointer;color:var(--muted);font-weight:600;font-size:11.5px;
text-transform:uppercase;letter-spacing:.04em}}
td.value{{font-family:ui-monospace,Menlo,monospace;max-width:220px;overflow:hidden;text-overflow:ellipsis}}
button.reveal{{font-size:11px;padding:3px 7px;border:1px solid var(--line);border-radius:6px;
background:var(--card);cursor:pointer;color:var(--muted)}}
button.del{{font-size:11px;padding:3px 7px;border:1px solid var(--bad);border-radius:6px;
background:var(--card);cursor:pointer;color:var(--bad)}}
.empty{{color:var(--muted);font-size:13px;margin:16px 0}}
button.nh,button.again{{font-size:11px;padding:3px 7px;border:1px solid var(--line);border-radius:6px;
background:var(--card);cursor:pointer;color:var(--muted)}}
#never{{margin:0 0 14px;font-size:13px}}
#never span.w{{display:inline-block;margin:0 10px 6px 0;padding:3px 8px;border:1px solid var(--line);
border-radius:8px;background:var(--card);font-family:ui-monospace,Menlo,monospace}}
#note{{font-size:13px;margin:0 0 12px;min-height:1.2em}}
#note.bad{{color:var(--bad)}} #note.ok{{color:var(--ok)}}
.pager{{display:flex;gap:8px;align-items:center;margin-top:12px;font-size:13px;color:var(--muted)}}
footer{{margin-top:26px;color:var(--muted);font-size:12px;line-height:1.7}}
code{{background:var(--line);padding:1px 5px;border-radius:4px;font-size:11.5px}}
</style></head><body><div class="wrap">

<header><h1>Omna — mappings</h1> <a href="/omna/receipts" style="font-size:12px;color:var(--muted)">receipts &rarr;</a></header>
<p class="sub">Every personal value Omna has masked on this machine. Real values are hidden until
you click Reveal or Reveal all — they are never sent to this page until then. The Never hide list is shown as it is: those are values you chose to leave visible.</p>

<div class="controls">
  <input id="q" placeholder="search label or kind" />
  <select id="kind"><option value="">all entity types</option></select>
  <button id="revealAll">Reveal all</button>
  <button id="export">Export</button>
  <button id="clearAll" style="color:var(--bad)">Clear all mappings</button>
</div>

<div id="never"></div>
<p id="note" role="status"></p>
{body_note}
<table id="tbl" style="display:{'none' if empty_registry else 'table'}">
<thead><tr>
<th class="del-col"></th><th data-k="type">Entity type</th><th data-k="value">Original</th><th>Masked as</th>
<th data-k="layer">Layer</th><th data-k="validated">Checksum</th><th data-k="style">Style</th>
<th data-k="times_sent">Times sent</th><th data-k="last_sent">Last sent</th>
<th>Providers</th><th>Apps</th><th data-k="created">First seen</th>
</tr></thead>
<tbody></tbody>
</table>
<div class="pager"><button id="prev">Prev</button><span id="pageInfo"></span><button id="next">Next</button></div>

<footer>
Secrets (API keys, passwords, tokens) are never stored anywhere and never appear on this screen —
they live in memory only for the length of one request. See <code>omna status</code> for a live count.<br>
Deleting a mapping removes its token and its realistic-style fake together. If this value is masked
again, it gets a brand new token or fake — the deleted one never comes back.<br>
This page loads nothing from the internet. Hidden values are fetched only when you click Reveal or Reveal all.<br>
Export saves this list as a file. It holds real values only while Reveal all is on.<br>
Never hide leaves a value visible everywhere from now on; Hide again undoes it.
</footer>
</div>
<script>
// The token lives in this tab only (sessionStorage), never in an address.
let k = ''; try {{ k = sessionStorage.getItem('omna_k') || ''; }} catch (e) {{}}
const AUTH = {{authorization: 'Bearer ' + k}};
// Every value is TEXT. Rows were built by pasting values into HTML as they
// were (security review 2026-11-11, finding 18): a value holding markup
// would have run in this page, which can read every real value.
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
let state = {{q:'', kind:'', sort:'created', dir:'desc', page:1, per_page:50, reveal:''}};

function api(extra) {{
  const p = new URLSearchParams({{...state, ...extra}});
  return fetch('/omna/mappings.json?' + p.toString(), {{cache:'no-store', headers: AUTH}}).then(r => r.json());
}}

function row(r) {{
  const tr = document.createElement('tr');
  tr.dataset.label = r.label;
  const val = r.value !== null ? r.value : '••••••••';
  const fake = r.fake !== null ? (r.fake || '') : (r.style === 'realistic' ? '••••••••' : '');
  tr.innerHTML = `<td><button class="del" data-label="${{esc(r.label)}}">delete</button>
      <button class="nh" data-label="${{esc(r.label)}}" title="Leave this value visible from now on, everywhere">never hide</button></td>
    <td>${{esc(r.type)}}</td>
    <td class="value">${{esc(val)}} <button class="reveal" data-label="${{esc(r.label)}}">reveal</button></td>
    <td>${{esc(fake || '[' + r.label + ']')}}</td>
    <td>${{esc(r.layer || 'unknown')}}</td>
    <td>${{r.validated ? 'yes' : 'no'}}</td>
    <td>${{esc(r.style || 'unknown (masked before this was recorded)')}}</td>
    <td>${{esc(r.times_sent)}}</td>
    <td>${{esc(r.last_sent || 'never')}}</td>
    <td>${{esc((r.providers||[]).join(', ') || '—')}}</td>
    <td>${{esc((r.apps||[]).join(', ') || '—')}}</td>
    <td>${{esc(r.created || 'unknown')}}</td>`;
  return tr;
}}

async function load() {{
  const d = await api({{}});
  const tbl = document.getElementById('tbl');
  const tbody = tbl.querySelector('tbody');
  tbody.innerHTML = '';
  if (d.total === 0) {{
    tbl.style.display = 'none';
  }} else {{
    tbl.style.display = 'table';
    d.rows.forEach(r => tbody.appendChild(row(r)));
  }}
  document.getElementById('never').innerHTML = (d.never || []).length
    ? '<b>Never hide</b> (visible everywhere): ' + d.never.map(w =>
        `<span class="w">${{esc(w)}} <button class="again" data-value="${{esc(w)}}">Hide again</button></span>`).join('')
    : '';
  const sel = document.getElementById('kind');
  const cur = sel.value;
  sel.innerHTML = '<option value="">all entity types</option>' +
    d.kinds.map(kk => `<option value="${{esc(kk)}}">${{esc(kk)}}</option>`).join('');
  sel.value = cur;
  document.getElementById('pageInfo').textContent =
    `page ${{d.page}} of ${{Math.max(1, Math.ceil(d.total / d.per_page))}} (${{d.total}} total)`;
}}

document.getElementById('q').addEventListener('input', e => {{ state.q = e.target.value; state.page = 1; load(); }});
document.getElementById('kind').addEventListener('change', e => {{ state.kind = e.target.value; state.page = 1; load(); }});
document.querySelectorAll('th[data-k]').forEach(th => th.addEventListener('click', () => {{
  const key = th.dataset.k;
  state.dir = (state.sort === key && state.dir === 'desc') ? 'asc' : 'desc';
  state.sort = key; load();
}}));
document.getElementById('prev').addEventListener('click', () => {{ if (state.page > 1) {{ state.page--; load(); }} }});
document.getElementById('next').addEventListener('click', () => {{ state.page++; load(); }});

function say(r) {{
  const n = document.getElementById('note');
  n.textContent = r.message || '';
  n.className = r.ok ? 'ok' : 'bad';
}}
async function post(path, body) {{
  const r = await fetch(path, {{method: 'POST', headers: {{'content-type':'application/json', ...AUTH}}, body: JSON.stringify(body)}});
  say(r.ok ? await r.json() : {{ok: false, message: 'That did not work (' + r.status + '). Nothing changed.'}});
  load();
}}
document.getElementById('never').addEventListener('click', e => {{
  if (e.target.classList.contains('again')) post('/omna/mappings/hide-again', {{value: e.target.dataset.value}});
}});

document.getElementById('tbl').addEventListener('click', async e => {{
  if (e.target.classList.contains('nh')) {{
    if (!confirm(`Never hide ${{e.target.dataset.label}}? Omna will send this value to every AI app as it is, `
                 + `from the next message on. You can take it back with "Hide again".`)) return;
    return post('/omna/mappings/never-hide', {{label: e.target.dataset.label}});
  }}
  if (e.target.classList.contains('reveal')) {{
    const d = await api({{reveal: e.target.dataset.label}});
    const tr = [...document.querySelectorAll('#tbl tbody tr')].find(x => x.dataset.label === e.target.dataset.label);
    const r = d.rows.find(x => x.label === e.target.dataset.label);
    if (tr && r) tr.replaceWith(row(r));
  }}
  if (e.target.classList.contains('del')) {{
    const label = e.target.dataset.label;
    if (!confirm(`Delete this mapping? If this value is masked again it gets a brand new ` +
                 `token/fake — this one (${{label}}) is gone for good.`)) return;
    await fetch('/omna/mappings/delete', {{
      method: 'POST', headers: {{'content-type':'application/json', ...AUTH}},
      body: JSON.stringify({{label}}),
    }});
    load();
  }}
}});

document.getElementById('revealAll').addEventListener('click', e => {{
  state.reveal = state.reveal ? '' : 'all';
  e.target.textContent = state.reveal ? 'Hide all' : 'Reveal all';
  load();
}});

document.getElementById('export').addEventListener('click', async () => {{
  if (state.reveal && !confirm('This file will hold the real values. Keep it private.')) return;
  const r = await fetch('/omna/mappings.csv?reveal=' + state.reveal, {{cache:'no-store', headers: AUTH}});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(await r.blob());
  a.download = 'omna-mappings.csv';
  a.click();
  URL.revokeObjectURL(a.href);
}});

document.getElementById('clearAll').addEventListener('click', async () => {{
  if (!confirm('Clear every mapping? This is the same as `omna forget` — it also resets your ' +
               'secret counters and encryption key. Every value masked again afterward gets a ' +
               'brand new token. This cannot be undone.')) return;
  await fetch('/omna/mappings/clear', {{method: 'POST', headers: AUTH}});
  load();
}});

load();
</script>
</body></html>"""
