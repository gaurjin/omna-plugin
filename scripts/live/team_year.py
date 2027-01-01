"""One made-up computer of a made-up company for one whole made-up year (open
item 103): it joins on January 1, 2026, writes a year of made-up records with
Omna's own code in its own time zone, counts every hour as the running Omna
does, and saves its own year's numbers, so a one-year team report can be
compared with them.

Safe by design, like team_computer.py: a throwaway HOME and OMNA_HOME,
OMNA_REGISTRY_ENCRYPTION=off, and only the throwaway company service at
OMNA_TEST_SERVICE (an address on this computer) for the join. The hourly counts
are not sent here: each is kept with the made-up time it was made at, and the
test hands them to the throwaway database in that order, with its nightly job
run between the days. It is driven by
omna-website/supabase-company/test/year-seven-computers.test.ts.

    HOME=<tmp> OMNA_HOME=<tmp>/omna OMNA_REGISTRY_ENCRYPTION=off OMNA_TEST_SERVICE=http://127.0.0.1:PORT \\
      .venv/bin/python scripts/live/team_year.py NAME TEAM KEY ZONE OUT_DIR

Writes into OUT_DIR: sent.json (every hourly count, with its made-up time) and
person.json (this computer's own numbers for the year).
"""

from __future__ import annotations

import calendar
import json
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

NAME, TEAM, KEY, ZONE, OUT = sys.argv[1:6]
LOCAL = os.environ["OMNA_TEST_SERVICE"]
for must in ("HOME", "OMNA_HOME"):
    if not os.environ.get(must, "").startswith(("/tmp/", "/private/", "/var/folders/")):
        sys.exit(f"{must} must be a throwaway folder")
if os.environ.get("OMNA_REGISTRY_ENCRYPTION") != "off":
    sys.exit("OMNA_REGISTRY_ENCRYPTION must be off: a made-up computer never touches the Keychain")

import httpx  # noqa: E402

from omna_plugin import company, pause, receipts, report  # noqa: E402

HOUR = 3600
START = calendar.timegm((2026, 1, 1, 0, 0, 0))
HOURS = 365 * 24


class Clock:
    """The made-up clock, handed to Omna's own modules in place of ``time``."""

    now = float(START)

    def __getattr__(self, name):
        return getattr(time, name)

    def time(self) -> float:
        return self.now

    def strftime(self, fmt: str, t=None) -> str:
        return time.strftime(fmt, time.localtime(self.now) if t is None else t)


clock = Clock()
company.time = pause.time = receipts.time = clock
pause._mac_wide = lambda step: None        # never the real Mac's network settings
pause._claude_code = lambda step: None     # nor Claude Code's settings
company.platform.node = lambda: NAME


def zone(name: str) -> None:
    os.environ["TZ"] = name
    time.tzset()


_append = receipts.append


def append(rec: dict) -> dict:
    """A record, and its file dated by the made-up clock, as a real month's file would be."""
    out = _append(rec)
    os.utime(receipts.files()[-1], (clock.now, clock.now))
    return out


receipts.append = append

SERVICE = "https://company.omna-test.invalid"
sent: list[dict] = []
_post = httpx.post


class Taken:
    """The company's "ok" for a count that is kept for the test to hand over."""

    status_code = 200

    def json(self) -> dict:
        return {"ok": True}


def post(url, **kw):
    if url.endswith("/omna_counts"):
        sent.append({"at": clock.now, "body": kw["json"]})
        return Taken()
    return _post(url.replace(SERVICE, LOCAL), **kw)


company.httpx.post = post


def hid(*kinds: tuple[str, str, int]) -> dict:
    """What a record says was hidden: (kind, layer, how many)."""
    return {"sent": [{"entity": k, "layer": layer, "n": n} for k, layer, n in kinds],
            "masked": {k: n for k, _, n in kinds},
            "secrets": sum(n for _, layer, n in kinds if layer == "L2"),
            "pii": sum(n for _, layer, n in kinds if layer != "L2")}


def record(**more) -> None:
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "system", "status": 200, "bytes_in": 400,
                     "ts": clock.strftime("%Y-%m-%dT%H:%M:%S%z"), "finds": [], **more})


code = dict(door="api", host="api.anthropic.com", upstream="api.anthropic.com", route="/v1/messages", masking="fast")
chatgpt = dict(app="Google Chrome", host="chatgpt.com", upstream="chatgpt.com", route="/backend-api/f/conversation")
chrome = dict(door="chrome", product="chrome", status=200)
# What one busy hour holds: (minute, record). Everything of one message stays inside its hour.
BUSY = [
    lambda m: [(5, {**code, "msg": m, **hid(("EMAIL", "L1", 2), ("AWS_KEY", "L2", 1))}),
               (9, {**code, "msg": m, **hid(("EMAIL", "L1", 1))})],                       # the agent reads a file for the same message
    lambda m: [(12, {**chatgpt, "files": 1, **hid(("PHONE", "L1", 1))}),
               (20, dict(app="Google Chrome", host="chatgpt.com", upstream="chatgpt.com",
                         route="/backend-api/files/process_upload_stream", note="file-not-masked:pdf", files_unread=1))],
    lambda m: [(6, {**chrome, "kind": "typed", "host": "claude.ai", "upstream": "claude.ai", "route": "typed", **hid(("EMAIL", "L1", 3))}),
               (7, {**chrome, "kind": "sent", "host": "claude.ai", "upstream": "claude.ai", "route": "sent"}),
               (30, {**chrome, "kind": "sent_as_is", "host": "gemini.google.com", "upstream": "gemini.google.com", "route": "sent_as_is", "count": 1}),
               (31, {**chrome, "kind": "sent", "host": "gemini.google.com", "upstream": "gemini.google.com", "route": "sent"})],
    lambda m: [(15, {**code, "msg": m, "status": 403, "note": "mask-failed"}),
               (40, dict(app="Google Chrome", host="api.lovable.dev", upstream="api.lovable.dev", route="/projects/p/chat", **hid(("EMAIL", "L1", 2))))],
    lambda m: [(22, {**chatgpt, **hid(("PHONE", "L1", 5))}),
               (44, {**code, "msg": m, **hid(("PERSON", "L3", 4), ("GITHUB_TOKEN", "L2", 2))})],
]

# The moments that make a year hard, in UTC. "pause" is the menu bar's "Until resumed",
# ("timed", seconds) a Pause that ends by itself, "stop" is `omna stop`.
SPECIAL = {
    "Dallas": [("2026-03-11T04:55", "pause"), ("2026-03-11T06:30", "resume"),       # 23:55 to 01:30 in Dallas: across midnight
               ("2026-04-14T15:05", "timed", 900)],
    "London": [("2026-01-31T23:50", "pause"), ("2026-02-01T00:40", "resume")],      # across the last midnight of a month: a new records file
    "New York": [("2026-05-12T01:30", "message"),                                   # 21:30 on May 11 in New York,
                 ("2026-05-12T01:50", "zone", "Asia/Kolkata"),                      # then the laptop is in India for two weeks
                 ("2026-05-26T12:00", "zone", "America/New_York")],
    "California": [("2026-08-03T17:00", "pause"), ("2026-08-08T21:20", "resume")],  # "Until resumed" from Monday to Saturday
    "India": [("2026-06-15T10:10", "stop"), ("2026-06-15T12:40", "start"),
              ("2026-09-01T05:00", "pause"), ("2026-09-01T05:10", "stop"), ("2026-09-01T06:00", "start")],   # a stop during a Pause: one time off
    "Canada": [("2026-02-11T03:20", "pause"), ("2026-02-11T04:25", "resume")],      # 23:50 to 00:55 in St. John's, a half-hour time zone
    "Switzerland": [("2026-10-25T00:30", "pause"), ("2026-10-25T01:45", "resume")],  # across the night the clocks go back in Europe
}


def special(what: str, *more) -> None:
    if what == "pause":
        pause.begin("menubar", now=clock.now, seconds=None)
    elif what == "timed":
        pause.begin("menubar", now=clock.now, seconds=more[0])
    elif what == "stop":
        pause.begin("cli", now=clock.now)
    elif what in ("resume", "start", "auto"):
        pause.end({"resume": "click"}.get(what, what), now=clock.now)
    elif what == "zone":
        zone(more[0])
    else:
        record(**code, msg=f"{NAME}-{int(clock.now)}", **hid(("EMAIL", "L1", 1)))


zone(ZONE)
clock.now = START + 60
company.join(KEY, TEAM, SERVICE, "sb_publishable_made_up")

todo: dict[int, list] = {}
for when, what, *more in SPECIAL.get(NAME, []):
    at = calendar.timegm(time.strptime(when, "%Y-%m-%dT%H:%M"))
    todo.setdefault(at // HOUR, []).append((at, lambda what=what, more=more: special(what, *more)))
    if what == "timed":
        todo.setdefault((at + more[0]) // HOUR, []).append((at + more[0], lambda: special("auto")))

rng = random.Random(NAME)
hours_sent = 0
for hour in range(START // HOUR, START // HOUR + HOURS):
    steps = todo.pop(hour, [])
    local = time.localtime(hour * HOUR)
    if local.tm_wday < 5 and 9 <= local.tm_hour < 17 and rng.random() < 0.35:
        for minute, rec in rng.choice(BUSY)(f"{NAME}-{hour}"):
            # Nothing is recorded while Omna is off.
            steps.append((hour * HOUR + minute * 60, lambda rec=rec: None if pause.state() else record(**rec)))
    for at, step in sorted(steps, key=lambda s: s[0]):
        clock.now = at
        step()
    clock.now = (hour + 1) * HOUR + 65
    off = pause.state()
    if not (off and off["by"] != "menubar"):       # after `omna stop` nothing runs, so nothing is counted until it starts
        hours_sent += company.send_counts(clock.now)

END = START + HOURS * HOUR
everything = receipts.tail(0)
recs = [r for r in everything if r.get("note") not in report.CONTROL_NOTES]
p = report.plain(recs, (True, len(recs)))
control = [(report._parse_ts(str(r.get("ts"))), r) for r in everything if r.get("note") in report.CONTROL_NOTES]
# The person's own report counts time off with this one list (report.build).
off_periods = report._off_periods(control, datetime.fromtimestamp(START, timezone.utc), datetime.fromtimestamp(END, timezone.utc))
out = Path(OUT)
out.mkdir(parents=True, exist_ok=True)
(out / "sent.json").write_text(json.dumps(sent))
(out / "person.json").write_text(json.dumps({
    "name": NAME, "team": TEAM, "hours_taken": hours_sent, "records": len(everything), "record_files": len(receipts.files()),
    "messages": p["messages_checked"], "fields": p["fields_masked"], "secrets": p["secrets"], "uploads": p["uploads_protected"],
    "sent_as_is": p["sent_as_is"], "blocked": p["blocked"], "kinds": {k["kind"]: k["fields_masked"] for k in p["kinds"]},
    "as_is": {u["what"]: u["count"] for u in p["sent_as_is_detail"]},
    "tools": [[t["tool"], t["checked_by"], t["messages"], t["fields_masked"], t["uploads_protected"], t["sent_as_is"]] for t in p["tools"]],
    "off_times": len(off_periods), "off_seconds": sum(x["seconds"] for x in off_periods)}, indent=1))
print(f"{NAME}: a year in {ZONE}, {hours_sent} hours counted, {p['messages_checked']} messages, {p['fields_masked']} fields masked")
