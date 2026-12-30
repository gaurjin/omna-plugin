"""One made-up computer of a made-up company (open items 84, 85, 91): it joins,
writes made-up records with Omna's own code, sends its hourly counts, and saves
its own one-person report, so a team report can be compared with it.

Safe by design. The caller gives it a throwaway HOME and OMNA_HOME and
OMNA_REGISTRY_ENCRYPTION=off, so it never touches ~/.omna, the Keychain, the
Mac's network settings or the real Omna. It talks only to the throwaway company
service at OMNA_TEST_SERVICE (an address on this computer): `company.py` itself
only speaks https, so this script hands its calls to that local address.
It is driven by omna-website/supabase-company/test/two-computers.test.ts.

    HOME=<tmp> OMNA_HOME=<tmp>/omna OMNA_REGISTRY_ENCRYPTION=off OMNA_TEST_SERVICE=http://127.0.0.1:PORT \\
      .venv/bin/python scripts/live/team_computer.py NAME TEAM KEY SCENARIO OUT_DIR [--facts] [--quiet]

Writes into OUT_DIR: sent.json (everything this computer sent to its company),
person.json (its own report's numbers), person.html (its own report).
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

NAME, TEAM, KEY, SCENARIO, OUT = sys.argv[1:6]
FLAGS = set(sys.argv[6:])
LOCAL = os.environ["OMNA_TEST_SERVICE"]
for must in ("HOME", "OMNA_HOME"):
    if not os.environ.get(must, "").startswith(("/tmp/", "/private/", "/var/folders/")):
        sys.exit(f"{must} must be a throwaway folder")
if os.environ.get("OMNA_REGISTRY_ENCRYPTION") != "off":
    sys.exit("OMNA_REGISTRY_ENCRYPTION must be off: a made-up computer never touches the Keychain")

import httpx  # noqa: E402

from omna_plugin import company, pause, receipts, report  # noqa: E402

company.MORE_FACTS = "--facts" in FLAGS     # the fuller counts are off in the product; this made-up computer may switch them on
pause._mac_wide = lambda step: None        # never the real Mac's network settings (CLAUDE.local.md trap, 2026-12-25)
SERVICE = "https://company.omna-test.invalid"
sent: list[dict] = []
_post = httpx.post


def post(url, **kw):
    sent.append({"to": url.rsplit("/", 1)[1], "body": kw["json"]})
    return _post(url.replace(SERVICE, LOCAL), **kw)


company.httpx.post = post
company.platform.node = lambda: NAME

HOUR = 3600
now = time.time()
start = (int(now // HOUR) - 5) * HOUR          # the hour this computer joined, five hours ago


def record(hours: float, **more) -> None:
    """One made-up record, ``hours`` after joining."""
    at = start + hours * HOUR
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "system", "status": 200, "bytes_in": 400,
                     "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(at)), "finds": [], **more})


def hid(*kinds: tuple[str, str, int]) -> dict:
    """What a record says was hidden: (kind, layer, how many)."""
    return {"sent": [{"entity": k, "layer": layer, "n": n} for k, layer, n in kinds],
            "masked": {k: n for k, _, n in kinds},
            "secrets": sum(n for _, layer, n in kinds if layer == "L2"),
            "pii": sum(n for _, layer, n in kinds if layer != "L2")}


real_time = company.time.time
company.time.time = lambda: start + 60
company.join(KEY, TEAM, SERVICE, "sb_publishable_made_up")
company.time.time = real_time

code = dict(door="api", host="api.anthropic.com", upstream="api.anthropic.com", route="/v1/messages", masking="fast")
chatgpt = dict(app="Google Chrome", host="chatgpt.com", upstream="chatgpt.com", route="/backend-api/f/conversation")
if SCENARIO == "sales":
    record(0.2, **code, msg="m1", **hid(("EMAIL", "L1", 2), ("AWS_KEY", "L2", 1)))
    record(0.3, **code, msg="m1", **hid(("EMAIL", "L1", 1)))                      # the agent reads a file for the same message
    record(0.5, **chatgpt, files=1, **hid(("PHONE", "L1", 1)))
    record(0.7, app="Google Chrome", host="chatgpt.com", upstream="chatgpt.com", route="/backend-api/files/process_upload_stream",
           note="file-not-masked:pdf", files_unread=1)
    # A program and an address only this company knows: neither may reach the company service.
    record(1.2, app="harbor-secret-cli", host="llm.internal.harbor-secret.example", upstream="llm.internal.harbor-secret.example",
           route="/v1/secret-project/chat", **hid(("SSN", "L1", 1)))
    record(1.4, door="control", note="protection-paused")
    record(1.65, door="control", note="protection-resumed", off_seconds=900)
    record(2.1, **code, msg="m2", status=403, note="mask-failed")
    record(2.5, app="Google Chrome", host="api.lovable.dev", upstream="api.lovable.dev", route="/projects/p/chat",
           **hid(("EMAIL", "L1", 2)))
else:
    chrome = dict(door="chrome", product="chrome", status=200)
    record(0.2, **chrome, kind="typed", host="claude.ai", upstream="claude.ai", route="typed", **hid(("EMAIL", "L1", 3)))
    record(0.21, **chrome, kind="sent", host="claude.ai", upstream="claude.ai", route="sent")
    record(0.6, **chrome, kind="picture", host="claude.ai", upstream="claude.ai", route="picture", **hid(("PERSON", "L3", 2)))
    record(0.61, **chrome, kind="sent", host="claude.ai", upstream="claude.ai", route="sent")
    record(1.1, **chrome, kind="sent_as_is", host="gemini.google.com", upstream="gemini.google.com", route="sent_as_is", count=1)
    record(1.11, **chrome, kind="sent", host="gemini.google.com", upstream="gemini.google.com", route="sent")
    record(1.5, **chrome, kind="sent", host="x.com", upstream="x.com", route="sent")
    record(2.2, **code, msg="m9", **hid(("PERSON", "L3", 4), ("GITHUB_TOKEN", "L2", 2)))
    record(2.8, **chatgpt, **hid(("PHONE", "L1", 5)))

took = 0 if "--quiet" in FLAGS else company.send_counts(now)

recs = [r for r in receipts.tail(0) if r.get("note") not in report.CONTROL_NOTES]
p = report.plain(recs, (True, len(recs)))
d = report.build(7)
out = Path(OUT)
out.mkdir(parents=True, exist_ok=True)
(out / "sent.json").write_text(json.dumps(sent, indent=1))
(out / "person.json").write_text(json.dumps({
    "name": NAME, "team": TEAM, "hours_taken": took,
    "messages": p["messages_checked"], "fields": p["fields_masked"], "secrets": p["secrets"], "uploads": p["uploads_protected"],
    "sent_as_is": p["sent_as_is"], "blocked": p["blocked"], "kinds": {k["kind"]: k["fields_masked"] for k in p["kinds"]},
    "as_is": {u["what"]: u["count"] for u in p["sent_as_is_detail"]},
    "tools": [[t["tool"], t["checked_by"], t["messages"], t["fields_masked"], t["uploads_protected"], t["sent_as_is"]] for t in p["tools"]],
    "off_times": d.get("protection_off_times", 0), "off_seconds": d.get("protection_off_seconds", 0)}, indent=1))
(out / "person.html").write_text(report.render_html(d))
print(f"{NAME}: joined {TEAM}, {took} hours sent, {p['messages_checked']} messages, {p['fields_masked']} fields masked")
