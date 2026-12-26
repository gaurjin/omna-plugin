"""The Receipts page (owner 2026-12-22, open item 53): 1 message you send = 1
line, and its numbers are the report's numbers."""

import json
import random
import time
from datetime import datetime, timedelta

import httpx
import pytest

from omna_plugin import config, receipts, receipts_page, report
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app
from tests.ext_helpers import EXT

NOW = datetime.now().astimezone()


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setenv("OMNA_REGISTRY_ENCRYPTION", "off")
    receipts_page._state.update(home=None, views={})
    monkeypatch.setattr(receipts_page, "_QUICK_SECONDS", 30)
    return tmp_path


def ts(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S%z")


def rec(t, msg="", sent=(), **more):
    r = {"v": 1, "product": "curl", "door": "system", "app": "claude", "host": "api.anthropic.com", "upstream": "api.anthropic.com",
         "route": "/v1/messages", "status": 200, "bytes_in": 9, "ms": 1000, "masking": "fast", "ts": ts(t),
         "sent": [{"entity": e, "layer": "L2" if "KEY" in e else "L1", "n": n, "from": f} for e, n, f in sent], **more}
    if msg:
        r["msg"] = msg
    receipts.append(r)


def chrome(t, kind, sent=(), site="chatgpt.com", **more):
    rec(t, "", sent, product="chrome", door="chrome", kind=kind, route=kind, host=site, upstream=site, app=None, **more)


def lines(d):
    """Every message shown, with everything opened."""
    out = []
    for g in d["groups"]:
        out += g.get("lines", []) + lines({"groups": g.get("groups", [])})
    return out


def everything(days=1, **kw):
    """The page with every row opened."""
    open_, n = "", -1
    d = receipts_page.snapshot(days, **kw)
    while len(ids := ids_of(d["groups"])) != n:
        n, open_ = len(ids), ",".join(f"{i}:1000" for i in ids)
        d = receipts_page.snapshot(days, open_=open_, **kw)
    return d


def ids_of(groups):
    return [i for g in groups for i in [g["id"], *ids_of(g.get("groups", []))]]


def test_one_message_is_one_line_that_goes_up_and_says_where_from():
    t = datetime.now().astimezone() - timedelta(seconds=20)     # not NOW: a full run takes minutes, "Working" ends after 90 seconds
    rec(t, "m1", [("EMAIL", 5, "typed")])
    assert [(r["fields"], r["status"]) for r in lines(everything())] == [(5, "Working")]
    rec(t + timedelta(seconds=2), "m1", [("EMAIL", 1, "file")])
    rec(t + timedelta(seconds=4), "m1", [("EMAIL", 3, "helper")], again={"EMAIL": 14})
    d = everything()
    (line,) = lines(d)
    assert (line["tool"], line["to"], line["fields"], line["status"]) == ("Claude Code", "Anthropic", 9, "Working")
    assert line["kinds"] == [{"words": "9 emails", "secret": False}]
    assert line["small"] == "5 you typed, 3 from a helper, 1 from a file, 14 duplicates hidden again"
    assert [(f["words"], f["n"]) for f in line["from"]] == [("You typed", 5), ("A file its helper read", 3), ("A file", 1)]
    assert d["total"] == {"messages": 1, "fields": 9, "uploads": 0, "as_is": 0} and d["again"] == 14
    first = receipts_page.snapshot(365)
    assert [i[0] for i in first["open"]] == ["d", "h"], "only the newest day and hour are open at first"
    rec(t + timedelta(seconds=9), "m2")
    assert [(r["fields"], r["status"]) for r in lines(everything())] == [(0, "Working"), (9, "Masked")], "it stops at the next message"


def test_nothing_new_is_not_sent_again_and_a_new_receipt_is(monkeypatch):
    rec(NOW, "m1", [("EMAIL", 1, "typed")])
    d = receipts_page.snapshot(1)
    again = receipts_page.snapshot(1, have=d["tag"])
    assert again == {"same": True} or again["tag"] != d["tag"]       # a new half minute may have begun
    rec(NOW, "m1", [("EMAIL", 1, "file")])
    assert receipts_page.snapshot(1, have=d["tag"])["total"]["fields"] == 2


def test_the_page_agrees_with_the_report_for_every_period():
    """Old and new receipts, both products, retries, files, Send as-is, refusals."""
    rng = random.Random(53)
    t0, kinds = NOW - timedelta(days=400), ["EMAIL", "PHONE", "AWS_KEY", "CREDIT_CARD"]
    for i in range(900):
        t = t0 + (NOW - t0) * (i + 1) / 901
        what = rng.random()
        sent = [(rng.choice(kinds), rng.randint(1, 4), rng.choice(["typed", "file", "helper", "Gmail"])) for _ in range(rng.randint(0, 2))]
        if what < .4:
            for k in range(rng.randint(1, 4)):
                rec(t + timedelta(seconds=k), f"m{i}", sent if k == 0 else [], again={"EMAIL": k} if k else {}, files=rng.randint(0, 1) if k == 0 else 0)
        elif what < .6:                                             # before 1.21
            r = {"door": "api", "host": "api.anthropic.com", "route": "/v1/messages", "status": rng.choice([200, 200, 500]), "ts": ts(t),
                 "finds": [{"entity": rng.choice(kinds), "layer": "L1", "risk": "x", "action": "tokenized", "n": 2, "fp": [f"{rng.randint(0, 9):016x}"]}]}
            receipts.append(r if rng.random() < .8 else {**r, "finds": [], "masked": {"EMAIL": 2}})
        elif what < .85:
            chrome(t, "typed", sent)
            if rng.random() < .5:
                chrome(t, "file", [("PHONE", 2, "file")])
            if rng.random() < .3:                                   # a file or a picture sent with no words
                chrome(t, rng.choice(["file", "picture", "not_read"]), note="file-not-masked:zip")
                continue
            chrome(t + timedelta(seconds=1), "sent")
            if rng.random() < .5:                                   # the Mac-wide door saw the same send
                rec(t + timedelta(seconds=2), "", [], app="Google Chrome", host="chatgpt.com", upstream="chatgpt.com", route="/backend-api/conversation")
        elif what < .9:
            chrome(t, "sent_as_is", as_is={"EMAIL": 1})
        elif what < .95:
            rec(t, "", [], app="Google Chrome", host="chatgpt.com", upstream="chatgpt.com", route="/backend-api/me")
            rec(t, "", [], note="tls-refused")
        else:
            rec(t, f"m{i}", [], note=rng.choice(["mask-failed", "file-not-masked:zip", "file-not-masked:image"]), files_unread=1)
    for days in receipts_page.PERIODS:
        want, d = report.build(days)["plain"], everything(days)
        got = {k: sum(g[k] for g in d["groups"]) for k in ("messages", "fields", "uploads", "as_is")}
        assert got == d["total"] == {"messages": want["messages_checked"], "fields": want["fields_masked"],
                                     "uploads": want["uploads_protected"], "as_is": want["sent_as_is"]}, days
        shown = lines(d)
        assert sum(r["fields"] for r in shown) == want["fields_masked"] and sum(r["uploads"] for r in shown) == want["uploads_protected"]
        assert [g["id"][1:8] for g in d["groups"]] == sorted((g["id"][1:8] for g in d["groups"]), reverse=True), "newest on top"


def test_row_7_in_chrome_a_message_and_its_file_are_one_line():
    t = NOW - timedelta(minutes=10)
    chrome(t, "file", [("PHONE", 2, "file")])
    chrome(t + timedelta(seconds=100), "typed", [("EMAIL", 1, "typed")])
    chrome(t + timedelta(seconds=100), "sent")
    chrome(t + timedelta(seconds=130), "sent")
    chrome(t + timedelta(seconds=131), "sent", site="claude.ai")
    d = everything(7)       # just after midnight, 10 minutes ago is yesterday
    assert [(r["tool"], r["fields"], r["small"]) for r in lines(d)] == [
        ("Claude in Chrome", 0, ""), ("ChatGPT in Chrome", 0, ""), ("ChatGPT in Chrome", 3, "1 you typed, 2 from a file, 1 file checked")]
    assert d["total"] == {"messages": 3, "fields": 3, "uploads": 1, "as_is": 0}


async def test_row_8_send_as_is_says_what_went():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(MaskingSession())), base_url="http://127.0.0.1:7788") as c:
        for body in ({"as_is": {"EMAIL": 1}}, {}, {"as_is": {"a@b.co": 1}}, {"as_is": {"EMAIL": "x"}}, {"as_is": ["EMAIL"]}):
            r = await c.post("/omna/record", auth=EXT, json={"kind": "sent_as_is", "site": "chatgpt.com", "finds": [], **body})
            assert r.status_code == 200
    d = everything()
    assert [r["as_is"] for r in lines(d)][-1] == ["1 email sent as it was, your choice"]
    assert "a@b.co" not in config.receipts_path().read_text()
    assert d["total"]["as_is"] == 5 and d["total"]["fields"] == 0 and all(r["status"] == "Sent as-is" for r in lines(d))


def test_row_9_a_pause_is_its_own_line():
    noon = NOW.replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=1)
    rec(noon, "m1")
    receipts.append({"door": "control", "note": "protection-paused", "ts": ts(noon + timedelta(minutes=5))})
    receipts.append({"door": "control", "note": "protection-resumed", "off_seconds": 900, "ts": ts(noon + timedelta(minutes=20))})
    rec(noon + timedelta(minutes=30), "m2")
    d = everything(7)
    assert [r.get("pause", "message") for r in lines(d)] == ["message", "Paused 12:05 to 12:20 PM.", "message"]
    assert d["total"]["messages"] == 2
    assert not any("pause" in r for r in lines(everything(7, only="fields")))


def test_a_busy_day_shows_25_at_a_time():
    noon = NOW.replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=1)
    for i in range(1000):
        rec(noon + timedelta(seconds=i * 3), f"m{i}", [("EMAIL", 1, "typed")] if i % 5 == 0 else [])
    key = f"h{noon.date().isoformat()}-12"
    d = receipts_page.snapshot(7, open_=f"d{noon.date().isoformat()},{key}")
    hour = d["groups"][0]["groups"][0]
    assert d["groups"][0]["label"] == "Yesterday" and hour["messages"] == 1000 and d["total"]["fields"] == 200
    assert len(hour["lines"]) == 25 and hour["left"] == 975 and hour["lines"][0]["time"] == "12:49 PM"
    more = receipts_page.snapshot(7, open_=f"d{noon.date().isoformat()},{key}:50")["groups"][0]["groups"][0]
    assert len(more["lines"]) == 50


def test_filters_and_search():
    t = NOW - timedelta(seconds=300)
    rec(t, "m1", [("EMAIL", 1, "typed")])
    rec(t, "m2", app="Codex", host="chatgpt.com", upstream="chatgpt.com", route="/backend-api/codex/responses")
    chrome(t, "picture")
    assert len(lines(everything(7))) == 3
    assert [r["fields"] for r in lines(everything(7, only="fields"))] == [1]
    assert [r["uploads"] for r in lines(everything(7, only="uploads"))] == [1]
    assert [r["tool"] for r in lines(everything(7, q="codex"))] == ["Codex"]
    assert [r["fields"] for r in lines(everything(7, q="Email"))] == [1] and lines(everything(7, q="nothing")) == []


def test_a_changed_receipt_shows(home):
    for i in range(3):
        rec(NOW, f"m{i}")
    assert receipts_page.snapshot(1)["chain"]["intact"]
    p = home / "receipts.jsonl"
    p.write_text(p.read_text().replace('"status":200', '"status":201', 1))
    receipts_page._state["home"] = None
    assert not receipts_page.snapshot(1)["chain"]["intact"]


async def test_the_page_needs_the_token_and_never_holds_a_value(monkeypatch):
    email = "dana.kowalski" + "@" + "brightloom-studio.com"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(MaskingSession())), base_url="http://127.0.0.1:7788") as c:
        rec(NOW, "m1", [("EMAIL", 1, "typed")], app="<img src=x onerror=alert(1)>", host="new-ai.example")
        ok = {"authorization": "Bearer " + config.dashboard_token(create=True)}
        assert (await c.get("/omna/receipts.json")).status_code == 401
        assert (await c.get("/omna/receipts.json", headers={"authorization": "Bearer no"})).status_code == 401
        first = await c.get("/omna/receipts")
        assert "Opening…" in first.text and "Fields masked" not in first.text
        page = await c.get("/omna/receipts", headers=ok)
        assert page.status_code == 200 and "Last 1 year" in page.text and "<!--" not in page.text.replace("<!doctype", "")
        assert "http://" not in page.text.replace("http://www.w3.org", "") and "https://" not in page.text and "innerHTML" not in page.text
        got = await c.get("/omna/receipts.json?days=1", headers=ok)
        assert got.json()["total"]["fields"] == 1 and email not in got.text and got.headers["cache-control"] == "no-store"
        for bad in ("days=-1", "days=abc", "days=²", "only=x", "open=" + "d" * 500, "open=d2026-99-99,h9-9", "have=%00"):
            assert (await c.get("/omna/receipts.json?" + bad, headers=ok)).status_code == 200, bad
        for page in ("dashboard", "mappings"):
            assert 'href="/omna/receipts"' in (await c.get("/omna/" + page, headers=ok)).text


def test_the_command_opens_the_page(monkeypatch):
    from omna_plugin.cli import main

    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {"ok": True})
    opened = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url) or True)
    assert main(["receipts"]) == 0 and "/omna/receipts#k=" + config.dashboard_token() in opened[0]


@pytest.mark.parametrize("kind,n,words", [("EMAIL", 1, "1 email"), ("EMAIL", 2, "2 emails"), ("ADDRESS", 2, "2 street addresses"),
                                          ("SSN", 1, "1 Social Security number"), ("API_KEY", 2, "2 API keys"), ("IBAN", 2, "2 bank accounts (IBAN)")])
def test_words(kind, n, words):
    assert receipts_page.count_words(kind, n) == words


def test_while_the_first_read_runs_the_period_is_there_already(monkeypatch):
    """A year of receipts takes seconds to check; Today does not wait for it."""
    monkeypatch.setattr(receipts_page, "_QUICK_SECONDS", 0)
    go = receipts_page.threading.Event()
    real = receipts.Follower.catch_up
    monkeypatch.setattr(receipts.Follower, "catch_up", lambda self, *a: (go.wait(5), real(self, *a))[1])
    rec(NOW, "m1", [("EMAIL", 2, "typed")])
    d = receipts_page.snapshot(1)
    assert d["total"]["fields"] == 2 and d["chain"]["intact"] is None
    assert receipts_page.snapshot(365) == {"wait": True}
    reader = receipts_page._state["reader"]
    go.set(), reader.join(5)
    full = receipts_page.snapshot(365)
    assert full["total"]["fields"] == 2 and full["chain"]["intact"] is True
    assert lines(full)[0]["id"] == lines(d)[0]["id"], "the message the person clicked stays the same one"


def agree(days=1):
    want, got = report.build(days)["plain"], receipts_page.snapshot(days)["total"]
    assert got == {"messages": want["messages_checked"], "fields": want["fields_masked"],
                   "uploads": want["uploads_protected"], "as_is": want["sent_as_is"]}
    return got


def test_a_file_sent_alone_in_chrome_is_a_message():
    # A week, not today: just after midnight, 40 minutes ago was yesterday.
    chrome(NOW - timedelta(minutes=40), "file", [("PHONE", 2, "file")])
    assert agree(7) == {"messages": 1, "fields": 2, "uploads": 1, "as_is": 0}
    chrome(NOW - timedelta(minutes=20), "picture")
    chrome(NOW - timedelta(minutes=2), "not_read", note="file-not-masked:zip")
    assert agree(7)["messages"] == 3 and len(lines(everything(7))) == 3


@pytest.mark.parametrize("hours", [14, -12])
def test_after_a_flight_today_is_todays_on_every_screen(hours):
    """A receipt keeps the clock of the place it was written in."""
    from datetime import timezone
    for back in (1, 8, 16, 23, 30):
        rec((NOW - timedelta(hours=back)).astimezone(timezone(timedelta(hours=hours))), f"m{back}", [("EMAIL", 1, "typed")])
    for days in (1, 7):
        agree(days)


def test_the_menu_bar_has_no_receipts_button():
    """Owner 2026-12-22: next to "Export Proof Report" it confused people. The page
    opens with `omna receipts` and from the dashboard and Mappings pages."""
    from pathlib import Path

    from omna_plugin import menubar

    panel = (Path(menubar.__file__).parent / "assets/menubar/panel.html").read_text()
    assert 'id="export"' in panel and 'id="receipts"' not in panel and 'send("receipts")' not in panel
