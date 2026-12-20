"""#208: an open dashboard page must not re-read the whole log every 3 s, and
must never hold up the loop that masks.

Before: each poll of the page ran `report.build` on the proxy's own loop. It
read, decrypted and checked every record ever written, twice, and nothing
else could be served until it was done (about 5 s per poll on a
100,000-record log, every 3 s).

Now the page keeps a running tally and reads only the lines written since
its last poll, on a worker thread.
"""

from __future__ import annotations

import asyncio
import json
import random
import time
from datetime import datetime, timedelta

import httpx
import pytest

from omna_plugin import config, dashboard, receipts, report
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app

FMT = "%Y-%m-%dT%H:%M:%S%z"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    dashboard._cache.update(at=0.0, days=None, data=None)
    return tmp_path


@pytest.fixture
def page():
    """The dashboard page, asked for the way the browser does."""
    app = create_app(MaskingSession(), anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test")
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788")
    auth = {"authorization": f"Bearer {config.dashboard_token(create=True)}"}

    async def get(path: str = "/omna/dashboard"):
        r = await client.get(path, headers=auth)
        assert r.status_code == 200
        return r

    return get


@pytest.fixture
def lines_read(monkeypatch):
    """How many log lines were opened (the real reader, counted)."""
    n = [0]
    real = receipts._open_line

    def counting(line, key):
        n[0] += 1
        return real(line, key)

    monkeypatch.setattr(receipts, "_open_line", counting)
    return n


def _message(i: int = 0, **extra) -> dict:
    return {"door": "api", "route": "/v1/messages", "host": "api.anthropic.com", "upstream": "api.anthropic.com",
            "status": 200, "masked": {"EMAIL": 1}, "pii": 1, "ms": 300 + i, "mask_ms": 5,
            "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": [f"e{i}"]}], **extra}


# --- the bug -----------------------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_the_next_poll_reads_only_the_records_written_since(page, lines_read):
    for i in range(200):
        receipts.append(_message(i))
    await page()                                   # the page opens: the log is read once
    await asyncio.sleep(3.05)                      # the page asks again every 3 s
    lines_read[0] = 0
    await page()
    assert lines_read[0] == 0, "nothing was written, so nothing is read"
    receipts.append(_message(200))
    receipts.append(_message(201))
    lines_read[0] = 0                              # writing a record reads the log's last line itself
    r = await page()
    assert lines_read[0] == 2, "two records were written, so two lines are read"
    assert "202 receipts" in r.text


@pytest.mark.anyio
@pytest.mark.parametrize("path", ["/omna/dashboard", "/omna/dashboard.json"])
async def test_a_refresh_never_holds_up_the_loop_that_masks(page, monkeypatch, path):
    for i in range(100):
        receipts.append(_message(i))
    real = receipts._open_line

    def slow(line, key):                           # a big log: every line costs time to open
        time.sleep(0.002)
        return real(line, key)

    monkeypatch.setattr(receipts, "_open_line", slow)
    gaps, last = [], [time.monotonic()]

    async def tick():                              # stands in for a message being masked on the same loop
        while True:
            await asyncio.sleep(0.005)
            now = time.monotonic()
            gaps.append(now - last[0])
            last[0] = now

    ticker = asyncio.create_task(tick())
    await asyncio.sleep(0.02)
    await page(path)                               # at least 0.2 s of reading
    await asyncio.sleep(0.02)
    ticker.cancel()
    assert max(gaps) < 0.1, f"the loop served nothing else for {max(gaps):.2f} s"


def test_the_json_form_is_not_rebuilt_when_nothing_was_written(monkeypatch):
    receipts.append(_message())
    calls = []
    real = report.build
    monkeypatch.setattr(report, "build", lambda **kw: (calls.append(1), real(**kw))[1])
    dashboard.snapshot(days=7)
    dashboard._cache["at"] -= 3.0                  # 3 s later, as the page used to ask
    dashboard.snapshot(days=7)
    assert len(calls) == 1, "nothing was written in between"
    receipts.append(_message(1))
    assert dashboard.snapshot(days=7)["requests"] == 2 and len(calls) == 2


# --- the page shows the same numbers as before -------------------------------------------------------------


def _made_up_log(rng: random.Random, n: int, apps: bool, start: datetime) -> list[dict]:
    """Records of every kind the report knows, all invented, in time order."""
    out = []
    kinds = (("EMAIL", "L1"), ("PHONE", "L1"), ("PERSON", "L3"), ("AWS_KEY", "L2"), ("API_KEY", "L2"))
    t = start
    for i in range(n):
        t += timedelta(seconds=rng.randrange(1, 9000))
        ts = t.strftime(FMT if rng.random() > 0.03 else "%Y-%m-%dT%H:%M:%S")      # a few without an offset
        finds = []
        for kind, layer in rng.sample(kinds, rng.choice((0, 1, 1, 2, 3))):
            fps = [f"{rng.randrange(60):04x}" for _ in range(rng.choice((0, 1, 2, 3)))]
            finds.append({"entity": kind, "layer": layer, "risk": "x", "action": "tokenized",
                          "n": len(fps) or rng.randrange(1, 4), "fp": fps if rng.random() > 0.1 or not fps else fps[0]})
        pick = rng.random()
        if pick < 0.04:
            out.append({"ts": ts, "door": "control", "route": "pause", "host": "", "status": 0, "finds": [],
                        "note": rng.choice(report.CONTROL_NOTES), "off_seconds": 30})
        elif pick < 0.22:
            host = rng.choice(("claude.ai", "chatgpt.com", "gemini.google.com"))
            kind = rng.choice(("sent", "sent", "hide", "file", "picture", "not_read", "sent_as_is"))
            out.append({"ts": ts, "product": "chrome", "door": "chrome", "kind": kind, "host": host, "status": 0,
                        "finds": finds if kind in ("hide", "file") else [], **receipts.totals_of(finds if kind in ("hide", "file") else [])})
        elif pick < 0.27:
            out.append({"ts": ts, "door": "system", "host": "claude.ai", "status": 0, "note": "tls-refused",
                        "app": "Pinned App" if apps else None, "finds": []})
        elif pick < 0.33:                           # the older format: counts, no findings
            out.append({"ts": ts, "route": "/v1/messages", "upstream": "api.openai.com", "status": 200,
                        "masked": {"EMAIL": rng.randrange(1, 3), "AWS_KEY": 1}, "by_layer": {"L1": 1, "L2": 1}, "ms": rng.randrange(2000)})
        else:
            door = rng.choice(("api", "api", "system", "deep")) if apps else "api"
            host = rng.choice(("api.anthropic.com", "api.openai.com")) if door == "api" else rng.choice(("claude.ai", "chatgpt.com"))
            rec = {"ts": ts, "v": 1, "product": "curl", "door": door, "route": "/v1/messages", "host": host, "upstream": host,
                   "status": rng.choice((200, 200, 200, 200, 400, 429, 500)), "finds": finds, **receipts.totals_of(finds),
                   "validated": rng.choice((0, 0, 1)), "mask_ms": rng.randrange(1, 60), "ms": rng.randrange(100, 9000),
                   "bytes_in": rng.choice((0, 400, 9000)), "masking": rng.choice(("fast", "smart")), "session": f"s{rng.randrange(5)}",
                   "tokens": [f"{'SECRET_' if f['layer'] == 'L2' else ''}{f['entity']}_{j}" for j, f in enumerate(finds)] if rng.random() > 0.3 else []}
            if door != "api":
                rec["app"] = rng.choice(("Google Chrome", "Safari", "Claude", "ChatGPT"))
            if rng.random() < 0.05:
                rec["note"] = rng.choice(("unparseable", "mask-failed", "passthrough-not-a-prompt"))
            out.append(rec)
    return out


def _same_page_as_a_full_rebuild(where: str) -> None:
    old_way = dashboard.render({**report.build(days=7), "sent_as_is": 3})
    new_way = dashboard.render(dashboard.live(days=7, sent_as_is=3))
    assert new_way == old_way, f"the page differs from a full rebuild {where}"


@pytest.mark.parametrize("seed", range(6))
@pytest.mark.parametrize("apps", [True, False])
def test_the_page_is_the_same_as_one_built_from_the_whole_log(seed, apps):
    rng = random.Random(seed * 2 + apps)
    start = datetime.now().astimezone() - timedelta(days=9)        # the first records are older than the 7 days shown
    log = _made_up_log(rng, 260, apps, start)
    log = [r for r in log if datetime.strptime(r["ts"][:19], "%Y-%m-%dT%H:%M:%S") < datetime.now() - timedelta(minutes=1)]
    _same_page_as_a_full_rebuild("on an empty log")
    while log:
        batch = log[:rng.randrange(1, 60)]
        log = log[len(batch):]
        for rec in batch:
            receipts.append(rec)
        _same_page_as_a_full_rebuild(f"after {len(batch)} more records (seed {seed}, apps {apps})")


def test_the_page_starts_again_when_the_period_moves_on_at_midnight(monkeypatch):
    now = datetime.now().astimezone()
    for days_ago in (7, 6, 3, 0):
        receipts.append(_message(days_ago, ts=(now - timedelta(days=days_ago, minutes=5)).strftime(FMT)))
    _same_page_as_a_full_rebuild("today")
    real_dt = datetime

    class Tomorrow(real_dt):
        @classmethod
        def now(cls, tz=None):
            return real_dt.now(tz) + timedelta(days=1)

    monkeypatch.setattr(report, "datetime", Tomorrow)
    assert dashboard.live(days=7)["requests"] == report.build(days=7)["requests"] == 2
    _same_page_as_a_full_rebuild("a day later")


# --- the chain shown on the page -----------------------------------------------------------------------------


def test_a_damaged_new_line_shows_as_a_broken_chain(lines_read):
    for i in range(5):
        receipts.append(_message(i))
    assert dashboard.live(days=7)["chain"] == {"intact": True, "receipts": 5, "message": "chain intact"}
    with open(config.receipts_path(), "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": time.strftime(FMT), "prev": "f" * 64, "hash": "0" * 64, "status": 200}) + "\n")
    lines_read[0] = 0
    chain = dashboard.live(days=7)["chain"]
    ok, n, message = receipts.verify()
    assert lines_read[0] == 7, "the page read 1 new line; verify() read all 6"
    assert chain == {"intact": False, "receipts": n, "message": message} and not ok and n == 6
    _same_page_as_a_full_rebuild("with a bad link")


def test_a_log_that_was_replaced_is_read_again_from_the_top(lines_read):
    for i in range(5):
        receipts.append(_message(i))
    assert dashboard.live(days=7)["requests"] == 5
    config.receipts_path().unlink()
    receipts._HEAD.clear()
    assert dashboard.live(days=7)["requests"] == 0
    for i in range(3):
        receipts.append(_message(i))
    lines_read[0] = 0
    d = dashboard.live(days=7)
    assert d["requests"] == 3 and d["chain"]["receipts"] == 3 and lines_read[0] == 3
    _same_page_as_a_full_rebuild("after the log was replaced")


def test_a_log_rewritten_in_place_is_read_again_from_the_top():
    for i in range(6):
        receipts.append(_message(i))
    assert dashboard.live(days=7)["chain"]["receipts"] == 6
    path = config.receipts_path()
    kept = path.read_text(encoding="utf-8").splitlines(keepends=True)
    path.write_text("".join(kept[:2]) + " " * 4000 + "\n", encoding="utf-8")     # same file, other contents, longer
    d = dashboard.live(days=7)
    assert d["requests"] == 2 and d["chain"] == {"intact": True, "receipts": 2, "message": "chain intact"}


def test_a_line_still_being_written_is_read_on_the_next_poll():
    receipts.append(_message(0))
    assert dashboard.live(days=7)["requests"] == 1
    receipts.append(_message(1))
    path = config.receipts_path()
    whole = path.read_bytes()
    path.write_bytes(whole[:-40])                  # the writer has not finished the last line
    assert dashboard.live(days=7)["requests"] == 1
    with open(path, "ab") as f:
        f.write(whole[-40:])
    d = dashboard.live(days=7)
    assert d["requests"] == 2 and d["chain"]["intact"]


def test_the_whole_log_is_checked_again_every_15_minutes(lines_read):
    """A line changed in the middle of the log cannot be seen by reading only
    its end, and the page says whether the chain is intact."""
    for i in range(4):
        receipts.append(_message(i))
    assert dashboard.live(days=7)["chain"]["intact"]
    path = config.receipts_path()
    path.write_text(path.read_text(encoding="utf-8").replace('"ms":301', '"ms":999'), encoding="utf-8")
    dashboard._live["full_at"] -= dashboard._FULL_CHECK_SECONDS + 1
    lines_read[0] = 0
    chain = dashboard.live(days=7)["chain"]
    assert lines_read[0] == 4 and chain["intact"] is False and chain["receipts"] == 2
