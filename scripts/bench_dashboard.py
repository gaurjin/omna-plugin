"""What an open dashboard costs on a big log (#208), without the real install.

Writes a made-up log (100,000 records by default, spread over the last 7
days) into a throwaway folder, then opens the dashboard page through the real
app and lets it poll, the way the page does every 3 s. Between polls a few
new records are written, like a chat in use (each poll also finds the record
of the one message masked during the poll before). Last, it asks once for the
JSON form, which is the whole report. It prints:

  * how long each refresh took and how many log lines it read;
  * how long a message waited for its masked answer when it arrived during
    that refresh;
  * the longest time the proxy's loop could serve nothing else.

Never touches the real Omna: HOME and OMNA_HOME point at a throwaway folder,
nothing listens on a port, and the "AI provider" is a fake one in this process.

    .venv/bin/python scripts/bench_dashboard.py
    .venv/bin/python scripts/bench_dashboard.py --records 10000 --polls 5

To time another checkout with this same script: OMNA_SRC=/path/to/src.
"""

from __future__ import annotations

import argparse
import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

_SANDBOX = Path(tempfile.mkdtemp(prefix="omna-bench-"))
(_SANDBOX / ".omna").mkdir()
atexit.register(shutil.rmtree, _SANDBOX, True)
os.environ.update(HOME=str(_SANDBOX), OMNA_HOME=str(_SANDBOX / ".omna"), OMNA_REGISTRY_ENCRYPTION="off",
                  OMNA_NO_TELEMETRY="1", OMNA_NO_NOTIFY="1")
sys.path.insert(0, os.environ.get("OMNA_SRC") or str(Path(__file__).resolve().parent.parent / "src"))

import asyncio  # noqa: E402
import json  # noqa: E402
import random  # noqa: E402
import time  # noqa: E402

import httpx  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

from omna_plugin import config, receipts  # noqa: E402
from omna_plugin.engine import MaskingSession  # noqa: E402
from omna_plugin.proxy import create_app  # noqa: E402

KINDS = (("EMAIL", "L1", "direct_identifier"), ("PHONE", "L1", "direct_identifier"), ("PERSON", "L3", "direct_identifier"),
         ("AWS_KEY", "L2", "secret"), ("API_KEY", "L2", "secret"), ("GOV_ID", "L1", "direct_identifier"))
HOSTS = ("api.anthropic.com", "api.openai.com", "claude.ai", "chatgpt.com", "gemini.google.com")
APPS = (None, None, None, "Google Chrome", "Claude", "ChatGPT")


def made_up_record(rng: random.Random, ts: str) -> dict:
    """One record in the shape pipeline.receipt writes. Every value is invented;
    a record holds counts and keyed fingerprints only, never a real value."""
    finds = []
    for kind, layer, risk in rng.sample(KINDS, rng.choice((0, 0, 1, 1, 2, 3))):
        fps = sorted({f"{rng.randrange(4000):016x}" for _ in range(rng.choice((1, 1, 2, 4)))})
        finds.append({"entity": kind, "layer": layer, "risk": risk, "action": "tokenized", "n": len(fps), "fp": fps})
    host = rng.choice(HOSTS)
    door = "api" if host.startswith("api.") else "system"
    rec = {"v": receipts.FORMAT, "ts": ts, "product": "curl", "engine": "bench", "door": door,
           "route": "/v1/messages" if door == "api" else "/backend-api/conversation", "host": host, "upstream": host,
           "status": rng.choice((200,) * 30 + (429, 500)), "stream": True, "finds": finds, **receipts.totals_of(finds),
           "validated": 0, "mask_ms": rng.randrange(2, 40), "tokens": [f"{f['entity']}_{i + 1}" for i, f in enumerate(finds)],
           "bytes_in": rng.randrange(200, 90000), "ms": rng.randrange(300, 9000),
           "app": rng.choice(APPS) if door == "system" else None, "style": "tokens", "ruleset": "bench-ruleset",
           "masking": "fast", "session": f"s{rng.randrange(400)}"}
    return rec


def write_log(n: int, seed: int = 7) -> float:
    """Write ``n`` chained records straight into the log (the real append takes
    a file lock and updates the menu bar's totals per record: far too slow for
    100,000). Returns the file's size in MB."""
    rng = random.Random(seed)
    now = time.time()
    span = 7 * 24 * 3600 - 3600
    prev = receipts.GENESIS
    config.ensure_home()
    with open(config.receipts_path(), "w", encoding="utf-8") as f:
        for i in range(n):
            at = now - span + span * i / max(1, n)
            rec = made_up_record(rng, time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(at)))
            rec["prev"] = prev
            rec["hash"] = prev = receipts._hash(prev, rec)
            f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
    return os.path.getsize(config.receipts_path()) / 1e6


async def run(n: int, polls: int, new_per_poll: int, interval: float) -> dict:
    mb = write_log(n)

    async def fake_ai(request):
        return JSONResponse({"id": "msg_bench", "type": "message", "role": "assistant", "model": "m",
                             "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
                             "usage": {"input_tokens": 1, "output_tokens": 1}})

    upstream = Starlette(routes=[Route("/{path:path}", fake_ai, methods=["POST"])])
    app = create_app(MaskingSession(), anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test",
                     client=httpx.AsyncClient(transport=httpx.ASGITransport(app=upstream)))
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788", timeout=600)
    auth = {"authorization": f"Bearer {config.dashboard_token(create=True)}"}

    # How many log lines each refresh opens (the real reader, counted).
    opened = [0]
    real_open = receipts._open_line

    def counting_open(line, key):
        opened[0] += 1
        return real_open(line, key)

    receipts._open_line = counting_open

    gaps, last = [], [time.monotonic()]

    async def tick():                    # stands in for anything else the proxy's loop has to serve
        while True:
            await asyncio.sleep(0.005)
            t = time.monotonic()
            gaps.append(t - last[0])
            last[0] = t

    async def masked_message(arrived: float | None = None) -> float:
        """Seconds from the moment a message arrives until its masked answer is back."""
        t0 = time.monotonic() if arrived is None else arrived
        r = await client.post("/v1/messages", headers={"anthropic-version": "2023-06-01"},
                              json={"model": "m", "messages": [{"role": "user", "content": "mail made.up@example.com"}]})
        assert r.status_code == 200, r.status_code
        return time.monotonic() - t0

    async def refresh(path: str = "/omna/dashboard") -> tuple[float, int]:
        opened[0] = 0
        t0 = time.monotonic()
        r = await client.get(path, headers=auth)
        assert r.status_code == 200, r.status_code
        return time.monotonic() - t0, opened[0]

    async def refresh_while_a_message_arrives(path: str = "/omna/dashboard") -> tuple[float, int, float]:
        poll = asyncio.create_task(refresh(path))
        arrived = time.monotonic() + 0.01                       # a message arrives just after the poll
        await asyncio.sleep(0.01)
        wait = await masked_message(arrived)
        return (*await poll, wait)

    quiet = [await masked_message() for _ in range(5)]          # masking alone, page closed
    last[0] = time.monotonic()
    ticker = asyncio.create_task(tick())
    await asyncio.sleep(0.05)
    first = await refresh_while_a_message_arrives()             # the page opens
    rng, rows = random.Random(11), []
    def write_new() -> None:                                    # a chat in use writes records between polls
        for _ in range(new_per_poll):
            receipts.append(made_up_record(rng, time.strftime("%Y-%m-%dT%H:%M:%S%z")))

    for _ in range(polls):
        await asyncio.sleep(interval)                           # the page asks again every 3 s
        await asyncio.to_thread(write_new)                      # off the loop: these writes are not what is timed
        rows.append(await refresh_while_a_message_arrives())
    await asyncio.sleep(interval)
    idle = await refresh_while_a_message_arrives()              # a poll with nothing new written
    page_gap = max(gaps)
    gaps.clear()
    whole = await refresh_while_a_message_arrives("/omna/dashboard.json")   # the whole report, asked for once
    ticker.cancel()
    return {"records": n, "mb": mb, "first": first, "rows": rows, "idle": idle, "quiet": sorted(quiet)[len(quiet) // 2],
            "gap": page_gap, "whole": whole, "whole_gap": max(gaps)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--records", type=int, default=100_000)
    ap.add_argument("--polls", type=int, default=5)
    ap.add_argument("--new-per-poll", type=int, default=20)
    ap.add_argument("--interval", type=float, default=3.0, help="seconds between polls (the page uses 3)")
    a = ap.parse_args()
    r = asyncio.run(run(a.records, a.polls, a.new_per_poll, a.interval))
    print(f"log: {r['records']:,} made-up records, {r['mb']:.0f} MB")
    print(f"one message masked with the page closed: {r['quiet'] * 1000:.1f} ms")
    print("---")
    print("                           refresh    log lines read   a message arriving then waited")

    def line(name: str, row: tuple[float, int, float]) -> None:
        print(f"{name:<25}{row[0]:8.3f} s {row[1]:>15,} {row[2] * 1000:>20,.1f} ms")

    line("page opened", r["first"])
    for i, row in enumerate(r["rows"], 1):
        line(f"poll {i} ({a.new_per_poll} new records)", row)
    line("poll with nothing new", r["idle"])
    print(f"longest the proxy's loop served nothing else: {r['gap'] * 1000:,.1f} ms")
    print("---")
    line("dashboard.json, once", r["whole"])
    print(f"longest the proxy's loop served nothing else: {r['whole_gap'] * 1000:,.1f} ms")


if __name__ == "__main__":
    main()
