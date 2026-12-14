"""Rebuild 2026-12-07 (owner decisions 14, 19): idle = no work; the three counts.

- The service's status answer (/omna/health), asked every few seconds by the
  menu bar and Omna for Chrome, must not read the records file.
- Fields masked = DIFFERENT private details, each once; Uploads protected =
  files checked and masked; Sent as-is = could not read (or the person chose it).
"""
import json
import multiprocessing
import time

import httpx
import pytest

from omna_plugin import receipts, totals
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.proxy import create_app
from omna_plugin.system_door import OmnaAddon

EMAIL = "ines.okonkwo" + "@" + "harbourlane.co.uk"


@pytest.mark.anyio
async def test_the_status_answer_never_reads_the_records_file(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    for _ in range(3):
        receipts.append({"v": 1, "door": "api", "route": "/v1/messages", "finds": []})
    reads = []
    real = receipts._iter
    monkeypatch.setattr(receipts, "_iter", lambda p: reads.append(p) or real(p))
    app = create_app(MaskingSession(), anthropic_upstream="http://a.test", openai_upstream="http://o.test")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788") as c:
        for _ in range(5):
            r = await c.get("/omna/health")
            assert r.status_code == 200
    assert reads == [], f"/omna/health read the records file {len(reads)} times"


def _chat(addon, typed: str):
    import asyncio

    from mitmproxy import http
    from mitmproxy.test import tflow
    f = tflow.tflow()
    f.request.host, f.request.port, f.request.scheme = "chatgpt.com", 443, "https"
    f.request.headers["host"] = "chatgpt.com"
    f.request.path, f.request.method = "/backend-api/f/conversation", "POST"
    f.request.headers["content-type"] = "application/json"
    f.request.set_content(json.dumps({"action": "next", "messages": [{"content": {"parts": [typed]}}]}).encode())
    asyncio.run(addon.request(f))
    f.response = http.Response.make(200, b"{}", {"content-type": "application/json"})
    addon.responseheaders(f)
    addon.response(f)


def test_the_same_detail_resent_counts_once_and_files_and_unread_are_counted(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "Google Chrome"))
    _chat(addon, f"write to {EMAIL}")
    _chat(addon, f"write to {EMAIL}\nand again: {EMAIL}")     # a chat resends its history
    t = totals.read()
    assert t["fields_masked"] == 1 and t["uploads_protected"] == 0 and t["sent_as_is"] == 0
    # An uploaded text file with a different detail in it: one upload, one more detail.
    p = addon.pipeline
    _, st = p.mask_file(b"call 415-555-0188 about the lease\n", "text/plain")
    p.receipt(door="system", route="/upload", host="chatgpt.com", status=200, stats=st, nbytes=10, ms=1,
              stream=False, app="Google Chrome", note=None, session_id=None)
    # A picture Omna could not read, and a chat message it could not read.
    _, st2 = p.mask_file(b"%PDF-1.7 not really", "application/pdf")
    p.receipt(door="system", route="/upload", host="chatgpt.com", status=200, stats=st2, nbytes=10, ms=1,
              stream=False, app="Google Chrome", note="file-not-masked:pdf", session_id=None)
    t = totals.read()
    assert t["uploads_protected"] == 1, t
    assert t["fields_masked"] == 2, t
    assert t["sent_as_is"] == 1, t
    assert t["recent"] and t["recent"][0]["what"].startswith("Sent as-is")


def _add_total_in_child(home, barrier, fingerprint):
    import os
    os.environ["OMNA_HOME"] = str(home)
    from omna_plugin import totals as child_totals
    barrier.wait(timeout=10)
    child_totals.add({
        "door": "api",
        "ts": time.strftime("%Y-%m-%dT10:00:00%z"),
        "finds": [{"entity": "EMAIL", "n": 1, "fp": [fingerprint]}],
    })


def test_concurrent_processes_do_not_lose_daily_total_updates(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    totals._save(totals._empty(time.strftime("%Y-%m-%d")))
    barrier = multiprocessing.get_context("fork").Barrier(2)
    processes = [
        multiprocessing.get_context("fork").Process(
            target=_add_total_in_child,
            args=(tmp_path, barrier, fingerprint),
        )
        for fingerprint in ("1" * 16, "2" * 16)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(10)
    assert all(process.exitcode == 0 for process in processes)
    assert set(json.loads(totals.path().read_text())["fps"]) == {"1" * 16, "2" * 16}
    assert totals.read()["fields_masked"] == 2


def test_a_clean_file_counts_as_protected_and_reads_checked(tmp_path, monkeypatch):
    # Golden chart (owner 2026-12-14): a file checked before it went out counts,
    # even when nothing private was found. Recent must not claim it was masked.
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    totals.add({"product": "chrome", "door": "chrome", "kind": "file", "host": "claude.ai",
                "ts": time.strftime("%Y-%m-%dT10:00:00%z"), "finds": []})
    t = totals.read()
    assert t["uploads_protected"] == 1 and t["fields_masked"] == 0, t
    assert t["recent"][0]["what"] == "File checked", t["recent"]
