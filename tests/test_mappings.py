"""Tests for the Mappings Review screen (#144): the registry/receipts join,
query (search/filter/sort/paginate), and disclosure-on-demand rules."""

from __future__ import annotations

import json as _json
import time

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from omna_plugin import config, mappings, receipts
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app
from omna_plugin.style import REALISTIC, TOKENS


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def _later(hours: int) -> str:
    """A receipt time `hours` after now, in the receipts' own format."""
    return time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime(time.time() + hours * 3600))


def test_snapshot_joins_times_sent_last_sent_providers_and_apps(home):
    s = MaskingSession()
    s.mask_text("email john.smith@acme.com", style=TOKENS)
    receipts.append({"tokens": ["EMAIL_1"], "upstream": "api.anthropic.com", "app": "Claude Code",
                      "ts": _later(1)})
    receipts.append({"tokens": ["EMAIL_1"], "upstream": "api.openai.com", "app": "aider",
                      "ts": _later(2)})
    mappings.invalidate_cache()
    rows = mappings.snapshot(s)["rows"]
    assert len(rows) == 1
    r = rows[0]
    assert r["label"] == "EMAIL_1"
    assert r["times_sent"] == 2
    assert r["last_sent"] == _later(2)
    assert r["providers"] == ["api.anthropic.com", "api.openai.com"]
    assert r["apps"] == ["Claude Code", "aider"]


def test_times_sent_skips_older_records_of_the_same_stand_in(home):
    """Open item 1: stand-ins number from 1 again after a restart, so an
    older EMAIL_1 record was a different value. A value sent once shows 1."""
    for day in range(1, 71):  # 70 old sessions, each with its own EMAIL_1
        receipts.append({"tokens": ["EMAIL_1"], "upstream": "api.anthropic.com",
                          "app": "Claude Code", "ts": f"2026-09-{day % 28 + 1:02d}T10:00:00+0000"})
    s = MaskingSession()
    s.mask_text("email john.smith@acme.com", style=TOKENS)
    ts = _later(1)
    receipts.append({"tokens": ["EMAIL_1"], "upstream": "api.openai.com", "app": "aider",
                      "ts": ts})
    mappings.invalidate_cache()
    r = mappings.snapshot(s)["rows"][0]
    assert r["times_sent"] == 1
    assert r["last_sent"] == ts
    assert r["providers"] == ["api.openai.com"]
    assert r["apps"] == ["aider"]


def test_times_sent_compares_times_across_utc_offsets(home):
    """A receipt in another UTC offset (winter time) is compared as a time,
    not as text."""
    s = MaskingSession()
    s.mask_text("email john.smith@acme.com", style=TOKENS)
    # An hour from now, written at UTC-05:00: earlier on the clock face,
    # still later in time.
    ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + 3600 - 5 * 3600)) + "-0500"
    receipts.append({"tokens": ["EMAIL_1"], "ts": ts})
    mappings.invalidate_cache()
    assert mappings.snapshot(s)["rows"][0]["times_sent"] == 1


def test_snapshot_row_with_no_receipts_yet_shows_zero_not_missing(home):
    s = MaskingSession()
    s.mask_text("email john.smith@acme.com", style=TOKENS)
    mappings.invalidate_cache()
    r = mappings.snapshot(s)["rows"][0]
    assert r["times_sent"] == 0
    assert r["last_sent"] is None
    assert r["providers"] == []
    assert r["apps"] == []


def test_reveal_is_off_by_default(home):
    s = MaskingSession()
    s.mask_text("email john.smith@acme.com", style=TOKENS)
    mappings.invalidate_cache()
    d = mappings.snapshot(s)
    assert d["rows"][0]["value"] is None


def test_reveal_one_label_discloses_only_that_row(home):
    s = MaskingSession()
    s.mask_text("email a@x.com", style=TOKENS)
    s.mask_text("email b@x.com", style=TOKENS)
    mappings.invalidate_cache()
    d = mappings.snapshot(s, reveal="EMAIL_1")
    by_label = {r["label"]: r for r in d["rows"]}
    assert by_label["EMAIL_1"]["value"] == "a@x.com"
    assert by_label["EMAIL_2"]["value"] is None


def test_reveal_all_needs_the_token_and_never_rides_on_the_page(home):
    # Security review 2026-11-11 removed "reveal all"; the owner asked for it
    # back on 2026-12-15 (tests/test_mappings_dec15.py). What stays: the page
    # itself never carries a real value, whatever it is asked.
    s = MaskingSession()
    s.mask_text("email " + "jane.roe" + "@acme-corp.com", style=TOKENS)
    mappings.invalidate_cache()
    assert "jane.roe" not in mappings.render(mappings.snapshot(s, reveal="all"))


def test_the_page_escapes_every_value_it_shows(home):
    # Finding 18: rows were built by pasting values into HTML as they were.
    page = mappings.render(mappings.snapshot(MaskingSession()))
    assert "const esc = " in page
    row = page[page.index("tr.innerHTML = `"):page.index("return tr;")]
    import re
    bare = [m for m in re.findall(r"\$\{([^}]*)\}", row) if not m.startswith("esc(") and "? 'yes' : 'no'" not in m]
    assert bare == [], f"not escaped: {bare}"


def test_the_token_is_never_put_in_an_address(home):
    page = mappings.render(mappings.snapshot(MaskingSession()))
    assert "?k=" not in page and "location.search" not in page and "authorization: 'Bearer '" in page


def test_filter_by_kind(home):
    s = MaskingSession()
    s.mask_text("email a@x.com and key AKIAIOSFODNN7EXAMPLE", style=TOKENS)
    mappings.invalidate_cache()
    d = mappings.snapshot(s, kind="EMAIL")
    assert all(r["kind"] == "EMAIL" for r in d["rows"])
    assert "EMAIL" in d["kinds"]


def test_search_by_label(home):
    s = MaskingSession()
    s.mask_text("email a@x.com", style=TOKENS)
    mappings.invalidate_cache()
    d = mappings.snapshot(s, q="email_1")
    assert len(d["rows"]) == 1


def test_pagination(home):
    s = MaskingSession()
    for i in range(5):
        s.mask_text(f"email person{i}@x.com", style=TOKENS)
    mappings.invalidate_cache()
    d = mappings.snapshot(s, per_page=2, page=1)
    assert len(d["rows"]) == 2 and d["total"] == 5
    d2 = mappings.snapshot(s, per_page=2, page=3)
    assert len(d2["rows"]) == 1


def test_render_page_never_embeds_a_real_value(home):
    s = MaskingSession()
    s.mask_text("email john.smith@acme.com", style=TOKENS)
    mappings.invalidate_cache()
    d = mappings.snapshot(s)
    page = mappings.render(d)
    assert "john.smith@acme.com" not in page
    for bad in ("http://", "https://", "cdn.", "<script src"):
        assert bad not in page


def test_render_page_explains_the_empty_state(home):
    s = MaskingSession()
    d = mappings.snapshot(s)
    page = mappings.render(d)
    assert "hasn" in page.lower() or "no" in page.lower()


def test_render_page_explains_secrets_are_never_shown_here(home):
    s = MaskingSession()
    d = mappings.snapshot(s)
    page = mappings.render(d)
    assert "secret" in page.lower()


def test_render_json_round_trips(home):
    s = MaskingSession()
    s.mask_text("email john.smith@acme.com", style=TOKENS)
    mappings.invalidate_cache()
    d = mappings.snapshot(s)
    parsed = _json.loads(mappings.render_json(d))
    assert parsed["total"] == 1


# ------------------------------------------------------------ routes (proxy)
class _Upstream:
    def __init__(self):
        self.app = Starlette(routes=[Route("/v1/messages", self._ok, methods=["POST"])])

    async def _ok(self, request: Request):
        return JSONResponse({"id": "m1", "content": []})


@pytest.fixture
def app_env(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    up = _Upstream()
    session = MaskingSession()
    up_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app))
    app = create_app(session, anthropic_upstream="http://anthropic.test",
                      openai_upstream="http://openai.test", client=up_client)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://omna.local")
    return session, client


@pytest.mark.anyio
async def test_mappings_page_and_json_require_the_dashboard_token(app_env):
    session, client = app_env
    session.mask_text("email secret.person@x.com", style=TOKENS)
    mappings.invalidate_cache()
    r = await client.get("/omna/mappings.json")
    assert r.status_code == 401
    r = await client.get("/omna/mappings", headers={"authorization": "Bearer wrong"})
    assert r.status_code == 401
    # A browser opening the address gets the first page: no row, no value, no token.
    r = await client.get("/omna/mappings")
    assert r.status_code == 200 and "EMAIL_1" not in r.text and "secret.person" not in r.text
    assert config.dashboard_token(create=True) not in r.text


@pytest.mark.anyio
async def test_mappings_page_and_json_open_with_the_dashboard_token(app_env):
    session, client = app_env
    session.mask_text("email john.smith@acme.com", style=TOKENS)
    k = config.dashboard_token(create=True)
    r = await client.get("/omna/mappings", headers={"authorization": f"Bearer {k}"})
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    j = await client.get("/omna/mappings.json", headers={"authorization": f"Bearer {k}"})
    assert j.status_code == 200
    body = j.json()
    assert body["total"] == 1 and body["rows"][0]["value"] is None


@pytest.mark.anyio
async def test_mappings_routes_send_no_store_cache_headers(app_env):
    session, client = app_env
    k = config.dashboard_token(create=True)
    for path in ("/omna/mappings", "/omna/mappings.json"):
        r = await client.get(path, headers={"authorization": f"Bearer {k}"})
        assert "no-store" in r.headers.get("cache-control", "")


@pytest.mark.anyio
async def test_mappings_delete_requires_token_and_removes_the_row(app_env):
    session, client = app_env
    session.mask_text("email john.smith@acme.com", style=TOKENS)
    r = await client.post("/omna/mappings/delete", json={"label": "EMAIL_1"})
    assert r.status_code == 401
    k = config.dashboard_token(create=True)
    r = await client.post("/omna/mappings/delete", headers={"authorization": f"Bearer {k}"}, json={"label": "EMAIL_1"})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert session.registry_rows() == []


@pytest.mark.anyio
async def test_mappings_clear_wipes_everything(app_env):
    session, client = app_env
    session.mask_text("email john.smith@acme.com", style=TOKENS)
    k = config.dashboard_token(create=True)
    r = await client.post("/omna/mappings/clear", headers={"authorization": f"Bearer {k}"})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert session.registry_rows() == []


def test_sort_by_times_sent_and_checksum_with_mixed_zero_and_false_rows(home):
    s = MaskingSession()
    s.mask_text("first@acme.com", style=TOKENS)
    s.mask_text("second@acme.com", style=TOKENS)
    s.mask_text("card 4111 1111 1111 1111", style=TOKENS)
    by_val = {r["value"]: r["label"] for r in s.registry_rows()}
    card_label = next(lbl for val, lbl in by_val.items() if "4111" in val)
    first_label = by_val["first@acme.com"]

    receipts.append({"tokens": [card_label], "ts": _later(1)})
    receipts.append({"tokens": [card_label], "ts": _later(2)})
    receipts.append({"tokens": [first_label], "ts": _later(1)})
    mappings.invalidate_cache()

    desc = mappings.snapshot(s, sort="times_sent", dir="desc")["rows"]
    asc = mappings.snapshot(s, sort="times_sent", dir="asc")["rows"]
    assert [r["times_sent"] for r in desc] == [2, 1, 0]
    assert [r["times_sent"] for r in asc] == [0, 1, 2]

    val_desc = mappings.snapshot(s, sort="validated", dir="desc")["rows"]
    val_asc = mappings.snapshot(s, sort="validated", dir="asc")["rows"]
    assert val_desc[0]["validated"] is True and val_desc[-1]["validated"] is False
    assert val_asc[0]["validated"] is False and val_asc[-1]["validated"] is True

    assert len(mappings.snapshot(s, sort="providers")["rows"]) == 3
    assert len(mappings.snapshot(s, sort="unknown_column")["rows"]) == 3


def test_usage_cache_skips_rereading_receipts_until_a_new_receipt_arrives(home, monkeypatch):
    s = MaskingSession()
    s.mask_text("email john.smith@acme.com", style=TOKENS)
    label = s.registry_rows()[0]["label"]
    receipts.append({"tokens": [label], "ts": _later(1)})
    mappings.invalidate_cache()

    calls = []
    orig_tail = receipts.tail
    monkeypatch.setattr(receipts, "tail", lambda *a, **kw: (calls.append(1), orig_tail(*a, **kw))[1])

    assert mappings.snapshot(s)["rows"][0]["times_sent"] == 1
    assert mappings.snapshot(s)["rows"][0]["times_sent"] == 1
    assert len(calls) == 1

    receipts.append({"tokens": [label], "ts": _later(2)})
    assert mappings.snapshot(s)["rows"][0]["times_sent"] == 2
    assert len(calls) == 2

    monkeypatch.setenv("OMNA_HOME", str(home / "other"))
    assert mappings.snapshot(s)["rows"][0]["times_sent"] == 0
    assert len(calls) == 3


@pytest.mark.anyio
async def test_mappings_delete_immediately_removes_row_from_json(app_env):
    session, client = app_env
    session.mask_text("first@acme.com and second@acme.com", style=TOKENS)
    k = config.dashboard_token(create=True)
    auth = {"authorization": f"Bearer {k}"}

    before = (await client.get("/omna/mappings.json", headers=auth)).json()
    assert before["total"] == 2
    victim = before["rows"][0]["label"]

    deleted = await client.post("/omna/mappings/delete", headers=auth, json={"label": victim})
    assert deleted.status_code == 200 and deleted.json()["ok"] is True

    after = (await client.get("/omna/mappings.json", headers=auth)).json()
    assert after["total"] == 1
    assert all(r["label"] != victim for r in after["rows"])


@pytest.mark.anyio
async def test_mappings_json_handles_invalid_page_and_per_page(app_env):
    session, client = app_env
    session.mask_text("email john.smith@acme.com", style=TOKENS)
    k = config.dashboard_token(create=True)
    auth = {"authorization": f"Bearer {k}"}

    r = await client.get("/omna/mappings.json?page=abc&per_page=xyz", headers=auth)
    assert r.status_code == 200
    assert r.json()["page"] == 1 and r.json()["per_page"] == 50

    r2 = await client.get("/omna/mappings.json?page=99999999999999999999&per_page=0", headers=auth)
    assert r2.status_code == 200
    assert r2.json()["page"] == 1 and r2.json()["per_page"] == 1


@pytest.mark.anyio
@pytest.mark.parametrize("path", ["/omna/mappings", "/omna/mappings.json", "/omna/mappings.csv"])
async def test_mappings_routes_do_not_block_masking_on_the_event_loop(app_env, monkeypatch, path):
    import asyncio
    import threading

    session, client = app_env
    mappings.invalidate_cache()
    k = config.dashboard_token(create=True)
    started = threading.Event()
    release = threading.Event()
    orig_tail = receipts.tail

    def slow_tail(*args, **kwargs):
        started.set()
        assert release.wait(timeout=5)
        return orig_tail(*args, **kwargs)

    monkeypatch.setattr(receipts, "tail", slow_tail)

    req_task = asyncio.create_task(client.get(path, headers={"authorization": f"Bearer {k}"}))
    for _ in range(100):
        if started.is_set():
            break
        await asyncio.sleep(0.01)
    assert started.is_set() and not req_task.done()

    try:
        r = await asyncio.wait_for(
            client.post(
                "/v1/messages",
                json={"model": "m", "messages": [{"role": "user", "content": "Email blocked.test@acme.com"}]},
                headers={"host": "127.0.0.1:7788", "anthropic-version": "2023-06-01"},
            ),
            timeout=2.0,
        )
        assert r.status_code == 200
        assert any(row["value"] == "blocked.test@acme.com" for row in session.registry_rows())
    finally:
        release.set()

    resp = await asyncio.wait_for(req_task, timeout=2.0)
    assert resp.status_code == 200


@pytest.mark.anyio
async def test_deleting_while_the_page_reads_receipts_does_not_hold_up_masking(app_env, monkeypatch):
    import asyncio
    import threading
    import time

    session, client = app_env
    session.mask_text("email asha@example.com", style=TOKENS)
    label = session.registry_rows()[0]["label"]
    mappings.invalidate_cache()
    auth = {"authorization": f"Bearer {config.dashboard_token(create=True)}"}
    started, release = threading.Event(), threading.Event()
    orig_tail = receipts.tail

    def slow_tail(*args, **kwargs):
        started.set()
        release.wait(timeout=3)
        return orig_tail(*args, **kwargs)

    monkeypatch.setattr(receipts, "tail", slow_tail)
    page = asyncio.create_task(client.get("/omna/mappings.json", headers=auth))
    try:
        while not started.is_set():
            await asyncio.sleep(0.01)
        t = time.monotonic()
        r = await client.post("/omna/mappings/delete", headers=auth, json={"label": label})
        assert r.json()["ok"] is True
        assert time.monotonic() - t < 1.0
    finally:
        release.set()
    assert (await page).status_code == 200


@pytest.mark.anyio
async def test_mappings_delete_ignores_non_object_json_body(app_env):
    session, client = app_env
    session.mask_text("email john.smith@acme.com", style=TOKENS)
    k = config.dashboard_token(create=True)
    auth = {"authorization": f"Bearer {k}"}
    for payload in ([1, 2], "EMAIL_1", True, 123):
        r = await client.post("/omna/mappings/delete", headers=auth, json=payload)
        assert r.status_code == 200 and r.json() == {"ok": False}
    assert len(session.registry_rows()) == 1
def test_sort_by_value_does_not_leak_order_until_reveal_all(home):
    s = MaskingSession()
    s.mask_text("middle@example.com", style=TOKENS)
    s.mask_text("zeta@example.com", style=TOKENS)
    s.mask_text("alpha@example.com", style=TOKENS)
    mappings.invalidate_cache()

    for direction in ("asc", "desc"):
        created_order = [r["label"] for r in mappings.snapshot(s, sort="created", dir=direction)["rows"]]
        hidden_value_order = [r["label"] for r in mappings.snapshot(s, sort="value", dir=direction)["rows"]]
        single_reveal_order = [
            r["label"] for r in mappings.snapshot(s, sort="value", dir=direction, reveal="EMAIL_1")["rows"]
        ]
        assert hidden_value_order == created_order
        assert single_reveal_order == created_order

    asc_revealed = [r["value"] for r in mappings.snapshot(s, sort="value", dir="asc", reveal="all")["rows"]]
    desc_revealed = [r["value"] for r in mappings.snapshot(s, sort="value", dir="desc", reveal="all")["rows"]]
    assert asc_revealed == ["alpha@example.com", "middle@example.com", "zeta@example.com"]
    assert desc_revealed == ["zeta@example.com", "middle@example.com", "alpha@example.com"]
