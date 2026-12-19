"""The local dashboard (`omna dashboard`)."""
from datetime import timedelta
import time

import pytest

from omna_plugin import dashboard


@pytest.fixture(autouse=True)
def _fresh_snapshot():
    # The dashboard caches by receipts file stamp; each test starts clean.
    dashboard._cache.update(key=None, data=None)



def test_what_was_caught_counts_each_private_detail_once():
    # #19 (client test 2026-11-21: "it's literally 99.99% wrong"): a chat
    # resends its history every turn, and the dashboard added every mention
    # (PERSON ×87,098 on the owner's Mac). Same rule as the status screen and
    # the daily count (#14-15): each detail once, by its private fingerprint.
    from omna_plugin import receipts
    f = lambda fps: [{"entity": "EMAIL", "layer": "L1", "n": len(fps), "fp": fps}]   # noqa: E731
    for _ in range(3):
        receipts.append({"masked": {"EMAIL": 2}, "finds": f(["a1", "b2"]), "app": "claude"})
    d = dashboard.snapshot(days=7)
    assert d["by_kind_once"] == {"EMAIL": 2}
    html = dashboard.render(d)
    assert "each detail counted once" in html


def test_mixed_receipt_counts_the_same_on_dashboard_and_status():
    # Checker 2026-11-22 (#19): EMAIL with a fingerprint + PHONE ×3 without one
    # in the same receipt: the dashboard dropped the PHONE, status counted it.
    from omna_plugin import cli, receipts
    receipts.append({"masked": {"EMAIL": 1, "PHONE": 3}, "app": "claude",
                     "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": ["e1"]},
                               {"entity": "PHONE", "layer": "L1", "n": 3, "fp": []}]})
    receipts.append({"masked": {"EMAIL": 1}, "app": "claude",
                     "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": "e1"}]})   # a fingerprint stored as text
    d = dashboard.snapshot(days=7)
    assert d["by_kind_once"] == {"EMAIL": 1, "PHONE": 3}, d["by_kind_once"]
    assert cli._private_details_today(receipts.tail(0)) == 4


def test_how_certain_panel_counts_details_not_mentions():
    from omna_plugin import receipts
    for _ in range(5):
        receipts.append({"masked": {"PERSON": 1}, "by_layer": {"L3": 1}, "app": "claude",
                         "finds": [{"entity": "PERSON", "layer": "L3", "n": 1, "fp": ["p1"]}]})
    d = dashboard.snapshot(days=7)
    assert d["by_layer_once"] == {"L3": 1}, d.get("by_layer_once")


def test_by_app_names_the_coding_tool_when_no_desktop_app_is_named():
    """Reviewer F18 (2026-12-12): "By app: Nothing caught yet" next to six catches — a coding
    tool's messages come through the API door, which names no app."""
    from omna_plugin import receipts
    for _ in range(3):
        receipts.append({"door": "api", "route": "/v1/messages", "host": "api.anthropic.com", "upstream": "api.anthropic.com",
                         "status": 200, "masked": {"EMAIL": 1}, "pii": 1, "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": ["e1"]}]})
    html = dashboard.render(dashboard.snapshot(days=7))
    by_app = html.split("<h2>By app</h2>")[1].split("</div></div>")[0]
    assert "Nothing caught yet" not in by_app and "Claude Code" in by_app


def test_snapshot_reuses_cache_across_3s_poll_until_receipts_change(tmp_path, monkeypatch):
    from omna_plugin import receipts, report

    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    receipts.append({"masked": {"EMAIL": 1}, "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": ["a1"]}]})

    calls = []
    orig_build = report.build
    monkeypatch.setattr(report, "build", lambda **kw: (calls.append(kw), orig_build(**kw))[1])

    first = dashboard.snapshot(days=7)
    time.sleep(3.05)
    second = dashboard.snapshot(days=7, sent_as_is=4)
    assert len(calls) == 1
    assert first["sent_as_is"] == 0 and second["sent_as_is"] == 4

    receipts.append({"masked": {"EMAIL": 1}, "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": ["b2"]}]})
    third = dashboard.snapshot(days=7)
    assert len(calls) == 2
    assert third["requests"] == 2


def test_snapshot_cache_separates_homes_windows_and_dates(tmp_path, monkeypatch):
    from omna_plugin import receipts, report

    home_a = tmp_path / "a"
    home_b = tmp_path / "b"
    calls = []
    orig_build = report.build
    monkeypatch.setattr(report, "build", lambda **kw: (calls.append(kw), orig_build(**kw))[1])

    day = dashboard._today()
    monkeypatch.setattr(dashboard, "_today", lambda: day)

    monkeypatch.setenv("OMNA_HOME", str(home_a))
    receipts.append({"masked": {"EMAIL": 1}, "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": ["a1"]}]})
    assert dashboard.snapshot(days=7)["requests"] == 1

    # Different OMNA_HOME must not hit the previous home's cached snapshot.
    monkeypatch.setenv("OMNA_HOME", str(home_b))
    assert dashboard.snapshot(days=7)["requests"] == 0
    assert len(calls) == 2

    # Different day window or local calendar day triggers a rebuild.
    assert dashboard.snapshot(days=1)["period_days"] == 1
    assert len(calls) == 3

    day = day + timedelta(days=1)
    dashboard.snapshot(days=1)
    assert len(calls) == 4
