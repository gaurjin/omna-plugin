"""Owner decision 22 (2026-12-07): the new menu bar panel. The panel's data and
buttons, without the window (menubar_mac.py shows it)."""
import json

import pytest

from omna_plugin import config, menupanel, pause, receipts, totals


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setattr(menupanel, "_omna", lambda *a: None)      # never start/stop a real Omna
    monkeypatch.setattr(pause, "_claude_code", lambda step: None)
    monkeypatch.setattr(pause, "_mac_wide", lambda step: None)
    return tmp_path


def _state():
    return menupanel.state(running=True, login=lambda: False)


def test_the_three_counts_come_from_the_running_totals_never_the_records(monkeypatch):
    totals.add({"door": "system", "host": "chatgpt.com", "app": "Google Chrome", "masked": {"EMAIL": 1},
                "finds": [{"entity": "EMAIL", "n": 1, "fp": ["aaaaaaaaaaaaaaaa"]}], "files": 1})
    monkeypatch.setattr(receipts, "_iter", lambda p: (_ for _ in ()).throw(AssertionError("read the records")))
    s = _state()
    assert s["counts"] == [1, 1, 0]
    assert s["labels"] == ["Fields masked", "Uploads protected", "Sent as-is"]   # same words as Omna for Chrome (issue 9)
    assert s["recent"][0]["app"] == "Chrome"
    totals.add({"door": "api", "app": "claude", "masked": {"EMAIL": 1}, "finds": [{"entity": "EMAIL", "n": 1, "fp": ["bbbbbbbbbbbbbbbb"]}]})
    assert _state()["recent"][0]["app"] == "Claude Code"      # never "claude": that reads as the Claude app
    assert "Zero-knowledge" not in s["proof_line"]                               # flagged: not true


@pytest.mark.parametrize("kind,seconds", [("15m", 15 * 60), ("1h", 60 * 60)])
def test_pause_for_15_minutes_or_an_hour(kind, seconds):
    menupanel.pause_for(kind)
    st = pause.state()
    assert st["until"] - st["since"] == seconds
    s = _state()
    assert s["paused"] and not s["on"] and s["pause_kind"] == kind and 0 < s["pause_left"] <= seconds


def test_the_switch_off_pauses_15_minutes_until_resumed_lasts_and_on_resumes(monkeypatch):
    menupanel.toggle(False)
    assert _state()["pause_kind"] == "15m"                               # design screen 2
    menupanel.pause_for("forever")
    assert pause.masking_off(now=10 ** 11), "until resumed never ends by itself"
    assert _state()["pause_kind"] == "forever" and _state()["pause_left"] is None
    menupanel.toggle(True)
    assert pause.state() is None and _state()["on"]


def test_a_stop_note_never_counts_as_until_resumed():
    pause.begin("stop", seconds=None)
    assert not pause.masking_off()


def test_restore_on_reply_is_off_by_default_and_switches():
    assert _state()["settings"]["restore"] is False
    menupanel.set_restore(True)
    assert _state()["settings"]["restore"] is True


def test_file_uploads_is_a_working_switch_on_by_default():
    s = _state()["settings"]
    assert s["uploads"] is True and "uploads_locked" not in s    # issue 13 (owner 2026-12-08)


def test_never_hide_is_the_existing_allowlist():
    assert menupanel.add_never_hide("Acme Robotics") == (None, None)
    assert "Acme Robotics" in _state()["never_hide"]
    assert "Acme Robotics" in json.loads(config.ruleset_path().read_text())["allowlist"][-1].replace("\\", "")
    menupanel.remove_never_hide("Acme Robotics")
    assert "Acme Robotics" not in _state()["never_hide"]
    assert menupanel.add_never_hide("x")[0]


def test_export_writes_json_csv_and_a_page(home):
    for fmt, suffix in (("json", ".json"), ("csv", ".csv"), ("pdf", ".html")):
        p = menupanel.export("7d", fmt, out_dir=home)
        assert p.suffix == suffix and p.stat().st_size > 0


def test_clear_recent():
    totals.add({"door": "api", "masked": {"EMAIL": 1}, "finds": [{"entity": "EMAIL", "n": 1, "fp": ["b" * 16]}]})
    menupanel.clear_recent()
    assert _state()["recent"] == []


def test_the_panel_page_loads_nothing_from_the_internet():
    import re
    from pathlib import Path

    page = (Path(menupanel.__file__).parent / "assets" / "menubar" / "panel.html").read_text()
    assert "default-src 'none'" in page                                # its own rule blocks outside loads
    assert not re.search(r"""(?:src|href)\s*=\s*["']?(?:https?:)?//""", page)
    assert "@import" not in page and "fonts.g" not in page and "cdn." not in page
    for word in ("Zero-knowledge", "Secrets hidden"):                  # flagged design words (decision 22)
        assert word not in page


def test_the_page_is_shipped_in_the_package():
    import tomllib
    from pathlib import Path

    pyproject = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    assert pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == ["src/omna_plugin"]


def test_the_panel_never_stays_green_when_smart_masking_is_not_working():
    """Reviewer F03 (2026-12-12): the new panel showed a green dot and "Protected on this Mac"
    while names in sentences were NOT hidden (the old menu said so). Fast masking still works."""
    failed = {"smart": True, "smart_models": [], "smart_failed": {"compact": "Dns Failed"}, "doors": {"system": True}}
    s = menupanel.state(running=True, login=lambda: False, health=failed)
    assert s["status"][0] == "warn" and s["status"][1] == "Partly protected"
    assert any("Names and addresses written in sentences are not being hidden" in w for w in s["warnings"])
    fine = {"smart": True, "smart_models": ["compact"], "smart_failed": {}, "doors": {"system": True}}
    s = menupanel.state(running=True, login=lambda: False, health=fine)
    assert s["status"] == ["on", "Protected on this Mac"] and s["warnings"] == []
    off = {"smart": True, "smart_models": ["compact"], "doors": {"system": False}}
    assert any("Browsers and Mac apps are not covered" in w
               for w in menupanel.state(running=True, login=lambda: False, health=off)["warnings"])
    assert _state()["warnings"] == []                      # no health answer yet: nothing to warn about


def test_paused_or_off_shows_that_not_a_warning():
    failed = {"smart": True, "smart_models": [], "smart_failed": {"compact": "x"}}
    menupanel.pause_for("15m")
    assert menupanel.state(running=True, login=lambda: False, health=failed)["status"] == ["paused", "Protection paused"]
    assert menupanel.state(running=False, login=lambda: False, health=None)["status"][0] == "off"


def test_clear_also_restarts_the_three_numbers_so_the_empty_list_is_not_a_contradiction():
    """Reviewer F15 (2026-12-12): "Nothing hidden yet today" under a card that still said 5. Clear
    now starts the numbers again from 0 (owner 2026-12-09), so both say the same thing."""
    totals.add({"door": "api", "masked": {"EMAIL": 1}, "finds": [{"entity": "EMAIL", "n": 1, "fp": ["c" * 16]}]})
    assert _state()["counts"][0] == 1
    menupanel.clear_recent()
    s = _state()
    assert s["counts"] == [0, 0, 0] and s["recent"] == []
