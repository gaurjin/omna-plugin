"""The same word is never on both "Never hide" and "Always mask" (open item 72, GitHub #97).

The latest choice wins: Omna moves the word and says so. A word a hand-edited file has on
both lists stays hidden. Parts of a name work as before. All values are made up.
"""

from __future__ import annotations

import json

import httpx
import pytest

from omna_plugin import cli, config, menubar, menupanel, ruleset
from omna_plugin.engine import DEFAULT_ALLOWLIST, MaskingSession

TO_ALWAYS = 'Moved "Stone Lantern" from Never hide to Always mask.'
TO_NEVER = 'Moved "Stone Lantern" from Always mask to Never hide.'


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def _file() -> dict:
    return json.loads(config.ruleset_path().read_text())


def _hides(text: str) -> str:
    return MaskingSession().mask_text(text).masked


def _by_hand(allowlist: list, custom_rules: list) -> None:
    config.ensure_home()
    config.ruleset_path().write_text(json.dumps({"allowlist": [*DEFAULT_ALLOWLIST, *allowlist],
                                                 "custom_rules": custom_rules, "mask_off": ["PHONE"]}))


def _status(monkeypatch, capsys, *more) -> str:
    monkeypatch.setattr(cli, "_health", lambda port, **kw: None)
    capsys.readouterr()
    cli.main(["status", *more])
    return " ".join(capsys.readouterr().out.split())


# ------------------------------------------------------------------ the latest choice wins

@pytest.mark.parametrize("typed", ["Stone Lantern", "stone lantern", "STONE LANTERN"])
def test_always_mask_takes_the_word_off_never_hide_and_says_so(capsys, typed):
    assert cli.main(["allow", "Stone Lantern"]) == 0
    assert "Stone Lantern" in _hides("we met Stone Lantern today")
    capsys.readouterr()
    assert cli.main(["mask-always", typed]) == 0
    assert TO_ALWAYS.replace("Stone Lantern", typed) in " ".join(capsys.readouterr().out.split())
    assert ruleset.lists() == {"never_hide": [], "always_mask": [typed]}
    assert "tone Lantern" not in _hides("we met Stone Lantern today")


@pytest.mark.parametrize("typed", ["Stone Lantern", "stone lantern"])
def test_never_hide_takes_the_word_off_always_mask_and_says_so(capsys, typed):
    assert cli.main(["mask-always", "Stone Lantern", "--label", "PROJECT"]) == 0
    capsys.readouterr()
    assert cli.main(["allow", typed]) == 0
    assert TO_NEVER.replace("Stone Lantern", typed) in " ".join(capsys.readouterr().out.split())
    assert ruleset.lists() == {"never_hide": [typed], "always_mask": []}
    assert typed in _hides(f"we met {typed} today")


def test_a_word_on_one_list_only_is_never_called_moved(capsys):
    cli.main(["allow", "Quill Harbor"])
    cli.main(["mask-always", "Stone Lantern"])
    assert "Moved" not in capsys.readouterr().out


def test_the_menu_bar_moves_it_too_and_says_so():
    assert menupanel.add_never_hide("Stone Lantern") == (None, None)
    assert menupanel.add_always_mask("stone lantern") == (None, TO_ALWAYS.replace("Stone Lantern", "stone lantern"))
    assert menupanel.add_never_hide("Stone Lantern") == (None, TO_NEVER)
    assert ruleset.lists() == {"never_hide": ["Stone Lantern"], "always_mask": []}


@pytest.mark.anyio
async def test_chrome_moves_it_too_and_is_told(monkeypatch):
    from omna_plugin.proxy import create_app
    from tests.ext_helpers import EXT
    app = create_app(MaskingSession())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788") as c:
        MaskingSession().allow("Stone Lantern")
        r = await c.post("/omna/lists", auth=EXT, json={"list": "always_mask", "op": "add", "value": "Stone Lantern"})
    j = r.json()
    assert j["ok"] and j["moved"] == TO_ALWAYS
    assert j["lists"] == {"never_hide": [], "always_mask": ["Stone Lantern"]}


def test_the_built_in_entries_are_not_the_persons():
    MaskingSession().mask_always("localhost")
    assert _file()["allowlist"] == DEFAULT_ALLOWLIST


# ------------------------------------------------------------------ parts of a name: as before

def test_parts_of_a_name_work_as_before():
    s = MaskingSession()
    s.mask_always("Quill Harbor")
    s.allow("Quill")
    s.allow("Stone Lantern")
    s.mask_always("Lantern")
    assert ruleset.lists() == {"never_hide": ["Quill", "Stone Lantern"], "always_mask": ["Quill Harbor", "Lantern"]}
    out = _hides("Quill Harbor. Then Quill. Then Stone Lantern.")
    assert "Harbor" not in out and "Then Quill" in out and "Lantern" not in out and "Stone" in out


# ------------------------------------------------------------------ already on both: stays hidden, told once

BOTH = [["Stone\\ Lantern"], ["(?i)stone lantern"], ["STONE LANTERN"]]


@pytest.mark.parametrize("never", BOTH)
def test_a_hand_edited_file_with_the_word_on_both_keeps_it_hidden(never):
    _by_hand([*never, "Quill"], [{"label": "CLIENT", "pattern": "(?i)\\bStone\\ Lantern\\b"}])
    assert "tone Lantern" not in _hides("we met Stone Lantern today")
    assert _file() == {"allowlist": [*DEFAULT_ALLOWLIST, "Quill"], "mask_off": ["PHONE"],
                       "custom_rules": [{"label": "CLIENT", "pattern": "(?i)\\bStone\\ Lantern\\b"}]}


def test_the_running_omna_notices_a_file_edited_later():
    s = MaskingSession()
    assert "Stone Lantern" in s.mask_text("we met Stone Lantern today").masked
    _by_hand(["Stone Lantern"], [{"label": "CLIENT", "pattern": "Stone Lantern"}])
    assert "Stone Lantern" not in s.mask_text("we met Stone Lantern today").masked


def test_two_different_hand_written_patterns_are_not_the_same_word():
    _by_hand(["\\D+x"], [{"label": "CODE", "pattern": "\\d+x"}])
    ruleset.lists()
    assert "\\D+x" in _file()["allowlist"]


def test_the_person_is_told_once_in_status(monkeypatch, capsys):
    _by_hand(["Stone Lantern"], [{"label": "CLIENT", "pattern": "Stone Lantern"}])
    MaskingSession().mask_text("hello")             # another program loads the file first
    said = 'Omna took "Stone Lantern" off Never hide: it is also on Always mask, so it stays hidden.'
    assert said in _status(monkeypatch, capsys)
    assert "off Never hide" not in _status(monkeypatch, capsys)


def test_the_person_is_told_once_in_status_details(monkeypatch, capsys):
    _by_hand(["Stone Lantern"], [{"label": "CLIENT", "pattern": "Stone Lantern"}])
    assert "off Never hide" in _status(monkeypatch, capsys, "--details")
    assert "off Never hide" not in _status(monkeypatch, capsys, "--details")


def test_the_person_is_told_once_in_the_menu():
    _by_hand(["Stone Lantern"], [{"label": "CLIENT", "pattern": "Stone Lantern"}])
    st = menupanel.state(True, login=lambda: False)
    assert any('"Stone Lantern" off Never hide' in w for w in st["notes"]) and st["never_hide"] == []
    assert any("off Never hide" in t for t, _ in menubar.menu_view(None)["panel"])
    assert menupanel.state(True, login=lambda: False)["notes"]      # still there while the panel is open
    ruleset.told()                                                  # the panel was closed
    assert menupanel.state(True, login=lambda: False)["notes"] == []


# ------------------------------------------------------------------ nothing is ever lost

def test_a_failed_write_changes_neither_list(monkeypatch):
    MaskingSession().allow("Stone Lantern")
    before = config.ruleset_path().read_text()

    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(ruleset.os, "replace", full)
    err, moved = menupanel.add_always_mask("Stone Lantern")
    assert "nothing changed" in err and moved is None
    assert config.ruleset_path().read_text() == before


def test_a_file_that_cannot_be_saved_never_stops_a_message(monkeypatch):
    _by_hand(["Stone Lantern"], [{"label": "CLIENT", "pattern": "Stone Lantern"}])
    s = MaskingSession()

    def full(*a):
        raise OSError(28, "No space left on device")
    real = ruleset.os.replace
    monkeypatch.setattr(ruleset.os, "replace", full)
    assert ruleset.in_use() == config.ruleset_path()
    monkeypatch.setattr(ruleset.os, "replace", real)
    assert "Stone Lantern" not in s.mask_text("we met Stone Lantern today").masked      # tried again


def test_many_programs_adding_at_once_lose_nothing(home):
    import subprocess
    import sys
    code = ("import sys\nfrom omna_plugin import ruleset\n"
            "for i in range(20):\n    ruleset.change('always_mask', 'add', f'word {sys.argv[1]} {i}')\n")
    ps = [subprocess.Popen([sys.executable, "-c", code, str(n)]) for n in range(4)]
    assert [p.wait() for p in ps] == [0] * 4
    assert len(ruleset.lists()["always_mask"]) == 80
