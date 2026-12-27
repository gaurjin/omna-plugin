"""Owner 2026-12-15, from the idea in #200: on the Mappings page a row can be
put on Never hide (everywhere), and the page lists every Never hide word with
"Hide again". One list, the same one the menu bar and `omna allow` use."""
from __future__ import annotations

import httpx
import pytest

from omna_plugin import config, mappings, ruleset
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app

MAIL = "pri" + "ya.ra" + "man@fake" + "corp.com"
TEXT = "write to " + MAIL + " today"


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    mappings.invalidate_cache()
    s = MaskingSession()
    assert MAIL not in s.mask_text(TEXT).masked
    mappings.invalidate_cache()
    return s


def _label(s):
    return mappings.snapshot(s)["rows"][0]["label"]


def test_never_hide_leaves_the_value_visible_everywhere_and_lists_it(session):
    ok, msg = mappings.never_hide(session, _label(session))
    assert ok and "visible" in msg
    assert session.mask_text(TEXT).masked == TEXT
    assert session.mask_known("run: mail " + MAIL).masked == "run: mail " + MAIL     # an agent's command too
    assert MaskingSession().mask_text(TEXT).masked == TEXT                           # and after a restart
    snap = mappings.snapshot(session)
    assert snap["never"] == [MAIL] and snap["rows"] == []                            # moved from the table to the list


def test_hide_again_really_hides_it_again(session):
    mappings.never_hide(session, _label(session))
    ok, msg = mappings.hide_again(session, MAIL)
    assert ok and "idden again" in msg
    assert MAIL not in session.mask_text(TEXT).masked
    assert mappings.snapshot(session)["never"] == []


def test_a_word_added_from_the_menu_bar_is_listed_and_can_be_hidden_again(session):
    assert ruleset.change(ruleset.NEVER_HIDE, "add", "Falcon") is None
    assert "Falcon" in mappings.snapshot(session)["never"]
    assert mappings.hide_again(session, "Falcon")[0]
    assert mappings.snapshot(session)["never"] == []


def test_it_never_says_done_when_nothing_changed(session):
    assert mappings.never_hide(session, "EMAIL_999") == (False, "That row is gone. Reload the page.")
    ok, msg = mappings.hide_again(session, "not-on-the-list")
    assert not ok and "not on" in msg
    label = _label(session)
    config.ruleset_path().write_text("{ broken")
    ok, msg = mappings.never_hide(session, label)
    assert not ok and "nothing changed" in msg
    with pytest.raises(ValueError):                 # a broken list file: Omna refuses to send, never sends unmasked
        session.mask_text(TEXT)
    assert [r["label"] for r in session.registry_rows()] == [label]                  # the row is still there


def test_the_page_itself_never_carries_a_never_hide_word(session):
    mappings.never_hide(session, _label(session))
    page = mappings.render(mappings.snapshot(session))
    assert MAIL not in page and 'id="never"' in page


@pytest.mark.anyio
async def test_both_buttons_need_the_dashboard_token(session):
    app = create_app(session)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
        for path, body in (("/omna/mappings/never-hide", {"label": _label(session)}),
                           ("/omna/mappings/hide-again", {"value": MAIL})):
            assert (await c.post(path, json=body)).status_code == 401
        auth = {"authorization": "Bearer " + config.dashboard_token()}
        r = await c.post("/omna/mappings/never-hide", headers=auth, json={"label": _label(session)})
        assert r.json()["ok"] is True
        r = await c.post("/omna/mappings/hide-again", headers=auth, json={"value": MAIL})
        assert r.json()["ok"] is True
        assert (await c.get("/omna/mappings.csv")).status_code == 401


WORD = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
EXCEL = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def test_word_and_excel_files_follow_the_same_list(tmp_path, monkeypatch):
    """Where the "only in one app" try leaked (owner 2026-12-15): inside files."""
    import test_office as t
    from omna_plugin.pipeline import Pipeline

    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    mappings.invalidate_cache()
    s = MaskingSession()
    p = Pipeline(s)
    mail = t.EMAIL.encode()

    def inside(data):
        return any(mail in body for body in t.parts(data).values())

    for make, mime in ((t.docx, WORD), (t.xlsx, EXCEL)):
        assert not inside(p.mask_file(make(), mime)[0])                    # hidden to start with
    mappings.invalidate_cache()
    label = next(r["label"] for r in s.registry_rows() if r["value"] == t.EMAIL)
    assert mappings.never_hide(s, label)[0]
    for make, mime in ((t.docx, WORD), (t.xlsx, EXCEL)):
        out = p.mask_file(make(), mime)[0]
        assert inside(out)                                                 # visible after Never hide
        assert not any(t.SSN.encode() in b for b in t.parts(out).values())  # everything else stays hidden
    assert mappings.hide_again(s, t.EMAIL)[0]
    for make, mime in ((t.docx, WORD), (t.xlsx, EXCEL)):
        assert not inside(p.mask_file(make(), mime)[0])                    # hidden again


def _falcon_row(session) -> str:
    session.mask_text("project Falcon ships")
    mappings.invalidate_cache()
    return next(r["label"] for r in session.registry_rows() if r["value"] == "Falcon")


def test_a_word_on_always_mask_moves_to_never_hide_and_the_page_says_so(session):
    session.mask_always("Falcon", "PROJECT")
    ok, msg = mappings.never_hide(session, _falcon_row(session))
    assert ok and msg.startswith('Moved "Falcon" from Always mask to Never hide. ')
    assert ruleset.lists() == {"never_hide": ["Falcon"], "always_mask": []}
    assert "Falcon" in session.mask_text("project Falcon ships again").masked


def test_a_failed_click_puts_the_word_back_on_always_mask(session):
    session.mask_always("Falcon", "PROJECT")
    label = _falcon_row(session)
    session.mask_always("see Falcon")                             # still hides it in "Please see Falcon today."
    before = config.ruleset_path().read_text()
    ok, msg = mappings.never_hide(session, label)
    assert not ok and "nothing changed" in msg
    assert config.ruleset_path().read_text() == before


def test_a_two_line_value_gets_a_plain_answer(session):
    session._token_to_value["[ADDRESS_9]"] = "1 Infinite Loop\nCupertino"
    ok, msg = mappings.never_hide(session, "ADDRESS_9")
    assert not ok and "more than one line" in msg and "Nothing changed" in msg


def test_a_list_file_the_masker_refuses_changes_nothing(session):
    import json
    label = _label(session)
    config.ruleset_path().write_text(json.dumps({"allowlist": [], "custom_rules": [{"label": "X", "pattern": "("}]}))
    ok, msg = mappings.never_hide(session, label)
    assert not ok and "nothing changed" in msg
    assert json.loads(config.ruleset_path().read_text())["allowlist"] == []


def test_hide_again_says_so_when_a_wider_hand_written_entry_still_covers_the_value(session):
    import json
    mappings.never_hide(session, _label(session))
    data = json.loads(config.ruleset_path().read_text())
    data["allowlist"].append(r".*@fake" + r"corp\.com")
    config.ruleset_path().write_text(json.dumps(data))
    ok, msg = mappings.hide_again(session, MAIL)
    assert not ok and "stays visible" in msg


def test_never_hide_is_not_refused_when_smart_masking_catches_part_of_the_bare_value(session, monkeypatch):
    """#219: smart masking can catch part of a value standing alone while the
    exact-spelling Never hide entry covers it in a real sentence. The check
    must judge the value the way it is really sent: inside a sentence."""
    real = session.mask_text

    def smart_like(text, *a, **kw):
        out = real(text, *a, **kw)
        if text == MAIL:                                     # the model's partial catch on a bare address
            out.masked = "[EMAIL_1]" + MAIL[MAIL.index("."):]
        return out
    monkeypatch.setattr(session, "mask_text", smart_like)
    ok, msg = mappings.never_hide(session, _label(session))
    assert ok, msg
    assert session.mask_text(TEXT).masked == TEXT
