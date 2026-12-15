"""Never hide for one app only, from the Mappings screen (#197).

A false alarm can be fixed where it is seen: a value is left visible
everywhere, as before, or only in what one app sends. App entries live under
``never_hide_in_apps`` because the engine refuses the whole rules file when an
allowlist entry is not a string; for a request from that app the engine reads
a copy with the app's entries added, so the engine's own rules (a broad
pattern switches nothing off, a pattern never spares a secret) hold for them
too. All values are fake.
"""

from __future__ import annotations

import json
import stat

import httpx
import omna_pii_mask
import pytest

from omna_plugin import config, mappings, receipts
from omna_plugin import ruleset as ruleset_file
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.proxy import create_app
from omna_plugin.style import TOKENS
from omna_plugin.system_door import OmnaAddon
from tests.test_mappings import _Upstream
from tests.test_system_door import a_prompt_flow

EMAIL = "priya.raman@fakecorp.example"
TOKEN = "ghp_" + "fgYFNmLOZlhOWtmhi0EwWcTCEsLvKQdOrH3k"
TEXT = f"mail {EMAIL} about the build"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def _masked(s: MaskingSession, text: str, app: str | None = None) -> str:
    with ruleset_file.from_app(app):
        return s.mask_text(text, style=TOKENS).masked


# ------------------------------------------------------------ the rules
def test_an_everywhere_entry_still_works_in_every_app(home):
    s = MaskingSession()
    s.allow(EMAIL)
    for app in (None, "Google Chrome", "Claude"):
        assert EMAIL in _masked(s, TEXT, app)


def test_an_app_entry_is_visible_in_that_app_and_masked_everywhere_else(home):
    s = MaskingSession()
    s.allow(EMAIL, app="Google Chrome")
    assert EMAIL in _masked(s, TEXT, "Google Chrome")
    assert EMAIL not in _masked(s, TEXT, "Claude")
    assert EMAIL not in _masked(s, TEXT, None), "the API door knows no app: only the everywhere list applies there"


def test_the_same_text_from_two_apps_never_shares_a_cached_answer(home):
    s = MaskingSession()
    s.allow(EMAIL, app="Google Chrome")
    for _ in range(2):   # the second round is answered from the cache
        assert EMAIL in _masked(s, TEXT, "Google Chrome")
        assert EMAIL not in _masked(s, TEXT, "Claude")


def test_the_rules_file_stays_one_the_engine_accepts(home):
    MaskingSession().allow(EMAIL, app="Google Chrome")
    data = json.loads(config.ruleset_path().read_text())
    assert all(isinstance(x, str) for x in data["allowlist"])
    assert data[ruleset_file.IN_APPS] == {"Google Chrome": [r"priya\.raman@fakecorp\.example"]}
    omna_pii_mask.ruleset_check(str(config.ruleset_path()))   # raises if the engine refuses it
    assert not ruleset_file.summary()["error"]


def test_an_app_entry_gets_the_engines_rules_a_pattern_never_spares_a_secret(home):
    ruleset_file.write({"allowlist": [], "custom_rules": [],
                        ruleset_file.IN_APPS: {"Google Chrome": ["ghp_.*", ".+"]}})
    out = _masked(MaskingSession(), f"token {TOKEN} {TEXT}", "Google Chrome")
    assert TOKEN not in out, "a pattern must not spare a secret, in one app either"
    assert EMAIL not in out, "a pattern matching everything switches nothing off"


def test_one_exact_key_can_still_be_marked_safe_in_one_app(home):
    # Same rule as everywhere (owner, #197): the person's own exact choice is respected.
    s = MaskingSession()
    s.allow(TOKEN, app="Google Chrome")
    assert TOKEN in _masked(s, f"token {TOKEN}", "Google Chrome")
    assert TOKEN not in _masked(s, f"token {TOKEN}", "Claude")


def test_the_apps_rules_file_is_owner_only(home):
    MaskingSession().allow(EMAIL, app="Google Chrome")
    p = ruleset_file.for_app("Google Chrome")
    assert p and stat.S_IMODE(config.home().joinpath(p.split("/")[-1]).stat().st_mode) == 0o600
    assert ruleset_file.for_app("Claude") is None and ruleset_file.for_app(None) is None


def test_taking_a_value_off_never_hide_takes_it_off_in_every_app(home):
    s = MaskingSession()
    s.allow(EMAIL, app="Google Chrome")
    s.allow(EMAIL, app="Claude")
    assert ruleset_file.change(ruleset_file.NEVER_HIDE, "remove", EMAIL) is None
    assert ruleset_file.summary()["in_apps"] == {}
    assert EMAIL not in _masked(s, TEXT, "Google Chrome")


def test_status_names_the_app_and_counts_what_was_left_visible(home):
    s = MaskingSession()
    s.allow(EMAIL, app="Google Chrome")
    assert any("Never hide in Google Chrome only:" in line and EMAIL in line for line in ruleset_file.status_lines())
    with ruleset_file.from_app("Google Chrome"):
        assert ruleset_file.never_hide_count(TEXT) == 1
    assert ruleset_file.never_hide_count(TEXT) == 0


@pytest.mark.parametrize("odd", [[EMAIL], {"Google Chrome": EMAIL}, {"Google Chrome": [1, None]}, {"": ["x"]}])
def test_odd_hand_edited_app_entries_are_ignored_not_raised(home, odd):
    ruleset_file.write({"allowlist": [], "custom_rules": [], ruleset_file.IN_APPS: odd})
    assert ruleset_file.summary()["in_apps"] == {}
    assert EMAIL not in _masked(MaskingSession(), TEXT, "Google Chrome")
    assert ruleset_file.status_lines()


# ------------------------------------------------------------ the system door
async def test_the_system_door_leaves_an_app_entry_visible_for_that_app_only(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    MaskingSession().allow("jane.doe@acme.com", app="TestApp")
    for app, visible in (("TestApp", True), ("OtherApp", False)):
        addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer, a=app: (1, a))
        flow = a_prompt_flow()
        await addon.request(flow)
        assert ("jane.doe@acme.com" in flow.request.get_content().decode()) is visible, app


# ------------------------------------------------------------ the Mappings screen
@pytest.fixture
def app_env(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    session = MaskingSession()
    up = httpx.AsyncClient(transport=httpx.ASGITransport(app=_Upstream().app))
    app = create_app(session, anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test", client=up)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://omna.local")
    session.mask_text(TEXT, style=TOKENS)
    receipts.append({"tokens": ["EMAIL_1"], "upstream": "claude.ai", "app": "Google Chrome",
                     "ts": "2026-12-15T10:00:00+0000"})
    mappings.invalidate_cache()
    return session, client, {"authorization": f"Bearer {config.dashboard_token(create=True)}"}


@pytest.mark.anyio
async def test_never_hide_and_hide_again_need_the_dashboard_token(app_env):
    _, client, _ = app_env
    for path in ("/omna/mappings/never-hide", "/omna/mappings/hide-again"):
        r = await client.post(path, json={"label": "EMAIL_1"})
        assert r.status_code == 401
    assert ruleset_file.summary()["never_patterns"] == []


@pytest.mark.anyio
async def test_a_row_can_be_left_visible_in_one_app_then_hidden_again(app_env):
    session, client, auth = app_env
    r = await client.post("/omna/mappings/never-hide", headers=auth, json={"label": "EMAIL_1", "app": "Google Chrome"})
    assert r.json() == {"ok": True, "error": None}
    assert EMAIL not in r.text
    row = (await client.get("/omna/mappings.json", headers=auth)).json()["rows"][0]
    assert row["never_hide"] == ["Google Chrome"] and row["value"] is None
    assert EMAIL in _masked(session, TEXT, "Google Chrome") and EMAIL not in _masked(session, TEXT, "Claude")

    r = await client.post("/omna/mappings/hide-again", headers=auth, json={"label": "EMAIL_1"})
    assert r.json()["ok"] is True
    assert (await client.get("/omna/mappings.json", headers=auth)).json()["rows"][0]["never_hide"] == []
    assert EMAIL not in _masked(session, TEXT, "Google Chrome")


@pytest.mark.anyio
async def test_a_row_can_be_left_visible_everywhere(app_env):
    session, client, auth = app_env
    r = await client.post("/omna/mappings/never-hide", headers=auth, json={"label": "EMAIL_1", "app": ""})
    assert r.json()["ok"] is True
    assert (await client.get("/omna/mappings.json", headers=auth)).json()["rows"][0]["never_hide"] == ["*"]
    assert EMAIL in _masked(session, TEXT, None)


@pytest.mark.anyio
async def test_only_an_app_the_row_was_sent_from_is_accepted(app_env):
    _, client, auth = app_env
    r = await client.post("/omna/mappings/never-hide", headers=auth, json={"label": "EMAIL_1", "app": "Claude"})
    assert r.json()["ok"] is False and "never sent from Claude" in r.json()["error"]
    r = await client.post("/omna/mappings/never-hide", headers=auth, json={"label": "EMAIL_99"})
    assert r.json()["ok"] is False
    assert ruleset_file.summary()["in_apps"] == {} and ruleset_file.summary()["never_patterns"] == []


def test_the_page_offers_the_apps_as_text_never_markup(home):
    page = mappings.render(mappings.snapshot(MaskingSession()))
    assert "never hide…" in page and "/omna/mappings/never-hide" in page
    control = page[page.index("function neverHide(r)"):page.index("function row(r)")]
    assert "innerHTML" not in control and "o.textContent = text" in control, "an app name is text, never markup (finding 18)"
