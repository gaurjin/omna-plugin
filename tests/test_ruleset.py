"""One file decides what is NOT masked; it can no longer switch masking off quietly.

Security review 2026-11-11, finding 15: an allowlist entry ``.+`` in
``~/.omna/ruleset.json`` stopped ALL masking, secrets included; the receipt
showed nothing unusual, the health check did not mention it, and the file was
readable by other users of the Mac. All values are fake.
"""

from __future__ import annotations

import json
import stat

import httpx
import pytest

from omna_plugin import config, receipts, report
from omna_plugin import ruleset as ruleset_file
from omna_plugin.cli import main
from omna_plugin.engine import MaskingSession
from omna_plugin.proxy import create_app
from tests.test_proxy import Upstream

TOKEN = "ghp_" + "fgYFNmLOZlhOWtmhi0EwWcTCEsLvKQdOrH3k"
STRIPE = "sk_live_" + "GF49peQI6DeMRfGLcr0JePtE"
EMAIL = "maria.gonzalez@fakecorp.example"
SSN = "536-22-8841"
TEXT = f"token {TOKEN} mail {EMAIL} ssn {SSN} stripe {STRIPE} end"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def _mode(p) -> int:
    return stat.S_IMODE(p.stat().st_mode)


def _set(allowlist: list[str]) -> None:
    ruleset_file.write({"allowlist": allowlist, "custom_rules": []})


# ------------------------------------------------------- the engine's rules
@pytest.mark.parametrize("broad", [".+", ".*", r"[\s\S]+", r"\S+.*"])
def test_an_allowlist_entry_that_matches_everything_switches_nothing_off(home, broad):
    s = MaskingSession()
    _set([broad])
    s._cache.clear()
    out = s.mask_text(TEXT).masked
    for value in (TOKEN, EMAIL, SSN, STRIPE):
        assert value not in out, f"{broad!r} must not spare {value}"
    assert ruleset_file.summary()["ignored_allowlist"] == [broad]


def test_a_pattern_never_spares_a_secret(home):
    s = MaskingSession()
    _set(["ghp_.*", "sk_live_.*", r".*@fakecorp\.example"])
    s._cache.clear()
    out = s.mask_text(TEXT).masked
    assert TOKEN not in out and STRIPE not in out, "a pattern must not spare a secret"
    assert EMAIL in out, "a company may still mark its own addresses safe"
    assert SSN not in out


def test_one_exact_value_can_still_be_marked_safe_even_a_key(home, capsys):
    # A vendor's published example key, allowed on purpose with `omna allow`.
    assert main(["allow", TOKEN]) == 0
    out = MaskingSession().mask_text(TEXT).masked
    assert TOKEN in out and STRIPE not in out and EMAIL not in out


# ------------------------------------------------------------ the file itself
def test_the_file_is_owner_only_however_it_is_written(home):
    MaskingSession()                                              # a fresh install writes the defaults
    p = config.ruleset_path()
    assert _mode(p) == 0o600
    p.chmod(0o644)                                                # what 0.6.20 and earlier left behind
    MaskingSession()
    assert _mode(p) == 0o600, "a looser file is tightened when Omna starts"
    p.chmod(0o644)
    assert main(["allow", "ACME-000000"]) == 0
    assert _mode(p) == 0o600
    p.chmod(0o644)
    main(["categories", "off", "PHONE"])
    assert _mode(p) == 0o600


# ---------------------------------------------------------- on the record
def _api():
    up = Upstream()
    upc = httpx.AsyncClient(transport=httpx.ASGITransport(app=up.app))
    session = MaskingSession()
    app = create_app(session, anthropic_upstream="http://anthropic.test", openai_upstream="http://openai.test", client=upc)
    return up, session, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788")


async def _send(client, text):
    return await client.post("/v1/messages", json={"model": "m", "max_tokens": 5, "messages": [{"role": "user", "content": text}]},
                             headers={"x-api-key": "k", "anthropic-version": "2023-06-01"})


@pytest.mark.anyio
async def test_allowlist_pattern_and_exact_value_at_the_api_proxy(home):
    """#16: a pattern cannot spare a secret, even on the running proxy."""
    other_token = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    text = f"tokens {TOKEN} and {other_token}; contact {EMAIL}"
    _set(["ghp_.*", r".*@fakecorp\.example"])
    up, _, client = _api()

    async with client:
        assert (await _send(client, text)).status_code == 200
        first = up.calls[-1]["raw"]
        assert TOKEN not in first and other_token not in first
        assert EMAIL in first
        assert receipts.tail(1)[0]["secrets"] == 2

        # Reuse the same proxy and prompt after allowing only this fake token.
        assert main(["allow", TOKEN]) == 0
        assert (await _send(client, text)).status_code == 200
        second = up.calls[-1]["raw"]
        assert TOKEN in second and other_token not in second
        assert EMAIL in second
        assert receipts.tail(1)[0]["secrets"] == 1


@pytest.mark.anyio
async def test_every_receipt_carries_the_rulesets_fingerprint_and_a_change_shows(home):
    up, session, client = _api()
    await _send(client, "A " + TEXT)
    first = receipts.tail(1)[0]["ruleset"]
    assert len(first) == 16 and first == ruleset_file.fingerprint()
    _set([".+"])
    session._cache.clear()
    await _send(client, "B " + TEXT)
    second = receipts.tail(1)[0]["ruleset"]
    assert second != first, "the change to what is NOT masked is on the record"
    # ...and the request after the change was still masked.
    for value in (TOKEN, EMAIL, SSN, STRIPE):
        assert value not in up.calls[-1]["raw"]
    d = report.build(7)
    assert d["rulesets"] == [first, second]
    assert "YOUR RULES CHANGED: 2 versions were in force" in report.render_text(d)


def _details(capsys) -> str:
    """What `omna status --details` says, on one line."""
    capsys.readouterr()
    assert main(["status", "--details"]) == 0
    return " ".join(capsys.readouterr().out.split())


@pytest.mark.anyio
async def test_health_and_status_say_when_an_entry_was_refused(home, capsys):
    up, session, client = _api()
    _set([".+", "localhost"])
    h = (await client.get("/omna/health")).json()
    assert h["ruleset"]["ignored_allowlist"] == [".+"] and h["ruleset"]["allowlist"] == 2
    assert h["ruleset"]["fingerprint"] == ruleset_file.fingerprint()
    lines = _details(capsys)
    assert "IGNORED: your Never hide entry '.+'" in lines and "matches everything" in lines


def test_status_is_calm_for_an_ordinary_ruleset(home, capsys):
    MaskingSession()
    lines = _details(capsys)
    assert "IGNORED" not in lines and "PROBLEM" not in lines and ruleset_file.fingerprint() in lines


def test_one_ruleset_for_the_whole_period_reads_calm(home):
    receipts.append({"door": "api", "route": "/v1/messages", "host": "x", "status": 200, "masked": {}, "ms": 5, "ruleset": "ab" * 8})
    assert "The same rules were in force the whole time." in report.render_text(report.build(7))


def test_a_broken_ruleset_is_named_not_silently_dropped(home, capsys):
    MaskingSession()
    config.ruleset_path().write_text('{"allowlist": ["("]}')
    lines = _details(capsys)
    assert "PROBLEM" in lines and "Omna still hides private data, but not with your lists" in lines


@pytest.mark.parametrize("broken", ['{"allowlist": ["("]}', '{broken', '[]', '{"custom_rules": [{"label": "X", "pattern": "\\ud800ab"}]}'])
def test_a_broken_list_file_never_switches_masking_off(home, broken):
    """A list file the engine cannot use is set aside; the starting lists take its place."""
    s = MaskingSession()
    config.ruleset_path().write_text(broken)
    out = s.mask_text(f"key {TOKEN} on 127.0.0.1").masked
    assert TOKEN not in out and "127.0.0.1" in out
    assert config.ruleset_path().read_text() == broken          # the person's file is left alone
    ruleset_file.write({"allowlist": [], "custom_rules": [ruleset_file.always_rule("Acme Harbor")]})
    assert "Acme Harbor" not in s.mask_text("the Acme Harbor plan").masked      # fixed: the lists work again


# ------------------------------------------------- #32: the client's own lists
def test_mask_always_masks_a_client_value_in_any_case_and_status_shows_both_lists(home, capsys):
    """#32 (owner 2026-11-22): clients need a "mask always" list next to the
    "never mask" list, by command, not by hand-editing JSON."""
    assert main(["mask-always", "Acme Corp & Sons"]) == 0
    assert main(["mask-always", "Project Bluebird", "--label", "PROJECT"]) == 0
    assert main(["mask-always", "Acme Corp & Sons"]) == 0          # twice = still one entry
    assert main(["allow", "support@ourshop.example"]) == 0
    out = MaskingSession().mask_text("Send ACME corp & sons the Project Bluebird plan, cc support@ourshop.example").masked
    assert "acme" not in out.lower() and "Bluebird" not in out
    assert "[CLIENT_1]" in out and "[PROJECT_1]" in out
    assert "support@ourshop.example" in out
    assert len(json.loads(config.ruleset_path().read_text())["custom_rules"]) == 2
    capsys.readouterr()
    lines = _details(capsys)
    assert "Always mask Acme Corp & Sons, Project Bluebird (as PROJECT)." in lines
    assert "Never hide support@ourshop.example" in lines
    assert "127.0.0.1" not in lines.split("Your lists")[1]                                 # the built-in entries are not the person's list


def test_allow_never_says_a_secret_stays_hidden_when_it_does_not(home, capsys):
    """2026-12-25: the new screen said "Secrets are always hidden", but an exact entry DOES leave a
    secret visible (test above, docs/allow-false-positive.md)."""
    key = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"      # a fake GitHub token
    assert main(["allow", key]) == 0
    said = " ".join(capsys.readouterr().out.split())
    assert key in MaskingSession().mask_text(f"token {key}").masked      # what really happens
    assert "always hidden" not in said and "the AI will see it too" in said


def test_mask_always_refuses_a_bad_label(home, capsys):
    assert main(["mask-always", "Acme", "--label", "bad label"]) == 2
    p = config.ruleset_path()
    assert not p.exists() or not json.loads(p.read_text()).get("custom_rules")


def test_status_hides_exactly_the_built_in_entries():
    from omna_plugin.engine import DEFAULT_ALLOWLIST
    assert ruleset_file._BUILT_IN == set(DEFAULT_ALLOWLIST)


def test_mask_always_masks_whole_words_only_and_refuses_tiny_values(home, capsys):
    """Checker on #32: `mask-always Ann` turned "Joanna" into "Jo[CLIENT_3]a",
    and `mask-always a` scrambled every word — false alarms."""
    assert main(["mask-always", "Ann"]) == 0
    out = MaskingSession().mask_text("Ann met Joanna and Annabel; ann-marie too").masked
    assert "Joanna" in out and "Annabel" in out
    assert out.startswith("[CLIENT_1] met")
    for bad in ["", " ", "a"]:
        assert main(["mask-always", bad]) == 2
    assert len(json.loads(config.ruleset_path().read_text())["custom_rules"]) == 1


def test_mask_always_never_overwrites_a_broken_or_odd_rules_file(home, capsys):
    p = config.ruleset_path()
    config.ensure_home()
    p.write_text('{"allowlist": ["keep\\\\.me"], "custom_rules": null}')
    assert main(["mask-always", "Acme"]) == 0                    # null list: no crash
    data = json.loads(p.read_text())
    assert data["allowlist"] == ["keep\\.me"] and len(data["custom_rules"]) == 1
    p.write_text("{not json")
    assert main(["mask-always", "Acme"]) == 1                    # broken file: left alone, said so
    assert p.read_text() == "{not json"
    assert "cannot be read" in capsys.readouterr().err


def test_odd_hand_edited_entries_never_crash_status_or_mask_always(home, capsys):
    p = config.ruleset_path()
    config.ensure_home()
    p.write_text('{"allowlist": [["x"]], "custom_rules": [{"label": "CLIENT", "pattern": "Acme"}, "junk"]}')
    ruleset_file._cache.clear()
    _details(capsys)                                             # must not raise
    p.write_text('{"custom_rules": {"a": 1}}')
    assert main(["mask-always", "Acme"]) == 1
    assert p.read_text() == '{"custom_rules": {"a": 1}}'


def test_a_word_added_to_never_hide_by_another_program_applies_to_text_already_seen(home):
    """Reviewer F08 (2026-12-12): `omna allow` / the menu bar write ruleset.json from ANOTHER
    program; the running proxy answered a message it had already masked from its memory,
    so the word stayed hidden until a restart. The memory must notice the rules changed."""
    running, other = MaskingSession(), MaskingSession()
    value = "priya.nair" + "@" + "acmewidgets.io"
    text = f"mail {value} now"
    assert value not in running.mask_text(text).masked
    other.allow(value)
    assert value in running.mask_text(text).masked
    other.mask_always("Project Falcon", "PROJECT")
    assert "Project Falcon" not in running.mask_text("we call it Project Falcon here").masked


# ------------------------------- an allowlist entry that carries a global flag
# Found 2026-12-13: `(?i)acme` in the allowlist made masking raise
# `re.error: global flags not at the start of the expression`, because every
# entry was joined into one alternation. The engine honours the flag, so the
# entry has to work, and the count has to survive the entries after it.
def test_an_allowlist_entry_with_an_inline_flag_works_instead_of_raising(home):
    s = MaskingSession()
    _set(["(?i)acme"])
    s._cache.clear()
    out = s.mask_text("Acme Corp and alex@example.com").masked
    assert "Acme" in out
    assert "alex@example.com" not in out
    assert ruleset_file.never_hide_count("Acme Corp and Acme Ltd") == 2


def test_an_inline_flag_entry_does_not_hide_the_entries_after_it(home):
    s = MaskingSession()
    _set(["(?i)acme", r"\bZephyr Labs\b"])
    s._cache.clear()
    out = s.mask_text("Acme Corp, Zephyr Labs, alex@example.com").masked
    assert "Acme" in out
    assert "Zephyr Labs" in out
    assert "alex@example.com" not in out
    assert ruleset_file.never_hide_count("Acme and Zephyr Labs") == 2


def test_an_entry_that_cannot_compile_is_skipped_by_the_count_not_raised(home):
    _set(["(", "acme"])
    assert ruleset_file.never_hide_count("acme and acme") == 0      # the engine refuses such a file, so its words are hidden, not left
