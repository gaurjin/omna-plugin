import json

import pytest

from omna_plugin import config, policy
from omna_plugin.policy import Policy
from omna_plugin.style import REALISTIC, TOKENS


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def test_defaults_include_the_big_ai_hosts(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = policy.Policy.load()
    assert "api.anthropic.com" in p.hosts
    assert "chatgpt.com" in p.hosts
    assert p.tools == {"claude-code": "on"}
    assert p.doors == {"api": True, "system": True, "deep": False}


def test_is_ai_host_matches_exact_and_subdomains(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = policy.Policy.load()
    assert p.is_ai_host("claude.ai")
    assert p.is_ai_host("api.claude.ai")
    assert p.is_ai_host("CHATGPT.COM")
    assert not p.is_ai_host("notclaude.ai")
    assert not p.is_ai_host("github.com")


def test_save_and_reload_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = policy.Policy.load()
    p.set_app("Cursor", "bypass")
    p.add_host("api.example-ai.com")
    p.tools["claude-code"] = "off"
    p.save()
    q = policy.Policy.load()
    assert q.apps == {"Cursor": "bypass"}
    assert "api.example-ai.com" in q.hosts
    assert q.tools["claude-code"] == "off"
    assert (tmp_path / "policy.json").stat().st_mode & 0o777 == 0o600


def test_pac_names_only_ai_hosts_and_the_system_door(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = policy.Policy.load()
    pac = p.pac(system_port=7789)
    # #48 (owner chose A, 2026-11-22): when Omna is stopped, browsers go to the
    # AI directly (unmasked, as `omna stop` says) instead of failing to load.
    assert 'return "PROXY 127.0.0.1:7789; DIRECT"' in pac
    assert 'return "DIRECT"' in pac
    assert '"claude.ai"' in pac
    assert "github.com" not in pac


def test_allow_hosts_regexes_match_host_port_and_sni(tmp_path, monkeypatch):
    import re
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    rx = [re.compile(r, re.IGNORECASE) for r in policy.Policy.load().allow_hosts()]
    assert any(r.search("claude.ai:443") for r in rx)
    assert any(r.search("api.claude.ai:443") for r in rx)
    assert not any(r.search("notclaude.ai:443") for r in rx)
    assert not any(r.search("github.com:443") for r in rx)


def test_app_action_defaults_to_mask(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = policy.Policy.load()
    assert p.app_action("Google Chrome") == "mask"
    p.set_app("Cursor", "bypass")
    assert p.app_action("Cursor") == "bypass"
    assert p.app_action("cursor") == "bypass"  # case-insensitive


def test_save_guarantees_0600_even_with_preexisting_tmp_file(tmp_path, monkeypatch):
    """Regression test for Bug 1: save() must guarantee 0600 permissions.

    If the .tmp file exists at loose permissions (0644), save() must still
    ensure the final policy.json is 0600, not inherit the tmp file's mode.
    """
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = policy.Policy.load()
    policy_path = tmp_path / "policy.json"
    tmp_path_file = tmp_path / "policy.json.tmp"

    # Pre-create tmp file at loose permissions
    tmp_path_file.write_text("{}")
    tmp_path_file.chmod(0o644)

    # Now call save()
    p.save()

    # Verify final file is 0600, not 0644
    assert policy_path.stat().st_mode & 0o777 == 0o600


def test_load_gracefully_handles_structurally_wrong_json(tmp_path, monkeypatch):
    """Regression test for Bug 2: load() must handle malformed policy.json.

    If policy.json contains valid-but-wrong-shaped JSON (e.g. {"doors": []}),
    load() must fall back to defaults instead of crashing with AttributeError/TypeError.
    """
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    policy_path = tmp_path / "policy.json"

    # Write valid JSON but with wrong structure (doors is list, not dict)
    policy_path.write_text('{"doors": []}')

    # Should not raise; should return defaults
    p = policy.Policy.load()
    assert p.version == 1
    assert p.hosts == policy.DEFAULT_HOSTS
    assert p.tools == {"claude-code": "on"}
    assert p.apps == {}
    assert p.deep_apps == []
    assert p.doors == {"api": True, "system": True, "deep": False}


def test_reports_enabled_defaults_true_and_round_trips(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = policy.Policy.load()
    assert p.reports_enabled is True
    p.reports_enabled = False
    p.save()
    reloaded = policy.Policy.load()
    assert reloaded.reports_enabled is False


def test_default_hosts_covers_the_major_chat_ai_sites():
    # A spot-check, not exhaustive: these are the sites a real person is
    # likely to paste sensitive text into. Added 2026-09-19 after the owner
    # asked specifically about coverage beyond the original short list, then
    # widened further the same day to 47 additional verified domains across
    # coding-agent, writing, companion, enterprise, legal/medical and
    # regional-Chinese AI chat products.
    for host in [
        "meta.ai", "muse.ai", "chat.qwen.ai", "poe.com", "character.ai", "pi.ai",
        "duck.ai", "kimi.com", "z.ai", "doubao.com", "bolt.new", "lovable.dev",
        "devin.ai", "jasper.ai", "replika.com", "harvey.ai", "midjourney.com",
    ]:
        assert host in policy.DEFAULT_HOSTS


def test_default_hosts_has_no_duplicates():
    assert len(policy.DEFAULT_HOSTS) == len(set(policy.DEFAULT_HOSTS))


def test_default_hosts_cover_the_typing_leaks_found_2026_10_24():
    # Live test 2026-10-24 (MASTER #156): these addresses received what a
    # person typed BEFORE pressing Send, and none was on the list.
    for host in [
        "aistudio.google.com",
        "alkalimakersuite-pa.clients6.google.com",  # AI Studio's prompts AND its CountTokens-while-typing
        "copilot.com",                              # Copilot moved here from copilot.microsoft.com
        "substrate.office.com",                     # Copilot's suggestions-while-typing (also Outlook/Teams search)
    ]:
        assert host in policy.DEFAULT_HOSTS
        assert Policy().is_ai_host(host)


def test_new_default_hosts_reach_a_policy_saved_before_they_existed(home):
    # A policy.json written by an older version lists only the hosts that
    # existed then. New built-in hosts must still apply after an upgrade.
    old = [h for h in policy.DEFAULT_HOSTS if h != "copilot.com"]
    (home / "policy.json").write_text(json.dumps({"version": 1, "hosts": old}))
    assert Policy.load().is_ai_host("copilot.com")


def test_a_default_host_the_user_removed_stays_removed(home):
    p = Policy.load()
    p.remove_host("perplexity.ai")
    p.save()
    assert not Policy.load().is_ai_host("perplexity.ai")


def test_re_adding_a_removed_default_host_brings_it_back(home):
    p = Policy.load()
    p.remove_host("perplexity.ai")
    p.save()
    p = Policy.load()
    p.add_host("perplexity.ai")
    p.save()
    assert Policy.load().is_ai_host("perplexity.ai")


def test_a_user_added_host_survives_reload(home):
    p = Policy.load()
    p.add_host("internal-llm.example.com")
    p.save()
    assert Policy.load().is_ai_host("internal-llm.example.com")


# ---------------------------------------------------------------- masking style

def test_style_defaults_to_tokens(home):
    assert Policy().style == TOKENS


def test_style_round_trips(home):
    p = Policy()
    p.style = REALISTIC
    p.save()
    assert Policy.load().style == REALISTIC


def test_an_unknown_style_on_disk_falls_back_to_tokens(home):
    p = Policy()
    p.save()
    path = config.policy_path()
    data = json.loads(path.read_text())
    data["style"] = "fancy"
    path.write_text(json.dumps(data))
    assert Policy.load().style == TOKENS


def test_the_addresses_ai_sites_upload_an_attached_file_to_are_built_in():
    # Live upload test 2026-10-24 (MASTER #157): each receives the whole file
    # the moment it is attached, before Send. ChatGPT's raw file goes to its
    # storage (sdmntprcentralus.oaiusercontent.com) — not on the list, so it
    # passed unmasked for curl-command users.
    for host in ["oaiusercontent.com", "my.microsoftpersonalcontent.com", "push.clients6.google.com", "grok.com"]:
        assert host in policy.DEFAULT_HOSTS, host


def test_restore_on_reply_is_off_by_default(tmp_path, monkeypatch):
    """Owner decision H (2026-11-22): the menu bar's restore switch works like
    Omna for Chrome's "Restore on reply (shield mode)" — OFF unless turned on."""
    from omna_plugin.policy import Policy

    assert Policy().restore_browser is False
    p = tmp_path / "policy.json"
    p.write_text("{}")
    monkeypatch.setattr("omna_plugin.config.policy_path", lambda: p, raising=False)
    assert Policy.load().restore_browser is False


def test_menu_bar_uses_the_plain_words_the_owner_picked():
    # Issue 14 (owner picked menu A, 2026-12-05): plain words, not "shield mode".
    # OPEN: Omna for Chrome's popup still says "Restore on reply (shield mode)".
    from omna_plugin import menubar

    assert menubar.RESTORE_LABEL == "Show my real details in AI replies (browsers)"
    assert menubar.STYLE_LABEL == "Use lifelike stand-ins (browsers)"
    assert "shield mode" not in menubar.RESTORE_LABEL

def test_existing_installs_get_restore_off_too(tmp_path, monkeypatch):
    """Owner 2026-11-22: existing installs also get "Restore on reply" OFF.
    Old installs saved restore_browser: true without anyone choosing it (any
    settings change wrote it), so a saved true counts only if the PERSON
    turned it on in the menu bar after this change."""
    import json
    from omna_plugin import menubar
    from omna_plugin.policy import Policy

    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    from omna_plugin import config
    p = config.policy_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"restore_browser": True}))      # an old install
    assert Policy.load().restore_browser is False

    menubar._toggle_restore_browser()                         # the person turns it on
    assert Policy.load().restore_browser is True
    Policy.load().save()                                      # any later settings change
    assert Policy.load().restore_browser is True
    menubar._toggle_restore_browser()                         # and off again
    assert Policy.load().restore_browser is False
