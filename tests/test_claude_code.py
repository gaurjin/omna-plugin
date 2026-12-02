import json
import time

from omna_plugin import claude_code, config


def test_init_creates_settings_and_uninstall_reverts(tmp_path):
    p = tmp_path / ".claude" / "settings.json"
    ch = claude_code.init(p)
    assert ch["env"] and ch["hook"] and ch["backup"] is None
    data = json.loads(p.read_text())
    assert data["env"]["ANTHROPIC_BASE_URL"] == config.base_url()
    hook = data["hooks"]["SessionStart"][0]["hooks"][0]
    assert hook["type"] == "command" and hook["command"].endswith(" ensure")
    assert claude_code.status(p)["hook"] is True
    # idempotent
    ch2 = claude_code.init(p)
    assert not ch2["env"] and not ch2["hook"]
    assert len(json.loads(p.read_text())["hooks"]["SessionStart"]) == 1
    ch3 = claude_code.uninstall(p)
    assert ch3["env"] and ch3["hook"]
    assert json.loads(p.read_text()) == {}


def test_init_preserves_other_settings_and_backs_up(tmp_path):
    p = tmp_path / "settings.json"
    before = {
        "model": "claude-opus-5",
        "env": {"FOO": "bar"},
        "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo hi"}]}], "Stop": [{"hooks": []}]},
        "permissions": {"allow": ["Bash(git *)"]},
    }
    p.write_text(json.dumps(before))
    ch = claude_code.init(p, port=7799)
    assert ch["backup"] == str(tmp_path / "settings.json.omna-backup")
    assert json.loads((tmp_path / "settings.json.omna-backup").read_text()) == before
    data = json.loads(p.read_text())
    assert data["model"] == "claude-opus-5" and data["env"]["FOO"] == "bar" and data["permissions"] == before["permissions"]
    assert data["env"]["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:7799"
    assert len(data["hooks"]["SessionStart"]) == 2
    backup = tmp_path / "settings.json.omna-backup"
    assert backup.exists()
    ch2 = claude_code.uninstall(p)
    after = json.loads(p.read_text())
    assert after == before
    assert ch2["backup"] is True
    assert not backup.exists()  # leave no trace — the backup served its purpose


def test_uninstall_removes_a_leftover_backup_even_with_nothing_else_to_undo(tmp_path):
    # A backup from a previous init can outlive that init's own env/hook edits
    # (e.g. they were hand-reverted, or a prior uninstall predates this fix).
    # Uninstall must still clean it up, not just report "nothing to remove".
    p = tmp_path / "settings.json"
    p.write_text("{}")
    (tmp_path / "settings.json.omna-backup").write_text('{"old": true}')

    ch = claude_code.uninstall(p)

    assert ch["backup"] is True
    assert not ch["env"] and not ch["hook"]
    assert not (tmp_path / "settings.json.omna-backup").exists()


# --- Client test 2026-11-21 (#22): Remote Control refuses ANTHROPIC_BASE_URL ---

def test_init_through_the_mac_wide_door_keeps_remote_control_working(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": config.base_url(), "FOO": "bar"}}))
    ch = claude_code.init(p, system=True)
    env = json.loads(p.read_text())["env"]
    assert "ANTHROPIC_BASE_URL" not in env                  # Remote Control refuses any other address
    assert env["HTTPS_PROXY"] == f"http://{config.DEFAULT_HOST}:{config.SYSTEM_PORT}"
    assert env["NODE_EXTRA_CA_CERTS"] == str(config.ca_dir() / "mitmproxy-ca-cert.pem")
    assert env["FOO"] == "bar" and ch["env"]
    assert claude_code.status(p)["wired"] is True
    claude_code.uninstall(p)
    assert json.loads(p.read_text())["env"] == {"FOO": "bar"}


def test_a_users_own_proxy_is_never_overwritten(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text(json.dumps({"env": {"HTTPS_PROXY": "http://corp-proxy:3128"}}))
    claude_code.init(p, system=True)
    env = json.loads(p.read_text())["env"]
    assert env["HTTPS_PROXY"] == "http://corp-proxy:3128"     # theirs stays
    assert env["ANTHROPIC_BASE_URL"] == config.base_url()      # so the API door is used instead
    claude_code.uninstall(p)
    assert json.loads(p.read_text())["env"] == {"HTTPS_PROXY": "http://corp-proxy:3128"}


def test_commands_claude_code_runs_do_not_go_through_omna(tmp_path, monkeypatch):
    """Checker finding 2026-11-21: Claude Code passes its settings' env to the
    commands it runs, so with HTTPS_PROXY there every curl/git/npm/pip broke
    whenever Omna was paused, and Python scripts to AI hosts failed the
    certificate check. The SessionStart hook writes the undo into
    CLAUDE_ENV_FILE, which Claude Code runs before each Bash command."""
    from omna_plugin import cli
    env_file = tmp_path / "session.env"
    monkeypatch.setenv("CLAUDE_ENV_FILE", str(env_file))
    monkeypatch.setenv("HTTPS_PROXY", claude_code._door_url())
    cli.write_claude_env_file()
    text = env_file.read_text()
    assert "unset HTTPS_PROXY" in text
    # a proxy that is not ours is left alone
    env_file.unlink()
    monkeypatch.setenv("HTTPS_PROXY", "http://corp:3128")
    cli.write_claude_env_file()
    assert not env_file.exists() or "unset" not in env_file.read_text()


def test_a_users_own_certificate_file_is_never_overwritten(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text(json.dumps({"env": {"NODE_EXTRA_CA_CERTS": "/etc/corp-ca.pem"}}))
    claude_code.init(p, system=True)
    env = json.loads(p.read_text())["env"]
    assert env["NODE_EXTRA_CA_CERTS"] == "/etc/corp-ca.pem" and "HTTPS_PROXY" not in env
    claude_code.uninstall(p)
    assert json.loads(p.read_text())["env"] == {"NODE_EXTRA_CA_CERTS": "/etc/corp-ca.pem"}


def _record_blank_step(monkeypatch, p):
    """What the file held while open chats were given time to take it (row 7)."""
    seen = []
    monkeypatch.setattr(time, "sleep", lambda s: seen.append(json.loads(p.read_text())))
    return seen


def test_uninstall_blanks_our_values_for_open_chats_before_deleting_them(tmp_path, monkeypatch):
    # Row 7 (G28b, 2026-12-01): an open Claude Code chat never deletes a value
    # that vanished from settings.json, so it kept Omna's dead proxy address.
    # An empty value does reach it and means "no proxy" there.
    p = tmp_path / "settings.json"
    claude_code.init(p, system=True)
    data = json.loads(p.read_text())
    data["env"]["FOO"] = "bar"
    p.write_text(json.dumps(data))
    seen = _record_blank_step(monkeypatch, p)
    claude_code.uninstall(p)
    assert len(seen) == 1
    assert seen[0]["env"] == {"FOO": "bar", claude_code.PROXY_KEY: "", claude_code.CA_KEY: ""}
    assert json.loads(p.read_text())["env"] == {"FOO": "bar"}


def test_uninstall_blanks_the_api_door_address_too(tmp_path, monkeypatch):
    p = tmp_path / "settings.json"
    claude_code.init(p)
    seen = _record_blank_step(monkeypatch, p)
    claude_code.uninstall(p)
    assert seen[0]["env"] == {claude_code.ENV_KEY: ""}
    assert json.loads(p.read_text()) == {}


def test_nothing_of_ours_means_no_wait(tmp_path, monkeypatch):
    p = tmp_path / "settings.json"
    p.write_text(json.dumps({"env": {"HTTPS_PROXY": "http://corp:8080"}}))
    seen = _record_blank_step(monkeypatch, p)
    claude_code.uninstall(p)
    claude_code.uninstall(tmp_path / "missing.json")
    assert seen == [] and json.loads(p.read_text())["env"] == {"HTTPS_PROXY": "http://corp:8080"}


def test_switching_doors_blanks_the_old_one_for_open_chats(tmp_path, monkeypatch):
    p = tmp_path / "settings.json"
    claude_code.init(p, system=True)
    seen = _record_blank_step(monkeypatch, p)
    claude_code.init(p)                                  # door off -> API door
    assert seen[0]["env"][claude_code.PROXY_KEY] == "" and seen[0]["env"][claude_code.CA_KEY] == ""
    env = json.loads(p.read_text())["env"]
    assert claude_code.PROXY_KEY not in env and env[claude_code.ENV_KEY] == config.base_url()
    seen.clear()
    claude_code.init(p, system=True)                     # and back
    assert seen[0]["env"][claude_code.ENV_KEY] == ""
    assert claude_code.ENV_KEY not in json.loads(p.read_text())["env"]


def test_ctrl_c_during_the_wait_still_leaves_the_clean_file(tmp_path, monkeypatch):
    import pytest

    p = tmp_path / "settings.json"
    claude_code.init(p, system=True)

    def interrupted(_s):
        raise KeyboardInterrupt

    monkeypatch.setattr(time, "sleep", interrupted)
    with pytest.raises(KeyboardInterrupt):
        claude_code.uninstall(p)
    assert json.loads(p.read_text()) == {}
