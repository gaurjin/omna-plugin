"""Omna 1.20, bug 4: `claude --setting-sources project` never reads
~/.claude/settings.json, so the lines that send Claude Code through Omna are
skipped and what it sends goes out unmasked. An Agent SDK app can start Claude
Code the same way (an empty list). Checked live on Claude Code 2.1.353.

Omna cannot hide that from a user-level install, so `omna status` must not
call Claude Code protected while such a session is open: it names the session
and the fix. A session that is sent through Omna another way (its own
environment, or the project's settings file) gets no warning."""
import json
import subprocess
import sys
import time

import pytest

from omna_plugin import claude_code, cli
from omna_plugin.cli import main

PID = 99999999          # higher than any real process number, so /proc has nothing for it


def _h(**kw):
    base = {"ok": True, "smart": True, "smart_models": ["compact"], "restore_secrets": True,
            "requests_this_run": 0, "extension_last_seen": time.time() - 5, "extension_version": "1.1.0",
            "doors": {"api": True, "system": True, "deep": False}}
    base.update(kw)
    return base


@pytest.fixture
def on(monkeypatch):
    """Omna is running and Claude Code is set up the usual way."""
    monkeypatch.setattr(cli, "_health", lambda port, **k: _h())
    monkeypatch.setattr(cli, "_mac_apps_route", lambda: ("Wi-Fi", True))
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": True, "hook": True, "file": "x"})
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    monkeypatch.setattr(cli.continue_dev, "detected", lambda: False)


def _running(monkeypatch, *commands):
    """Pretend these programs are running on this computer."""
    listing = "".join(f"{PID + i} {c}\n" for i, c in enumerate(commands))
    monkeypatch.setattr(claude_code, "_own_processes", lambda: listing, raising=False)


def _first(out):
    return next(ln.strip() for ln in out.splitlines() if ln.strip())


def _status(capsys, *args):
    assert main(["status", *args]) == 0
    return capsys.readouterr().out


# ---------------------------------------------------------------- omna status

def test_status_names_a_session_that_skips_user_settings(on, monkeypatch, capsys):
    _running(monkeypatch, "claude", "claude --setting-sources project -p hello")
    out = _status(capsys)
    assert _first(out) == "Omna is on, but 1 thing is not protected." and "1 Claude Code session" in out
    assert "✓ Still protected\n      Claude Code" in out                        # the ordinary sessions still are
    assert "--setting-sources project" in " ".join(out.split()) and "NOT masked" in " ".join(out.split())
    assert f"process {PID + 1}" in " ".join(out.split())
    assert "ANTHROPIC_BASE_URL=http://127.0.0.1:7788 claude\n" in out and "Restart it like this:" in out
    assert "add user to its" in out.split("To fix:")[1]      # the other way: add user to the list
    assert "whole Mac is protected" not in out
    assert max(len(l) for l in out.splitlines()) <= 80, max(out.splitlines(), key=len)


def test_status_counts_sessions_an_sdk_started_with_no_sources(on, monkeypatch, capsys):
    # An Agent SDK app can pass an empty list: `--setting-sources ""`.
    _running(monkeypatch, "claude --output-format stream-json --setting-sources  --input-format stream-json",
             "node /opt/app/node_modules/@anthropic-ai/claude-agent-sdk/cli.js --setting-sources=local")
    out = _status(capsys)
    assert _first(out) == "Omna is on, but 1 thing is not protected." and "2 Claude Code sessions" in out
    assert f"processes {PID}, {PID + 1}" in " ".join(out.split()) and "NOT masked" in " ".join(out.split())
    assert max(len(l) for l in out.splitlines()) <= 80, max(out.splitlines(), key=len)


def test_status_details_names_the_session_too(on, monkeypatch, capsys):
    _running(monkeypatch, "claude --setting-sources project")
    out = _status(capsys, "--details")
    out = " ".join(out.split())
    assert "✗ 1 open Claude Code session is NOT masked" in out and "--setting-sources project" in out and f"process {PID}" in out
    assert "ANTHROPIC_BASE_URL=http://127.0.0.1:7788" in out


def test_ordinary_sessions_get_no_warning(on, monkeypatch, capsys):
    _running(monkeypatch, "claude", "claude --resume", "claude --setting-sources user,project",
             "claude --setting-sources=user", "/opt/claude-code/bin/claude mcp serve --port 28471",
             "grep -r --setting-sources project docs", "vim notes-on-claude.md")
    out = _status(capsys)
    assert _first(out) == "Omna is on."
    assert "NOT masked" not in out and "--setting-sources" not in out
    assert "NOT masked" not in _status(capsys, "--details")


def test_no_second_warning_while_omna_is_off(on, monkeypatch, capsys):
    # Off already says nothing is masked; the session line would say it twice.
    monkeypatch.setattr(cli, "_health", lambda port, **k: None)
    _running(monkeypatch, "claude --setting-sources project")
    out = _status(capsys)
    assert _first(out) == "Omna is OFF. Nothing is masked." and "--setting-sources" not in out


# ---------------------------------------------------------------- which sessions

@pytest.mark.parametrize("command, skipped", [
    ("claude", None),
    ("claude --setting-sources user", None),
    ("claude --setting-sources project,user,local", None),
    ("claude --setting-sources project", "project"),
    ("claude --setting-sources=project,local", "project,local"),
    ("claude --setting-sources local -p hi", "local"),
    ("claude --setting-sources  -p hi", ""),            # an empty value, as `ps` shows it
    ("claude -p hi --setting-sources", ""),
])
def test_which_setting_sources_leave_user_settings_out(command, skipped):
    assert claude_code.skipped_sources(command.split()) == skipped


def test_a_session_sent_through_omna_another_way_is_not_flagged(monkeypatch, tmp_path):
    wired = tmp_path / "wired"                    # `omna init --project` was run here
    (wired / ".claude").mkdir(parents=True)
    (wired / ".claude" / "settings.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:7788"}}))
    local = tmp_path / "local"                    # only the local file has it: `project` does not read that one
    (local / ".claude").mkdir(parents=True)
    (local / ".claude" / "settings.local.json").write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:7788"}}))
    plain = tmp_path / "plain"
    plain.mkdir()
    facts = {
        1: ({"ANTHROPIC_BASE_URL": "http://127.0.0.1:7788"}, plain),                       # started with Omna's address
        2: ({"HTTPS_PROXY": claude_code._door_url()}, plain),                               # started through the Mac-wide door
        3: ({}, wired),                                                                      # the project file sends it to Omna
        4: ({}, local),
        5: ({}, plain),
        6: ({"ANTHROPIC_BASE_URL": "https://api.anthropic.com"}, plain),
        7: ({}, None),                                                                       # folder unknown: not proven safe
        8: ({"ANTHROPIC_BASE_URL": "http://localhost:7788/"}, plain),                       # Omna, spelled another way
        9: ({"ANTHROPIC_BASE_URL": "http://127.0.0.1:4000"}, plain),                        # their own gateway is not Omna
    }
    monkeypatch.setattr(claude_code, "_process", lambda pid, command: (command.split(), *facts[pid]), raising=False)
    listing = "".join(f"{pid} claude --setting-sources project\n" for pid in facts)
    assert [s["pid"] for s in claude_code.unprotected_sessions(listing)] == [4, 5, 6, 7, 9]
    assert claude_code.unprotected_sessions(listing)[0]["sources"] == "project"


def test_a_real_running_session_is_found_and_read(tmp_path):
    """No fake list here: a real program called `claude`, started the way the
    bug report starts it, is found in this computer's own process list — and
    is left alone once it is started with Omna's address."""
    exe = tmp_path / "claude"
    exe.symlink_to(sys.executable)                # a stand-in program named claude that just waits
    args = [str(exe), "-I", "-S", "-c", "import time; time.sleep(60)", "--setting-sources", "project"]
    bare = subprocess.Popen(args, cwd=tmp_path, env={"PATH": "/usr/bin:/bin"})
    sent = subprocess.Popen(args, cwd=tmp_path, env={"PATH": "/usr/bin:/bin", "ANTHROPIC_BASE_URL": "http://127.0.0.1:7788"})
    try:
        time.sleep(0.5)
        if bare.poll() is not None or sent.poll() is not None:
            pytest.skip("this Python cannot be started under another name")
        shown = claude_code._ps("-ww", "-o", "command=", "-p", str(bare.pid))
        if shown and not shown.startswith(str(exe)):
            pytest.skip("this Python cannot be started under another name")
        found = {s["pid"]: s for s in claude_code.unprotected_sessions(claude_code._ps("-xww", "-o", "pid=,command="))}
        assert bare.pid in found and found[bare.pid]["sources"] == "project"
        assert sent.pid not in found
    finally:
        bare.kill(), sent.kill()
        bare.wait(), sent.wait()
