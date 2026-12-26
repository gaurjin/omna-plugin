"""Owner 2026-12-25: every command prints a screen as easy to read as the
welcome screen: an empty line first, everything set in from the edge, one topic
per block, commands in colour, nothing wider than 80 characters, no "omna:" in
front of a sentence and no backticks. Saved to a file or piped: no colour codes."""
import io
import os
import pwd
import re
import time

import pytest

from omna_plugin import cli, config, receipts
from omna_plugin.cli import main

ANSI = re.compile(r"\033\[[0-9;]*m")


class Tty(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def machine(monkeypatch):
    """A Mac with Omna on; nothing here restarts, opens or changes anything real."""
    real = pwd.getpwuid(os.getuid()).pw_dir     # a copy of this outside tests/ has no throwaway home (2026-12-25)
    assert not str(config.home()).startswith(real), "this would run on the real Omna"
    monkeypatch.delenv("PLAIN", raising=False)
    monkeypatch.setattr(cli, "_health", lambda port, **k: {
        "ok": True, "smart": False, "smart_models": [], "requests_this_run": 2344, "plugin": None, "engine": "1.22.0",
        "extension_last_seen": time.time() - 5, "extension_version": "1.22", "ocr": True,
        "doors": {"api": True, "system": True, "deep": False}})
    monkeypatch.setattr(cli, "_mac_apps_route", lambda: ("Wi-Fi", True))
    monkeypatch.setattr(cli, "_who_answers", lambda port: "omna")
    monkeypatch.setattr(cli, "_restart_daemon", lambda *a, **k: True)
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {
        "wired": True, "hook": True, "file": "~/.claude/settings.json", "via_system": True, "base_url": None})
    monkeypatch.setattr(cli.claude_code, "unprotected_sessions", lambda port: [])
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    monkeypatch.setattr(cli.continue_dev, "detected", lambda: False)
    monkeypatch.setattr("webbrowser.open", lambda url: True)
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    f = lambda k, layer="L1": [{"entity": k, "n": 1, "fp": ["a" + k], "layer": layer}]     # noqa: E731
    for app, host, kind in (("claude", "api.anthropic.com", "PERSON"), ("Google Chrome", "gemini.google.com", "EMAIL"),
                            ("Claude", "claude.ai", "BANK_ACCOUNT")):
        receipts.append({"ts": now, "door": "system", "app": app, "host": host, "status": 200, "ms": 900, "mask_ms": 50,
                         "bytes_in": 10, "masked": {kind: 1}, "finds": f(kind), "masking": "fast"})
    receipts.append({"ts": now, "door": "system", "app": "claude", "host": "api.anthropic.com", "status": 0,
                     "note": "tls-refused"})


SCREENS = [
    "help", "help all", "status", "status --details", "log", "log --verify", "report", "style", "style tokens",
    "style realistic", "smart", "smart on", "smart off", "privacy-filter", "privacy-filter on", "privacy-filter off",
    "tool-calls", "tool-calls secrets on", "tool-calls secrets off", "categories", "categories off PHONE",
    "categories on PHONE", "allow Acme", "mask-always Falcon", "forget", "enroll", "enroll --org Acme --dept eng",
    "enroll --forget", "tools", "enable cursor", "disable cursor", "apps", "bypass app Safari", "mask app Safari",
    "capture app Notes", "hosts", "hosts add ai.example.com", "hosts remove ai.example.com", "crash", "crash --never",
    "crash --clear", "verify-model", "tls", "tls strict", "tls default", "tls unpin x.example.com", "version",
    "dashboard", "mappings", "receipts", "start -d", "stop",
]


@pytest.mark.parametrize("line", SCREENS)
def test_the_screen_is_easy_to_read(machine, monkeypatch, line):
    out, err = Tty(), Tty()
    monkeypatch.setattr("sys.stdout", out)
    monkeypatch.setattr("sys.stderr", err)
    main(line.split())
    raw = out.getvalue() + err.getvalue()
    lines = ANSI.sub("", raw).splitlines()
    assert "\033[" in raw, "no colour on a real screen"
    assert lines[0] == "" and lines[-1] == "", "no room around the screen"
    for ln in lines:
        assert len(ln) <= 80, f"{len(ln)} wide: {ln}"
        assert not ln or ln.startswith("  "), f"stuck to the edge: {ln!r}"
        assert "`" not in ln and "omna: " not in ln, ln
    assert not any(a == b == "" for a, b in zip(lines, lines[1:])), "two empty lines in a row"


@pytest.mark.parametrize("line", SCREENS)
def test_piped_it_has_no_colour_codes(machine, capsys, line):
    main(line.split())
    got = capsys.readouterr()
    assert "\033[" not in got.out + got.err


def test_every_command_is_checked_here_or_named_with_its_reason():
    elsewhere = {
        "mask": "prints the masked text itself, to be piped or pasted",
        "ensure": "silent: Claude Code runs it before a chat",
        "restart-worker": "internal, silent",
        "menubar": "opens the icon, prints nothing",
        "init": "tests/test_cli.py: needs a Mac password",
        "uninstall": "tests/test_uninstall_removes_the_program.py",
        "welcome": "tests/test_welcome_screen.py",
    }
    seen = {s.split()[0] for s in SCREENS} | set(elsewhere)
    assert set(cli.all_commands()) <= seen, set(cli.all_commands()) - seen
