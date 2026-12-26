"""#41 (owner 2026-11-22): `omna status` is for a client — short, plain, no
fact said twice, never claims protection that is not there, fits 80 columns.
Wording from a fresh client read-through of the real screens. The full
technical screen is `omna status --details`."""
import time

import pytest

from omna_plugin import cli, pause, receipts
from omna_plugin.cli import main


def _h(**kw):
    base = {"ok": True, "smart": True, "smart_models": ["compact"], "restore_secrets": True,
            "requests_this_run": 0, "extension_last_seen": time.time() - 5, "extension_version": "1.1.0",
            "doors": {"api": True, "system": True, "deep": False}}
    base.update(kw)
    return base


@pytest.fixture
def mac(monkeypatch):
    monkeypatch.setattr(cli, "_health", lambda port, **k: _h())
    monkeypatch.setattr(cli, "_mac_apps_route", lambda: ("Wi-Fi", True))
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": True, "hook": True, "file": "x"})
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    monkeypatch.setattr(cli.continue_dev, "detected", lambda: False)


def _first(out):
    return next(ln.strip() for ln in out.splitlines() if ln.strip())


def _out(capsys, *args):
    assert main(["status", *args]) == 0
    return capsys.readouterr().out


def test_all_covered_short_plain_and_fits_80_columns(mac, capsys):
    out = _out(capsys)
    lines = [l for l in out.splitlines() if l.strip()]
    assert lines[0] == "  Omna is on."
    assert max(len(l) for l in out.splitlines()) <= 80, max(out.splitlines(), key=len)
    for jargon in ("doors:", "style:", "fingerprint", "registry:", "chrome link", "proxy:", "engine ", "values"):
        assert jargon not in out, jargon
    assert "✓ Your whole Mac is protected" in out and "✓ The Omna Chrome extension is connected" in out
    from omna_plugin.proxy import __version__
    assert "omna status --details" in lines[-1] and __version__ not in out      # no version number (owner 2026-12-25)


def test_no_fact_said_twice(mac, capsys):
    out = _out(capsys).lower()
    assert out.count("privacy filter") <= 1 and out.count("your whole mac is protected") == 1
    assert out.count("what leaves") + out.count("sends to ai") <= 1


def test_the_headline_names_what_is_not_protected(mac, monkeypatch, capsys):
    # #38: the owner's Wi-Fi had Mac-wide masking off; the headline said "is on".
    monkeypatch.setattr(cli, "_mac_apps_route", lambda: ("Wi-Fi", False))
    out = _out(capsys)
    assert _first(out) == "Omna is on, but 1 thing is not protected."
    assert "✗ Not protected" in out and "Mac apps           Not connected on Wi-Fi" in out and "whole Mac is protected" not in out
    assert "To fix:" in out and "omna init   (asks for your Mac password)" in out


def test_nothing_covered_is_not_called_on(mac, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_health", lambda port, **k: _h(extension_last_seen=None, doors={"api": True, "system": False}))
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": False, "hook": False, "file": "x"})
    out = _out(capsys)
    assert _first(out) == "Omna is running, but nothing is protected yet."
    assert "✓ Your" not in out and "Still protected" not in out
    # one fix line for both, naming every step that is really needed (read-through 2)
    assert out.count("omna init") == 1 and "omna stop && omna start -d" in out
    assert "Switched off in Omna" not in out


def test_chrome_not_connected_fits_and_says_both_cases(mac, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_health", lambda port, **k: _h(extension_last_seen=None))
    out = _out(capsys)
    assert "○ The Omna Chrome extension is not connected" in out and "chromewebstore.google.com" in out
    assert "✓ The Omna Chrome" not in out and "Quit Chrome and open it again" in out
    assert max(len(l) for l in out.splitlines()) <= 80


def test_off_says_so_and_claims_nothing(mac, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_health", lambda port, **k: None)
    out = _out(capsys)
    assert _first(out) == "Omna is OFF. Nothing is masked."
    assert "exactly as you wrote it" in out and "Claude Code" in out and "omna start -d" in out
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": False, "hook": False, "file": "x"})
    assert "Claude Code" not in _out(capsys)                 # never set up: it keeps working
    assert "only the masked message" not in out and "✓" not in out


def test_after_a_stop_status_agrees_with_stop_claude_code_goes_unmasked(mac, monkeypatch, capsys):
    """Reviewer F04 (2026-12-12): `omna stop` says Claude Code now goes to the AI UNMASKED (its
    settings are blanked), but `omna status` said "will not work" — two stories."""
    monkeypatch.setattr(cli, "_health", lambda port, **k: None)
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": True, "paused": True, "hook": True, "file": "x"})
    out = _out(capsys)
    assert "will not work" not in out
    assert "Claude Code still works, but unmasked" in out


def test_stopped_proxy_says_off_and_points_to_start(mac, monkeypatch, capsys):
    # #45: `omna status` when the proxy is stopped — the not-running state.
    monkeypatch.setattr(cli, "_health", lambda port, **k: None)
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": False, "hook": False, "file": "x"})
    out = _out(capsys)
    assert _first(out) == "Omna is OFF. Nothing is masked."
    assert "7788" not in out
    assert "running on port" not in out.lower()
    assert "omna start" in out
    assert "✓" not in out
    assert max(len(line) for line in out.splitlines()) <= 80


def test_a_pause_that_is_over_is_not_shown_as_0_minutes(mac, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_health", lambda port, **k: None)
    pause.begin("menubar", now=time.time() - 3600)          # 15-minute pause, an hour ago
    out = _out(capsys)
    assert "0 more minutes" not in out
    assert "pause ended at" in out and "Omna is not running" in out and "omna start -d" in out


def test_a_pause_says_it_comes_back_by_itself(mac, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_health", lambda port, **k: None)
    pause.begin("menubar")
    out = _out(capsys)
    assert _first(out) == "Omna is paused for 15 more minutes. Nothing is masked."
    monkeypatch.setattr(cli, "_menu_bar_running", lambda: True)
    assert "turns back on by itself at" in _out(capsys)
    monkeypatch.setattr(cli, "_menu_bar_running", lambda: False)
    out = _out(capsys)
    assert "will not turn back on by itself" in out and "omna start -d" in out


def test_until_resumed_says_paused_and_that_claude_code_works(mac, capsys):
    """Row 38 (1.18 review): "Until resumed" was shown as "Omna is OFF ... Claude Code will not
    work", while Omna keeps running and forwards everything as it is (Claude Code works)."""
    pause.begin("menubar", seconds=None)
    out = _out(capsys)
    assert _first(out) == "Omna is paused until you resume it. Nothing is masked."
    assert "OFF" not in out and "will not work" not in out
    assert "exactly as you wrote it" in out and "omna start -d" in out
    assert max(len(l) for l in out.splitlines()) <= 80


def test_today_counts_each_private_detail_once(mac, capsys):
    from datetime import date
    today = date.today().isoformat() + "T10:00:00"
    f = lambda fps: [{"entity": "EMAIL", "n": len(fps), "fp": fps}]          # noqa: E731
    receipts.append({"ts": today, "app": "claude", "masked": {"EMAIL": 2}, "finds": f(["a1", "b2"])})
    receipts.append({"ts": today, "app": "claude", "masked": {"EMAIL": 2}, "finds": f(["a1", "b2"])})   # a long chat sends them again
    out = _out(capsys)
    assert "2 messages went to AI" in out and "2 private details were hidden" in out
    assert "refused" not in out


def test_proof_in_plain_words(mac, capsys):
    out = _out(capsys)
    assert "Proof: nothing yet" in out                                   # no receipts
    receipts.append({"ts": "2026-11-21T10:00:00-0500", "masked": {}})
    out = _out(capsys)
    assert "none changed ✓" in out


def test_a_broken_proof_says_when_and_that_masking_still_works(mac, capsys):
    receipts.append({"ts": "2026-11-21T15:15:56-0500", "masked": {}})
    p = receipts.config.receipts_path()
    lines = p.read_text().splitlines()
    receipts.append({"ts": "2026-11-21T15:16:00-0500", "masked": {}})
    lines = p.read_text().splitlines()
    p.write_text("\n".join([lines[0], lines[0], lines[1], lines[1]]) + "\n")   # each written twice: #40
    out = _out(capsys)
    assert "none changed" not in out and "! 2 of 4 records don't check out" in out and "Nov 21, 3:15 PM" in out
    assert "All others do. Masking still works." in out and "broken" not in out
    assert max(len(l) for l in out.splitlines()) <= 80
    det = _out(capsys, "--details")
    assert "2 of 4 records don't check out" in det                       # both screens agree


def test_details_keeps_the_full_screen(mac, capsys):
    out = _out(capsys, "--details")
    for part in ("Fast masking", "Smart masking", "How Omna masks", "Connected", "Your lists", "Records", "Apps today", "What leaves this Mac"):
        assert part in out, part


def test_init_turns_mac_apps_back_on(monkeypatch):
    from omna_plugin.policy import Policy
    pol = Policy.load(); pol.doors["system"] = False; pol.save()
    cli._system_door_on()
    assert Policy.load().doors["system"] is True


def test_privacy_filter_off_reads_as_normal(mac, capsys):
    out = _out(capsys)
    assert "OpenAI privacy filter:  OFF. Better at names, but slower." in out and "NOT working" not in out


def test_footer_says_content_never_reaches_omna(capsys, monkeypatch, tmp_path):
    """Owner decision G (2026-11-22): "Nothing goes to Omna" is untrue since the
    install count and daily counts go to omna.dev. The footer says what is true:
    the person's content never reaches Omna."""
    import inspect
    from omna_plugin import cli

    src = inspect.getsource(cli)
    assert "Nothing goes to Omna" not in src
    assert src.count("Your content never reaches Omna.") >= 2   # status and status --details


def test_on_linux_status_and_forget_never_say_mac_or_keychain(mac, monkeypatch, capsys):
    """Reviewer B26 (2026-12-12): Linux output said "this Mac", "Mac password" and "Keychain"."""
    monkeypatch.setattr(cli.sys, "platform", "linux")
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": False, "hook": False, "file": "x"})
    out = _out(capsys)
    assert "To fix:\n          omna init\n" in out and "Mac" not in out
    assert main(["forget"]) == 0
    assert "Keychain" not in capsys.readouterr().out


def test_after_an_uninstall_status_points_to_omna_init_not_only_start(mac, monkeypatch, capsys):
    """Reviewer F20 (2026-12-12): after `omna uninstall`, status said "To turn it on: omna start -d",
    which starts the proxy but never reconnects Claude Code."""
    monkeypatch.setattr(cli, "_health", lambda port, **k: None)
    monkeypatch.setattr(cli.claude_code, "status", lambda f: {"wired": False, "hook": False, "file": "x"})
    out = _out(capsys)
    assert "omna init" in out and "omna start -d" in out
