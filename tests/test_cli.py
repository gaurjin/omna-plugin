import pytest
from tests.test_vault import fake_keychain  # noqa: F401 — fixture (decision 17 check)

from omna_plugin.cli import main
from omna_plugin.cli import _restart_daemon as _real_restart_daemon  # captured before the autouse fixture below can patch it
from omna_plugin.policy import Policy
from omna_plugin import cli as _cli_module
_real_hand_off_restart = getattr(_cli_module, "_hand_off_restart", None)  # captured before the autouse fixture below can patch it


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture(autouse=True)
def no_restart(monkeypatch):
    """Every policy-changing command calls _restart_daemon; never let it touch
    launchd/subprocess for real during a test — see the safety rule in the task."""
    calls = []
    monkeypatch.setattr("omna_plugin.cli._restart_daemon", lambda a=None, **kw: calls.append((a, kw)))
    return calls


@pytest.fixture(autouse=True)
def restart_in_this_process(monkeypatch):
    """#34b: a real restart is handed to a separate helper process. The tests
    of the restart's own steps run those steps right here instead; the
    hand-off itself is tested on its own (see _real_hand_off_restart)."""
    from omna_plugin import cli
    monkeypatch.setattr("omna_plugin.cli._hand_off_restart", cli._restart_here)


@pytest.fixture(autouse=True)
def _continue_not_detected(monkeypatch):
    # Same regression class as aider/codex/vscode (2026-09-19): continue_dev's
    # paths are real per-tool dotfiles under Path.home(), not OMNA_HOME —
    # never let a test touch this machine's actual ~/.continue for real.
    monkeypatch.setattr("omna_plugin.cli.continue_dev.detected", lambda: False)


def test_mask_command(capsys):
    assert main(["mask", "key AKIAIOSFODNN7EXAMPLE mail a@example.com", "--counts"]) == 0
    out, err = capsys.readouterr()
    assert "[SECRET_AWS_KEY_1]" in out and "AKIAIOSFODNN7EXAMPLE" not in out and "a@example.com" not in out
    assert "1 AWS key" in err and "1 email" in err


def test_mask_explain_lists_every_catch(capsys):
    # #190: every catch, with the layer that found it and whether a checksum
    # proved it. The masked text on stdout stays exactly what it is today.
    assert main(["mask", "card 4111 1111 1111 1111 and mail a@example.com", "--explain"]) == 0
    out, err = capsys.readouterr()
    assert out.strip() == "card [FINANCIAL_1] and mail [EMAIL_1]"
    assert "Caught" in err
    assert "Card number" in err and "its check digits are right" in err
    assert "Email address" in err and "hidden by fast masking" in err


def test_mask_explain_says_why_a_value_was_left_alone(capsys):
    # #190, the other half: a value the person expected hidden comes back as it
    # is, and the reason is one they can act on (here, their own Never hide list).
    main(["allow", "a@example.com"])
    capsys.readouterr()
    assert main(["mask", "mail a@example.com", "--explain"]) == 0
    out, err = capsys.readouterr()
    assert out.strip() == "mail a@example.com"
    assert "Left alone" in err
    assert "'a@example.com' is in your Never hide list" in " ".join(err.split())


def test_mask_from_stdin(capsys, monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("ssn 123-45-6789\n"))
    assert main(["mask", "-"]) == 0
    out, _ = capsys.readouterr()
    assert "123-45-6789" not in out and out.endswith("\n")


def test_allow_then_mask(capsys):
    main(["allow", "a@example.com"])
    capsys.readouterr()
    main(["mask", "mail a@example.com"])
    out, _ = capsys.readouterr()
    assert out.strip() == "mail a@example.com"


def test_version_and_log_empty(capsys):
    assert main(["version"]) == 0
    assert "omna-plugin" in capsys.readouterr()[0]
    assert main(["log"]) == 0
    assert "No records yet" in capsys.readouterr()[0]
    assert main(["log", "--verify"]) == 0


# ---------------------------------------------------------------- tools (Task 9)

def test_tools_empty_by_default_shows_claude_code(capsys):
    assert main(["tools"]) == 0
    out, _ = capsys.readouterr()
    assert "claude-code" in out and "on" in out


def test_enable_and_disable_claude_code_calls_claude_code_init_and_uninstall(monkeypatch, no_restart):
    calls = []
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: calls.append(("init", path, port)) or {"backup": None})
    monkeypatch.setattr("omna_plugin.claude_code.uninstall", lambda path: calls.append(("uninstall", path)) or {"env": True, "hook": True})

    assert main(["enable", "claude-code"]) == 0
    assert Policy.load().tools["claude-code"] == "on"
    assert calls and calls[-1][0] == "init"
    assert no_restart, "enable must call _restart_daemon"

    assert main(["disable", "claude-code"]) == 0
    assert Policy.load().tools["claude-code"] == "off"
    assert calls[-1][0] == "uninstall"


def test_enable_an_unrecognised_tool_only_touches_policy(monkeypatch, no_restart):
    # A tool name omna doesn't specifically wire (e.g. Cursor) is policy-only.
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call init for cursor")))
    monkeypatch.setattr("omna_plugin.claude_code.uninstall", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call uninstall for cursor")))
    assert main(["enable", "cursor"]) == 0
    assert Policy.load().tools["cursor"] == "on"
    assert main(["disable", "cursor"]) == 0
    assert Policy.load().tools["cursor"] == "off"


def test_enable_aider_or_codex_refuses_when_not_on_path(monkeypatch, capsys):
    # Real regression: this used to write straight to the developer's actual
    # ~/.aider.conf.yml and ~/.env with no shutil.which() guard and no way to
    # sandbox real per-tool dotfiles the way OMNA_HOME sandboxes Omna's own
    # state — reproduced live on 2026-09-19, confirmed no data was lost, this
    # test is what should have caught it.
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: None)
    monkeypatch.setattr("omna_plugin.aider.init", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not touch real dotfiles")))
    monkeypatch.setattr("omna_plugin.codex.init", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not touch real dotfiles")))

    assert main(["enable", "aider"]) == 1
    assert "was not found on" in capsys.readouterr().out
    assert Policy.load().tools.get("aider") != "on"

    assert main(["enable", "codex"]) == 1
    assert "was not found on" in capsys.readouterr().out
    assert Policy.load().tools.get("codex") != "on"


def test_codex_inside_the_chatgpt_app_is_connected_without_a_codex_command(monkeypatch, tmp_path, capsys):
    """The ChatGPT app (26.1218) is Codex and adds no `codex` command: init, enable
    and status must find it anyway."""
    from omna_plugin import codex, config
    app = tmp_path / "ChatGPT.app" / "codex-cli"
    app.mkdir(parents=True)
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: None)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    monkeypatch.setattr("omna_plugin.codex.APP", app)
    main(["status", "--details"])
    line = " ".join(capsys.readouterr().out.split("Connected\n", 1)[1].split("\n\n", 1)[0].split())
    assert "Codex Not connected" in line and "omna enable codex" in line, line
    _cli_module._auto_wire_other_tools(config.DEFAULT_PORT)
    out = capsys.readouterr().out
    assert "Codex is connected" in out and "reopen" in out
    assert codex.status(codex.settings_file())["routed"]
    codex.uninstall(codex.settings_file())
    assert main(["enable", "codex"]) == 0
    assert codex.status(codex.settings_file())["base_url"] == f"{config.base_url(config.DEFAULT_PORT)}/v1"


def test_every_screen_that_changes_codex_says_to_reopen_the_chatgpt_app(monkeypatch, tmp_path_factory, home, capsys):
    """The ChatGPT app reads Codex's settings only when it starts: until it is quit and
    reopened it sends unmasked (after enable) or to an address nobody answers (after
    disable, stop, uninstall). Every one of those screens has to say so."""
    from omna_plugin import codex, config
    app = tmp_path_factory.mktemp("apps") / "ChatGPT.app" / "codex-cli"   # not in Omna's folder: uninstall deletes that
    app.mkdir(parents=True)
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: None)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    monkeypatch.setattr("omna_plugin.codex.APP", app)
    monkeypatch.setattr("sys.platform", "linux")       # no Mac-wide steps in a test
    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()))
    reopen = "Quit the ChatGPT app and reopen it."

    def screen(*words):
        assert main(list(words)) == 0
        return " ".join(capsys.readouterr().out.split())

    assert reopen in screen("enable", "codex")
    assert reopen in screen("disable", "codex")
    # setup without the Mac-wide part shows no "restart your AI apps" line, so it says this one
    out = screen("init", "--no-system")
    assert "quit the ChatGPT app and reopen it" in out and codex.status(codex.settings_file())["ours"]
    config.pid_path().write_text("4242")
    assert "The ChatGPT app and other coding tools cannot connect until Omna is back on." in screen("stop")
    out = screen("uninstall")
    assert "Codex settings put back" in out and reopen in out


def test_codex_settings_omna_cannot_read_never_stop_a_screen(monkeypatch, tmp_path_factory, home, capsys):
    """Codex's settings file is not text Omna can read: `omna stop` still says that
    Omna is OFF, and the setup and the uninstall still finish."""
    from omna_plugin import codex, config
    app = tmp_path_factory.mktemp("apps") / "ChatGPT.app" / "codex-cli"
    app.mkdir(parents=True)
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: None)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    monkeypatch.setattr("omna_plugin.codex.APP", app)
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()))
    codex.settings_file().parent.mkdir(parents=True, exist_ok=True)
    codex.settings_file().write_bytes(b'model = "\xff\xfe"\n')
    assert main(["init", "--no-system"]) == 0
    assert "Codex could not be connected" in capsys.readouterr().out
    config.pid_path().write_text("4242")
    assert main(["stop"]) == 0
    assert "Omna is OFF. Nothing is masked." in " ".join(capsys.readouterr().out.split())
    assert main(["uninstall"]) == 0


def test_no_word_about_the_chatgpt_app_on_a_computer_without_it(monkeypatch, home, capsys):
    from omna_plugin import config
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: "/usr/bin/codex" if name == "codex" else None)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()))
    out = []
    for words in (["enable", "codex"], ["init", "--no-system"], ["stop"], ["uninstall"]):
        if words == ["stop"]:
            config.pid_path().write_text("4242")
        assert main(words) == 0
        out.append(capsys.readouterr().out)
    assert "ChatGPT app" not in "".join(out)
    assert "Other coding tools cannot connect until Omna is back on." in " ".join(out[2].split())


def test_enable_aider_and_codex_wire_when_on_path(monkeypatch):
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: f"/usr/local/bin/{name}")
    calls = []
    monkeypatch.setattr("omna_plugin.aider.init", lambda port: calls.append(("aider", port)) or {"problem": None})
    monkeypatch.setattr("omna_plugin.aider.problem", lambda port: None)
    monkeypatch.setattr("omna_plugin.codex.init", lambda path, port: calls.append(("codex", port)) or {"base_url": True})
    # `enable codex` reads Codex's config back to prove the wiring (finding 8);
    # never the real ~/.codex in a test.
    monkeypatch.setattr("omna_plugin.codex.status", lambda path: {"routed": True, "problem": None})

    assert main(["enable", "aider"]) == 0
    assert main(["enable", "codex"]) == 0

    assert ("aider", 7788) in calls
    assert ("codex", 7788) in calls
    assert Policy.load().tools["aider"] == "on"
    assert Policy.load().tools["codex"] == "on"


def test_enable_continue_says_when_it_is_not_protected(monkeypatch, capsys, tmp_path):
    from omna_plugin import continue_dev

    conf = tmp_path / "config.yaml"
    conf.write_text("models:\n  - name: Claude\n    provider: anthropic\n    apiBase: https://gateway.example.test\n")
    monkeypatch.setattr(continue_dev, "config_file", lambda: conf)
    monkeypatch.setattr("omna_plugin.cli.continue_dev.detected", lambda: True)
    assert main(["enable", "continue"]) == 0
    out = capsys.readouterr().out
    assert "continue is NOT protected" in out and "is ON" not in out


def test_enable_aider_says_when_it_is_not_protected(monkeypatch, capsys):
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: f"/usr/local/bin/{name}")
    monkeypatch.setattr("omna_plugin.aider.init", lambda port: {"problem": "Omna cannot read your own address."})
    assert main(["enable", "aider"]) == 0
    out = capsys.readouterr().out
    assert "aider is NOT protected" in out and "cannot read your own address" in out and "aider is ON" not in out


def test_disable_aider_and_codex_always_runs_even_when_not_on_path(monkeypatch):
    # Uninstall must work regardless of whether the tool is currently
    # installed, so someone can clean up after uninstalling the tool itself.
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: None)
    calls = []
    monkeypatch.setattr("omna_plugin.aider.uninstall", lambda: calls.append("aider"))
    monkeypatch.setattr("omna_plugin.codex.uninstall", lambda path: calls.append("codex"))

    assert main(["disable", "aider"]) == 0
    assert main(["disable", "codex"]) == 0

    assert calls == ["aider", "codex"]


def test_enable_continue_refuses_when_not_detected(monkeypatch, capsys):
    monkeypatch.setattr("omna_plugin.cli.continue_dev.detected", lambda: False)
    monkeypatch.setattr("omna_plugin.continue_dev.init", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not touch real config")))

    assert main(["enable", "continue"]) == 1
    assert "Continue was not set up" in capsys.readouterr().out
    assert Policy.load().tools.get("continue") != "on"


def test_enable_continue_wires_when_detected(monkeypatch):
    monkeypatch.setattr("omna_plugin.cli.continue_dev.detected", lambda: True)
    calls = []
    monkeypatch.setattr("omna_plugin.continue_dev.init", lambda port: calls.append(("continue", port)) or {})
    monkeypatch.setattr("omna_plugin.continue_dev.status", lambda: {"wired": True})

    assert main(["enable", "continue"]) == 0

    assert ("continue", 7788) in calls
    assert Policy.load().tools["continue"] == "on"


def test_disable_continue_always_runs_even_when_not_detected(monkeypatch):
    monkeypatch.setattr("omna_plugin.cli.continue_dev.detected", lambda: False)
    calls = []
    monkeypatch.setattr("omna_plugin.continue_dev.uninstall", lambda: calls.append("continue"))

    assert main(["disable", "continue"]) == 0

    assert calls == ["continue"]


# ---------------------------------------------------------------- apps / bypass / mask app / capture

def test_apps_empty_says_so(capsys):
    assert main(["apps"]) == 0
    out, _ = capsys.readouterr()
    assert "Omna checks every app" in out and "skips Omna." not in out


def test_bypass_app_sets_policy(no_restart):
    assert main(["bypass", "app", "Cursor"]) == 0
    pol = Policy.load()
    assert pol.app_action("Cursor") == "bypass"
    assert pol.apps["Cursor"] == "bypass"
    assert no_restart


def test_mask_app_sets_policy_to_mask(no_restart):
    # First bypass, then flip it back to mask via the app-policy form of `omna mask`.
    main(["bypass", "app", "Claude"])
    assert main(["mask", "app", "Claude"]) == 0
    pol = Policy.load()
    assert pol.app_action("Claude") == "mask"


def test_mask_free_text_still_works_unchanged(capsys):
    # The pre-existing behavior test, kept verbatim, plus the exact same call
    # through the now-nargs="*" positional.
    assert main(["mask", "key AKIAIOSFODNN7EXAMPLE mail a@example.com", "--counts"]) == 0
    out, err = capsys.readouterr()
    assert "[SECRET_AWS_KEY_1]" in out and "AKIAIOSFODNN7EXAMPLE" not in out and "a@example.com" not in out
    assert "1 AWS key" in err and "1 email" in err


def test_mask_unquoted_multiword_text_starting_with_app_is_not_misrouted(capsys):
    # Regression: nargs="*" used to treat ANY len(args) >= 2 starting with "app" as
    # the app-policy form, so unquoted text like `omna mask app is down` silently set
    # a bogus app policy ("is" -> mask) instead of masking the text. Only an EXACT
    # 2-token ["app", NAME] now takes that branch; anything else falls through to
    # free-text masking (joined with spaces), which is always safe.
    assert main(["mask", "app", "is", "down"]) == 0
    out, _ = capsys.readouterr()
    assert out.strip() == "app is down"
    assert "is" not in Policy.load().apps


def test_capture_app_sets_deep_apps_and_deep_door(no_restart):
    assert main(["capture", "app", "Slack"]) == 0
    pol = Policy.load()
    assert "Slack" in pol.deep_apps
    assert pol.doors["deep"] is True


# ---------------------------------------------------------------- hosts

def test_hosts_list_shows_defaults(capsys):
    assert main(["hosts"]) == 0
    out, _ = capsys.readouterr()
    assert "api.anthropic.com" in out


def test_hosts_add_and_remove(no_restart):
    assert main(["hosts", "add", "example-ai.internal"]) == 0
    assert "example-ai.internal" in Policy.load().hosts
    assert main(["hosts", "remove", "example-ai.internal"]) == 0
    assert "example-ai.internal" not in Policy.load().hosts


# ---------------------------------------------------------------- init / uninstall now touch the Mac setup

def test_init_calls_mac_setup_apply_on_darwin_unless_no_system(monkeypatch, capsys):
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: {"backup": None})
    calls = []
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: calls.append(api_port) or {"sudo_rc": 0})

    assert main(["init"]) == 0
    assert calls == [7788]
    out, _ = capsys.readouterr()
    assert "Omna is active. Everything you send to AI from this Mac is masked." in out and "omna status" in out


def test_the_password_is_explained_before_the_mac_asks_for_it(monkeypatch, capsys):
    """User Behavior 1: "Before it asks, a plain sentence says why: so Omna can
    check messages going to AI." Typed by hand, `omna init` only said "to set up your Mac"."""
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: {"backup": None})
    said = []
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: said.append(1) or {"sudo_rc": 0})
    real = cli_module()._one_line
    monkeypatch.setattr(cli_module(), "_one_line", lambda *a: (said or real(*a)))
    assert main(["init"]) == 0
    before = " ".join(capsys.readouterr().out.split("Omna is active")[0].split())
    assert "your Mac password once, so it can check the messages going to AI" in before


def cli_module():
    from omna_plugin import cli
    return cli


def test_init_never_claims_mac_apps_protected_when_the_password_step_failed(monkeypatch, capsys):
    """#50 (2026-11-23): `omna init` run where sudo could not ask for the
    password (or the person cancelled it) printed "system proxy + certificate
    installed — every AI app on this Mac is masked". Nothing was installed."""
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: {"backup": None})
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: {"sudo_rc": 1})
    monkeypatch.setattr("omna_plugin.cli._mac_apps_route", lambda: ("Wi-Fi", False))   # never read this Mac's real network

    assert main(["init"]) == 1
    out, _ = capsys.readouterr()
    assert "certificate installed" not in out
    assert "every AI app on this Mac is masked" not in out
    assert "Everything you send to AI from this Mac is masked" not in out and "Omna is active" not in out
    assert "omna init" in out          # tells the person how to finish


def test_init_without_a_terminal_never_says_nothing_is_masked_when_omna_is_already_on(monkeypatch, capsys):
    """Row 37 (1.18 review): an AI agent ran the install line on a Mac where Omna was on;
    sudo had no terminal and init said "nothing is masked yet", which was false.
    Bug 3 (1.20): that is an update, not a failure — exit code 0, and nothing
    is left for the person to do in Terminal (tests/test_update_runs_new_version.py)."""
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: {"backup": None})
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: {"sudo_rc": 1})
    monkeypatch.setattr("omna_plugin.cli._mac_apps_route", lambda: ("Wi-Fi", True))   # set up before

    assert main(["init"]) == 0
    out, _ = capsys.readouterr()
    assert "nothing is masked" not in out
    assert "Omna stays as it was set up before" in out
    assert "Open the Terminal app" not in out


def test_init_no_system_skips_mac_setup_apply(monkeypatch, capsys):
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: {"backup": None})
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: (_ for _ in ()).throw(AssertionError("must not run Mac setup with --no-system")))

    assert main(["init", "--no-system"]) == 0
    out, _ = capsys.readouterr()
    # Claude Code only: it must not claim "everything from this Mac" (reviewer B26).
    assert "Omna is active for Claude Code and the other coding tools it found." in out and "Everything you send" not in out


def test_init_on_linux_never_says_mac(monkeypatch, capsys):
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: {"backup": None})
    assert main(["init"]) == 0
    out, _ = capsys.readouterr()
    assert "Mac" not in out and "Omna is active for Claude Code" in out


def test_uninstall_calls_mac_setup_revert(monkeypatch):
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.claude_code.uninstall", lambda path: {"env": False, "hook": False})
    calls = []
    monkeypatch.setattr("omna_plugin.mac.setup.revert", lambda: calls.append(True) or {"sudo_rc": 0})

    assert main(["uninstall"]) == 0
    assert calls == [True]


def test_uninstall_never_says_removed_while_the_proxy_or_certificate_is_still_there(monkeypatch, capsys):
    # #49 (owner, 2026-11-22): uninstall stopped partway, yet printed
    # "Mac: system proxy + certificate removed" — both were still on the Mac.
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.claude_code.uninstall", lambda path: {"env": False, "hook": False})
    monkeypatch.setattr("omna_plugin.mac.setup.revert",
                        lambda: {"sudo_rc": 1, "proxy_left": ["Wi-Fi"], "cert_left": True})

    assert main(["uninstall"]) == 1
    out = capsys.readouterr()[0]
    assert "Mac settings put back" not in out and "certificate removed" not in out
    assert 'sudo networksetup -setautoproxystate "Wi-Fi" off' in out
    assert 'sudo security delete-certificate -c "Omna Local Certificate Authority" /Library/Keychains/System.keychain' in out


def test_uninstall_says_removed_only_when_verified(monkeypatch, capsys):
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr("omna_plugin.claude_code.uninstall", lambda path: {"env": False, "hook": False})
    monkeypatch.setattr("omna_plugin.mac.setup.revert",
                        lambda: {"sudo_rc": 0, "proxy_left": [], "cert_left": False})

    assert main(["uninstall"]) == 0
    out = capsys.readouterr()[0]
    assert "Mac settings put back" in out and "Omna's certificate removed" in out


# ---------------------------------------------------------------- status shows doors / apps / refused

def test_status_shows_doors_apps_and_refused_lines(capsys, monkeypatch):
    from omna_plugin import receipts as receipts_mod
    from datetime import date

    pol = Policy.load()
    pol.set_app("Claude", "bypass")
    pol.save()

    today = date.today().isoformat() + "T00:00:00"
    receipts_mod.append({"ts": today, "app": "Google Chrome", "masked": {}})
    receipts_mod.append({"ts": today, "app": "Google Chrome", "masked": {}})
    receipts_mod.append({"ts": today, "app": "Claude", "masked": {}})
    receipts_mod.append({"ts": today, "app": "Claude Desktop", "host": "api.anthropic.com", "note": "tls-refused", "masked": {}})

    assert main(["status", "--details"]) == 0
    out, _ = capsys.readouterr()
    assert "These apps skip Omna, because you said so: Claude" in out
    assert "Apps that refused Omna today" in out and "Claude Desktop" in out and "api.anthropic.com" in out and "bypass app" in out


# ---------------------------------------------------------------- status extension line

def _fake_health(extension_last_seen, extension_version=None):
    return {
        "ok": True,
        "smart": False,
        "restore_secrets": True,
        "requests_this_run": 0,
        "extension_last_seen": extension_last_seen,
        "extension_version": extension_version,
    }


def test_status_shows_extension_connected_when_recently_seen(capsys, monkeypatch):
    # No CLI-output-testing pattern in this repo mocks `_health` directly elsewhere,
    # but it's the same monkeypatch-a-collaborator style as `no_restart`/`_continue_not_detected`
    # above, applied to the one function cmd_status calls to reach the proxy.
    now = 1_000_000.0
    monkeypatch.setattr("omna_plugin.cli.time.time", lambda: now)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: _fake_health(now - 5, "0.6.0"))

    assert main(["status", "--details"]) == 0
    out, _ = capsys.readouterr()
    assert "✓ Omna Chrome extension   version 0.6.0" in out


def test_status_shows_extension_not_connected_when_stale(capsys, monkeypatch):
    now = 1_000_000.0
    monkeypatch.setattr("omna_plugin.cli.time.time", lambda: now)
    # Older than the 120s freshness window used by cmd_status.
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: _fake_health(now - 121, "0.5.0"))

    assert main(["status", "--details"]) == 0
    out, _ = capsys.readouterr()
    assert "○ Omna Chrome extension   Not connected. Quit Chrome and open it again" in out


def test_status_shows_extension_not_connected_when_never_seen(capsys, monkeypatch):
    now = 1_000_000.0
    monkeypatch.setattr("omna_plugin.cli.time.time", lambda: now)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: _fake_health(None))

    assert main(["status", "--details"]) == 0
    out, _ = capsys.readouterr()
    assert "○ Omna Chrome extension   Not connected. Quit Chrome and open it again" in out


def test_mappings_command_refuses_when_proxy_not_running(capsys, monkeypatch):
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    assert main(["mappings"]) == 1
    _, err = capsys.readouterr()
    assert "isn't running" in err


def test_mappings_command_opens_the_browser_with_the_dashboard_token(monkeypatch):
    from omna_plugin import config

    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {"ok": True})
    opened = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url) or True)
    assert main(["mappings"]) == 0
    assert len(opened) == 1
    assert "/omna/mappings#k=" in opened[0]
    assert config.dashboard_token(create=True) in opened[0]


def test_details_claims_nothing_is_covered_when_omna_is_not_running(capsys, monkeypatch):
    # Regression: used to print "api on" directly under "proxy: NOT running".
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    assert main(["status", "--details"]) == 0
    out = capsys.readouterr().out
    assert "Omna is OFF. Nothing is masked." in out and "covered" not in out and "Omna is running" not in out


# ---------------------------------------------------------------- _restart_daemon's real logic

def test_restart_daemon_kicks_launchd_when_installed(monkeypatch):
    calls = []
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: type("P", (), {"exists": lambda self: True})())
    monkeypatch.setattr("omna_plugin.mac.launchd.restart", lambda: calls.append("restart"))

    _real_restart_daemon()
    assert calls == ["restart"]


def test_restart_daemon_respawns_with_the_same_smart_and_secrets_mode(monkeypatch, tmp_path):
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: tmp_path / "missing.plist")
    pidfile = tmp_path / "omna.pid"
    pidfile.write_text("4242")
    monkeypatch.setattr("omna_plugin.config.pid_path", lambda: pidfile)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {"smart": True, "restore_secrets": False})
    pol = Policy.load()
    pol.restore_secrets = False       # the SAVED setting decides (lead L1), not the daemon's answer
    pol.save()
    killed = []
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()) if sig == 0 else killed.append(pid))  # closes at once
    spawned = []
    monkeypatch.setattr("omna_plugin.cli._spawn", lambda port, smart, no_restore_secrets=False: spawned.append((port, smart, no_restore_secrets)))

    _real_restart_daemon()
    assert killed == [4242]
    assert not pidfile.exists()
    assert spawned == [(7788, True, True)]   # same smart=on it was running with; secrets mode from the saved setting


def test_restart_daemon_does_not_double_spawn_a_foreground_instance(monkeypatch, tmp_path, capsys):
    # Regression: a foreground `omna start` (no -d) answers health checks but owns
    # no pidfile. The old code spawned a second process against the same port
    # anyway; it must instead do nothing but say so.
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: tmp_path / "missing.plist")
    monkeypatch.setattr("omna_plugin.config.pid_path", lambda: tmp_path / "no-such-pidfile")
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {"smart": False, "restore_secrets": True})
    monkeypatch.setattr("omna_plugin.cli._spawn", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not spawn a second instance")))

    _real_restart_daemon()
    out, _ = capsys.readouterr()
    assert "foreground" in out and "restart it yourself" in out


def test_restart_daemon_warns_when_the_respawned_proxy_never_comes_up(monkeypatch, tmp_path, capsys):
    # Regression: the respawn's own health was never checked, so a proxy that
    # failed to come back (e.g. the old process still held the port) looked
    # identical to a successful restart — nothing told the operator to look.
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: tmp_path / "missing.plist")
    pidfile = tmp_path / "omna.pid"
    pidfile.write_text("4242")
    monkeypatch.setattr("omna_plugin.config.pid_path", lambda: pidfile)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {"smart": False, "restore_secrets": True})
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()) if sig == 0 else None)  # closes at once
    monkeypatch.setattr("omna_plugin.cli._spawn", lambda port, smart, no_restore_secrets=False: 4243)
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", lambda port, seconds: None)

    _real_restart_daemon()
    out, err = capsys.readouterr()
    assert "did not come back up" in err



def test_restart_daemon_waits_for_the_old_copy_to_close_before_starting_the_new(monkeypatch, tmp_path):
    # Regression (owner, 2026-11-21): `omna privacy-filter off` from inside
    # Claude Code started the new copy while the old one was still closing.
    # The new copy saw it answering, said "already running" and quit; then the
    # old one finished closing. Nothing ran, and Claude Code got "Connection
    # refused". The new copy may start only once the old process has exited.
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: tmp_path / "missing.plist")
    pidfile = tmp_path / "omna.pid"
    pidfile.write_text("4242")
    monkeypatch.setattr("omna_plugin.config.pid_path", lambda: pidfile)
    closing = {"checks_left": 5}            # the old copy needs a few moments to close

    def fake_kill(pid, sig):
        assert pid == 4242
        if sig == 0:                        # "are you still there?"
            if closing["checks_left"] > 0:
                closing["checks_left"] -= 1
                return None
            raise ProcessLookupError

    monkeypatch.setattr("os.kill", fake_kill)
    monkeypatch.setattr("omna_plugin.cli._health",
                        lambda port: {"smart": False} if closing["checks_left"] > 0 else None)
    monkeypatch.setattr("time.sleep", lambda s: None)
    started_while_old_alive = []
    monkeypatch.setattr("omna_plugin.cli._spawn",
                        lambda port, smart, no_restore_secrets=False: started_while_old_alive.append(closing["checks_left"] > 0) or 4243)
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", lambda port, seconds: {"engine": "x"})

    _real_restart_daemon()
    assert started_while_old_alive == [False], "the new copy started while the old one was still closing"


def test_restart_daemon_force_stops_an_old_copy_that_never_closes(monkeypatch, tmp_path):
    # If the old copy hangs, it is force-stopped (SIGKILL) so the new one can start.
    import signal as _signal
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: tmp_path / "missing.plist")
    pidfile = tmp_path / "omna.pid"
    pidfile.write_text("4242")
    monkeypatch.setattr("omna_plugin.config.pid_path", lambda: pidfile)
    sent = []
    alive = {"v": True}

    def fake_kill(pid, sig):
        sent.append(sig)
        if sig == _signal.SIGKILL:
            alive["v"] = False
        if sig == 0 and not alive["v"]:
            raise ProcessLookupError

    monkeypatch.setattr("os.kill", fake_kill)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    clock = {"t": 0.0}
    monkeypatch.setattr("time.monotonic", lambda: clock["t"])
    monkeypatch.setattr("time.sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
    spawned = []
    monkeypatch.setattr("omna_plugin.cli._spawn", lambda port, smart, no_restore_secrets=False: spawned.append(alive["v"]) or 4243)
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", lambda port, seconds: {"engine": "x"})

    _real_restart_daemon()
    assert _signal.SIGKILL in sent
    assert spawned == [False]

# ---------------------------------------------------------------- enrolment
def test_enroll_sets_org_dept_and_mints_a_device_id(capsys):
    main(["enroll", "--org", "Acme Inc", "--dept", "engineering"])
    pol = Policy.load()
    assert pol.org == "Acme Inc"
    assert pol.dept == "engineering"
    assert len(pol.device_id) == 16  # token_hex(8)
    out, _ = capsys.readouterr()
    assert "Acme Inc" in out and "engineering" in out


def test_enroll_keeps_the_same_device_id_when_only_the_department_changes():
    main(["enroll", "--org", "Acme Inc", "--dept", "engineering"])
    first = Policy.load().device_id
    main(["enroll", "--dept", "sales"])
    pol = Policy.load()
    assert pol.device_id == first, "re-tagging a machine must not look like a new machine"
    assert pol.org == "Acme Inc", "--dept alone must not clear the org"
    assert pol.dept == "sales"


def test_enroll_forget_clears_the_device_id_too():
    main(["enroll", "--org", "Acme Inc"])
    assert Policy.load().device_id
    main(["enroll", "--forget"])
    pol = Policy.load()
    assert pol.org == "" and pol.dept == "" and pol.device_id == ""


def test_enroll_with_no_args_reports_not_enrolled(capsys):
    main(["enroll"])
    out, _ = capsys.readouterr()
    assert "not enrolled" in out


def test_status_shows_enrolment_when_tagged(monkeypatch, capsys):
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    main(["enroll", "--org", "Acme Inc", "--dept", "engineering"])
    capsys.readouterr()
    main(["status", "--details"])
    out, _ = capsys.readouterr()
    assert "Your company" in out and "Acme Inc" in out and "engineering" in out


def test_report_export_then_merge_roundtrip(tmp_path, capsys):
    """The whole company story end to end: two machines export, an admin merges."""
    import json as _json
    from omna_plugin import receipts

    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {"EMAIL": 2}, "secrets": 0, "pii": 2, "ms": 10, "mask_ms": 2, "tokens": ["EMAIL_1", "EMAIL_2"]})
    main(["enroll", "--org", "Acme Inc", "--dept", "engineering"])
    a = tmp_path / "machine-a.json"
    main(["report", "--export", str(a)])
    assert a.exists()
    payload = _json.loads(a.read_text())
    assert payload["format"] == "omna-share-1" and payload["dept"] == "engineering"

    # A second machine, different department, written by hand from the first.
    b = tmp_path / "machine-b.json"
    other = dict(payload, device_id="otherdevice", dept="sales", requests=7)
    b.write_text(_json.dumps(other))

    capsys.readouterr()
    main(["report", "--merge", str(a), str(b)])
    out, _ = capsys.readouterr()
    assert "engineering" in out and "sales" in out and "2 computers" in out


def test_report_export_contains_counts_only(tmp_path, monkeypatch):
    """#21: the file shared with an admin must contain only safe report fields."""
    import json
    from omna_plugin import receipts, report

    private_home = tmp_path / "fictional-user" / ".omna"
    monkeypatch.setenv("OMNA_HOME", str(private_home))
    email = "demo@example.invalid"
    secret = "fake-secret-for-export-test"
    private_fields = {
        "app": "Example Editor",
        "upstream": "ai.example.invalid",
        "username": "fictional-user",
        "file_path": "/Users/fictional-user/private-demo.txt",
        "prompt": f"Summarize the fictional memo for {email} with key {secret}",
    }
    tokens = ["EMAIL_1", "SECRET_AWS_KEY_1"]
    # Include invented private fields in a synthetic receipt to guard against
    # accidentally exporting raw receipts or additional report data in future.
    receipts.append({
        "route": "/v1/messages", "status": 200, "door": "api",
        "masked": {"EMAIL": 1, "AWS_KEY": 1}, "pii": 1, "secrets": 1,
        "tokens": tokens, **private_fields,
    })
    assert receipts.tail(1)[0]["prompt"] == private_fields["prompt"]
    local_report = report.build()
    assert local_report["home"] == str(private_home)
    assert local_report["by_app"] == {private_fields["app"]: 1}

    assert main(["enroll", "--org", "Example Org", "--dept", "engineering"]) == 0
    export = tmp_path / "share.json"
    assert main(["report", "--export", str(export)]) == 0
    exported_text = export.read_text(encoding="utf-8")
    payload = json.loads(exported_text)

    # The shared format permits aggregate counts and the documented metadata.
    assert set(payload) == {
        "period_days", "since", "engine", "generated", "generated_at", "format", "org", "dept", "device_id",
        "requests", "requests_ok", "requests_refused", "requests_failed", "requests_with_catch",
        "requests_not_masked", "not_masked", "protection_off_times", "protection_off_seconds",
        "by_masking", "sessions", "secrets_caught", "pii_caught", "distinct_secrets", "distinct_pii",
        "avg_mask_ms", "avg_ms", "by_kind", "by_day", "by_door", "bypassed",
    }
    assert payload["format"] == "omna-share-1"
    assert payload["org"] == "Example Org" and payload["dept"] == "engineering"
    assert payload["requests"] == payload["requests_ok"] == payload["requests_with_catch"] == 1
    assert payload["secrets_caught"] == payload["pii_caught"] == 1
    assert payload["by_kind"] == {"EMAIL": 1, "AWS_KEY": 1}
    for value in (*private_fields.values(), str(private_home), email, secret, *tokens):
        assert value not in exported_text, f"Private fixture value leaked into the export: {value!r}"


def test_report_export_warns_when_the_machine_is_not_enrolled(tmp_path, capsys):
    main(["report", "--export", str(tmp_path / "x.json")])
    _, err = capsys.readouterr()
    assert "isn't enrolled" in err


def test_report_merge_on_a_missing_file_fails_cleanly(tmp_path, capsys):
    rc = main(["report", "--merge", str(tmp_path / "nope.json")])
    _, err = capsys.readouterr()
    assert rc == 1 and "no such file" in err


def test_report_export_and_merge_same_minute_cli_roundtrip(tmp_path, monkeypatch, capsys):
    import json as _json
    from datetime import datetime, timezone
    from omna_plugin import receipts, report

    main(["enroll", "--org", "Acme Inc", "--dept", "engineering"])

    def freeze(instant: datetime) -> None:
        class FrozenDatetime(datetime):
            @classmethod
            def now(cls, tz=None):
                return instant if tz is None else instant.astimezone(tz)
        monkeypatch.setattr(report, "datetime", FrozenDatetime)

    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {}, "ms": 5, "ts": "2026-12-18T10:10:01+0000"})
    freeze(datetime(2026, 12, 18, 10, 10, 5, 123456, tzinfo=timezone.utc))
    earlier = tmp_path / "earlier.json"
    assert main(["report", "--export", str(earlier)]) == 0

    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {}, "ms": 5, "ts": "2026-12-18T10:10:20+0000"})
    freeze(datetime(2026, 12, 18, 10, 10, 25, 654321, tzinfo=timezone.utc))
    later = tmp_path / "later.json"
    assert main(["report", "--export", str(later)]) == 0

    earlier_payload = _json.loads(earlier.read_text())
    later_payload = _json.loads(later.read_text())
    assert earlier_payload["generated"] == later_payload["generated"]
    assert earlier_payload["generated_at"] == "2026-12-18T10:10:05.123456Z"
    assert later_payload["generated_at"] == "2026-12-18T10:10:25.654321Z"

    capsys.readouterr()
    assert main(["report", "--merge", str(earlier), str(later), "--json"]) == 0
    forward = _json.loads(capsys.readouterr().out)
    assert main(["report", "--merge", str(later), str(earlier), "--json"]) == 0
    reverse = _json.loads(capsys.readouterr().out)
    assert forward["company"]["requests"] == reverse["company"]["requests"] == 2
    assert forward["duplicates_dropped"] == reverse["duplicates_dropped"] == 1


def test_report_merge_rejects_ambiguous_legacy_exports_on_cli(tmp_path, capsys):
    import json as _json

    earlier = tmp_path / "earlier.json"
    later = tmp_path / "later.json"
    earlier.write_text(_json.dumps({"format": "omna-share-1", "device_id": "demo", "generated": "2026-12-18 10:10 UTC", "requests": 1}))
    later.write_text(_json.dumps({"format": "omna-share-1", "device_id": "demo", "generated": "2026-12-18 10:10 UTC", "requests": 2}))

    for order in ([str(earlier), str(later)], [str(later), str(earlier)]):
        capsys.readouterr()
        rc = main(["report", "--merge", *order, "--json"])
        _, err = capsys.readouterr()
        assert rc == 1 and "ambiguous" in err


# ---------------------------------------------- registry at rest (#131), in status
def _kc_fake(monkeypatch):
    from omna_plugin import vault
    store: dict[str, str] = {}
    monkeypatch.delenv("OMNA_REGISTRY_ENCRYPTION", raising=False)
    monkeypatch.setattr(vault, "_kc_supported", lambda: True)
    monkeypatch.setattr(vault, "_kc_read", lambda a: store.get(a))
    monkeypatch.setattr(vault, "_kc_write", lambda a, v: store.__setitem__(a, v))
    monkeypatch.setattr(vault, "_kc_delete", lambda a: store.pop(a, None) is not None)
    return store


def test_status_registry_line_says_encrypted(monkeypatch, capsys):
    from omna_plugin.cli import _registry_lines
    from omna_plugin.engine import MaskingSession

    _kc_fake(monkeypatch)
    MaskingSession().mask_text("mail a@example.com")
    line = " ".join(_registry_lines())
    assert "encrypted" in line and "Keychain" in line and line.startswith("1, ")


def test_status_registry_line_says_not_encrypted_without_a_keychain(capsys):
    from omna_plugin.cli import _registry_lines
    from omna_plugin.engine import MaskingSession

    # The whole suite runs with encryption off: this is the Linux/CI wording.
    MaskingSession().mask_text("mail a@example.com")
    line = " ".join(_registry_lines())
    assert "NOT ENCRYPTED" in line and "disk encryption" in line


def test_status_registry_line_is_loud_when_the_key_is_gone(monkeypatch):
    from omna_plugin.cli import _registry_lines
    from omna_plugin.engine import MaskingSession

    store = _kc_fake(monkeypatch)
    MaskingSession().mask_text("mail a@example.com")
    store.clear()
    line = " ".join(_registry_lines())
    assert "key is GONE" in line and "omna forget" in line


def test_status_registry_line_when_nothing_is_stored():
    from omna_plugin.cli import _registry_lines

    assert "empty" in _registry_lines()[0]


def test_forget_wipes_the_key_too(monkeypatch, capsys):
    from omna_plugin.engine import MaskingSession

    store = _kc_fake(monkeypatch)
    MaskingSession().mask_text("mail a@example.com")
    assert store
    main(["forget"])
    # The registry key is gone; the receipts key stays on purpose (forget
    # never makes the evidence trail unreadable, receipts.py).
    assert "registry-key" not in store and set(store) <= {"receipts-key"}
    assert "Keychain" in capsys.readouterr()[0]


# -------------------------------------------------------- crash log (#132)
def test_crash_command_is_empty_and_says_nothing_was_sent(capsys):
    main(["crash"])
    out = capsys.readouterr()[0]
    assert "No crashes" in out and "Nothing has been sent anywhere" in out


def test_crash_listing_states_the_current_answer(capsys):
    from omna_plugin import crashlog

    try:
        raise ValueError("x")
    except ValueError as e:
        crashlog.record(e, where="cli")

    main(["crash"])
    assert "you have not been asked yet" in capsys.readouterr()[0]

    main(["crash", "--never"])
    capsys.readouterr()
    main(["crash"])
    assert "never sent" in capsys.readouterr()[0]


def test_never_and_always_are_remembered(capsys):
    from omna_plugin.policy import Policy

    main(["crash", "--never"])
    assert Policy.load().crash_reports == "off"
    assert "never be sent" in capsys.readouterr()[0]
    main(["crash", "--always"])
    assert Policy.load().crash_reports == "on"


def test_a_crashing_command_is_recorded_and_then_still_raises(monkeypatch, capsys):
    """The crash log must never swallow the error — the person still sees the
    normal Python failure, we just also keep a masked local copy."""
    import pytest as _pytest

    from omna_plugin import crashlog

    monkeypatch.setattr("omna_plugin.cli.cmd_version", lambda a: (_ for _ in ()).throw(RuntimeError("boom in version")))
    with _pytest.raises(RuntimeError):
        main(["version"])
    err = capsys.readouterr()[1]
    assert "omna crash" in err
    rows = crashlog.tail(5)
    assert rows[-1]["error"] == "RuntimeError" and rows[-1]["where"] == "cli:version"


def test_crash_show_and_clear(capsys):
    from omna_plugin import crashlog

    try:
        raise ValueError("a problem")
    except ValueError as e:
        crashlog.record(e, where="cli")
    main(["crash"])
    assert "ValueError" in capsys.readouterr()[0]
    main(["crash", "--show", "1"])
    assert "a problem" in capsys.readouterr()[0]
    main(["crash", "--clear"])
    assert crashlog.tail(5) == []


# ---------------------------------------------------------------- omna style

def test_style_with_no_argument_shows_the_current_style(capsys):
    assert main(["style"]) == 0
    out, _ = capsys.readouterr()
    assert "Numbered stand-ins  (you use this)" in out and "omna style realistic" in out
    assert "Works everywhere" in out and "In your browser only" in out


def test_style_realistic_saves_and_names_the_doors(capsys, no_restart):
    assert main(["style", "realistic"]) == 0
    out, _ = capsys.readouterr()
    assert Policy.load().style == "realistic"
    assert "browser" in out.lower()
    assert "Claude Code" in out          # the refusal is spelled out, not implied
    assert "numbered stand-ins" in out
    assert no_restart, "a style change must restart the proxy"


def test_style_realistic_shows_an_example_of_what_changes(capsys, no_restart):
    main(["style", "realistic"])
    out, _ = capsys.readouterr()
    assert "@example." in out


def test_style_tokens_goes_back_to_the_default(capsys, no_restart):
    main(["style", "realistic"])
    capsys.readouterr()
    assert main(["style", "tokens"]) == 0
    assert Policy.load().style == "tokens"
    assert "Numbered stand-ins  (you use this)" in capsys.readouterr().out


def test_style_warns_when_browser_restore_is_off(capsys, no_restart):
    """The one combination where a fake value is shown to the PERSON and looks
    like real data to them, too."""
    pol = Policy()
    pol.restore_browser = False
    pol.save()
    main(["style", "realistic"])
    out, _ = capsys.readouterr()
    assert "restore" in out.lower() and "off" in out.lower()


def test_an_unknown_style_is_rejected(capsys):
    with pytest.raises(SystemExit) as e:
        main(["style", "fancy"])
    assert e.value.code == 2


def test_status_names_the_style_per_door(capsys, no_restart):
    main(["style", "realistic"])
    capsys.readouterr()
    main(["status", "--details"])
    out, _ = capsys.readouterr()
    assert "in the browser a made-up value that looks real; in coding tools numbered" in " ".join(out.split())


def test_status_says_every_door_when_the_style_is_the_default(capsys):
    main(["status", "--details"])
    out, _ = capsys.readouterr()
    assert "Stand-ins" in out and ", everywhere." in out


def test_mask_realistic_shows_a_fake_value_but_keeps_secrets_numbered(capsys):
    assert main(["mask", "--realistic", "mail jane.doe@acme.com key AKIAIOSFODNN7EXAMPLE"]) == 0
    out, _ = capsys.readouterr()
    assert "jane.doe@acme.com" not in out and "@example." in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out and "[SECRET_AWS_KEY_" in out


def test_log_says_when_a_file_was_not_masked(capsys):
    # A PDF / image / old Office file the curl command cannot mask goes as it
    # is; the log must say so, not show an empty "masked" column (#160).
    from omna_plugin import receipts
    receipts.append({"door": "system", "route": "/files/abc/raw", "host": "x.oaiusercontent.com", "status": 201,
                     "masked": {}, "ms": 5, "note": "file-not-masked:pdf"})
    assert main(["log"]) == 0
    assert "NOT masked: a PDF" in capsys.readouterr()[0]


def test_status_says_what_files_are_masked_and_how_to_turn_on_smart(capsys, monkeypatch):
    now = 1_000_000.0
    monkeypatch.setattr("omna_plugin.cli.time.time", lambda: now)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {**_fake_health(None, None), "ocr": True})
    monkeypatch.setattr("omna_plugin.pdf.available", lambda: True)
    assert main(["status", "--details"]) == 0
    out, _ = capsys.readouterr()
    assert "Smart masking is OFF" in out and "Turn it on:  omna smart on" in out
    assert "Pictures, PDFs  Private values are blacked out." in out


def test_status_is_honest_where_pictures_cannot_be_read(capsys, monkeypatch):
    now = 1_000_000.0
    monkeypatch.setattr("omna_plugin.cli.time.time", lambda: now)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {**_fake_health(None, None), "smart": True, "ocr": False,
                                                                 "smart_models": ["compact"]})
    monkeypatch.setattr("omna_plugin.pdf.available", lambda: False)
    assert main(["status", "--details"]) == 0
    out, _ = capsys.readouterr()
    # On: say so, say what it buys, and how to turn it off (owner: the benefit, both ways).
    assert "Smart masking is ON" in out and "Kiji, a small open source model:  ON" in out
    assert "catches names and addresses written in sentences" in out and "omna smart off" in out
    assert "They go as they are" in out and "blacked out" not in out


# ── Smart masking on/off and category switch-off (owner 2026-11-01) ──

def test_smart_masking_is_off_by_default_and_omna_smart_flips_it(home, capsys, no_restart):
    from omna_plugin.policy import Policy

    assert Policy.load().smart == "off"           # a fresh install: off (owner 2026-12-15)
    assert main(["smart"]) == 0
    out = capsys.readouterr().out
    assert "Smart masking is OFF" in out and "omna smart on" in out and "omna privacy-filter on" in out
    assert "work about people: legal, health, HR, clients." in out
    assert main(["smart", "on"]) == 0
    assert "Smart masking is ON" in capsys.readouterr().out
    assert Policy.load().smart == "on" and no_restart[-1][1] == {"smart": True}
    assert main(["smart", "off"]) == 0
    assert Policy.load().smart == "off"
    assert no_restart[-1][1] == {"smart": False}   # the running proxy restarts with smart off


def test_an_old_saved_on_that_nobody_chose_becomes_off_and_a_chosen_on_stays(home):
    import json

    from omna_plugin import config
    from omna_plugin.policy import Policy

    pol = Policy.load(); pol.save()
    data = json.loads(config.policy_path().read_text())
    data["smart"] = "on"; data.pop("smart_chosen", None)       # what every install before 1.18 saved
    config.policy_path().write_text(json.dumps(data))
    assert Policy.load().smart == "off"
    main(["smart", "on"])
    assert Policy.load().smart == "on"
    pol = Policy.load(); pol.save()                              # any other setting being saved keeps it
    assert Policy.load().smart == "on"


def test_privacy_filter_on_does_not_turn_smart_masking_on(home, no_restart):
    from omna_plugin.policy import Policy

    main(["privacy-filter", "on"])
    assert Policy.load().smart == "off" and Policy.load().privacy_filter == "on"


def test_start_follows_omna_smart_unless_smart_is_forced(home):
    import argparse

    from omna_plugin.cli import _smart_wanted
    from omna_plugin.policy import Policy

    assert _smart_wanted(argparse.Namespace(smart=False)) is False     # default off
    pol = Policy.load(); pol.smart = "on"; pol.save()
    assert _smart_wanted(argparse.Namespace(smart=False)) is True
    pol = Policy.load(); pol.smart = "off"; pol.save()
    assert _smart_wanted(argparse.Namespace(smart=True)) is True       # --smart forces it for one run


def test_categories_switch_off_and_on_and_reach_the_engine(home, capsys):
    import json

    import omna_pii_mask

    from omna_plugin import config

    assert main(["categories", "off", "phone", "names"]) == 0
    data = json.loads(config.ruleset_path().read_text())
    assert data["mask_off"] == ["PERSON", "PHONE"]
    assert "127\\.0\\.0\\.1" in data["allowlist"]                # the default allowlist is kept
    out = capsys.readouterr().out
    assert "○ PHONE" in out and "○ PERSON" in out and "✓ EMAIL" in out and "always hidden" in out
    text = "Call Emma Clarke on 415-555-0134 or mail bob@corp.com"
    r = omna_pii_mask.mask(text, ruleset=str(config.ruleset_path()))
    assert "415-555-0134" in r["masked"] and "Emma Clarke" in r["masked"]
    assert "bob@corp.com" not in r["masked"]
    assert main(["categories", "on", "PHONE"]) == 0
    assert json.loads(config.ruleset_path().read_text())["mask_off"] == ["PERSON"]


def test_phone_off_then_on_again_masks_phones_and_keeps_secrets_masked(home):
    """`omna categories off PHONE` lets a phone number through, `on PHONE` masks
    it again, and a secret stays masked the whole time. All values are fake."""
    import json

    import omna_pii_mask

    from omna_plugin import config

    phone = "415-555-0134"
    secret = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"      # a fake GitHub token
    text = f"Call {phone} and use token {secret}"

    def masked() -> str:
        return omna_pii_mask.mask(text, ruleset=str(config.ruleset_path()))["masked"]

    assert main(["categories", "off", "PHONE"]) == 0
    out = masked()
    assert phone in out                                              # PHONE is off: the number goes through
    assert secret not in out                                         # secrets cannot be switched off

    assert main(["categories", "on", "PHONE"]) == 0
    assert json.loads(config.ruleset_path().read_text())["mask_off"] == []
    out = masked()
    assert phone not in out                                          # PHONE is on again: masked
    assert secret not in out


@pytest.mark.parametrize("broken", ['{"allowlist": ["Acme"],}', "[" * 100_000, '{"mask_off": 7}', '{"allowlist": ["("]}'])
def test_a_list_file_that_cannot_be_read_is_never_replaced(home, capsys, broken):
    """`omna categories off PHONE` leaves a list file it cannot read alone."""
    from omna_plugin import config
    from omna_plugin.engine import MaskingSession

    config.ruleset_path().parent.mkdir(parents=True, exist_ok=True)
    config.ruleset_path().write_text(broken)
    assert main(["categories", "off", "PHONE"]) == 1
    assert "nothing changed" in capsys.readouterr().err
    assert config.ruleset_path().read_text() == broken
    assert main(["categories"]) == 0
    phone = "(415) 555-" + "0137"
    assert phone not in MaskingSession().mask_text(f"Call me at {phone}").masked


def test_categories_with_an_odd_entry_or_a_closed_file_say_so(home, capsys):
    from omna_plugin import config

    p = config.ruleset_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text('{"mask_off": [["PHONE"], "BIRTH"]}')
    assert main(["categories"]) == 0
    assert "○ BIRTH" in capsys.readouterr().out
    p.chmod(0)
    try:
        assert main(["categories", "off", "PHONE"]) == 1
        assert "nothing changed" in capsys.readouterr().err
    finally:
        p.chmod(0o600)


def test_secrets_can_never_be_switched_off(home, capsys):
    from omna_plugin import config

    assert main(["categories", "off", "secrets"]) == 2
    assert "cannot be switched off" in capsys.readouterr().err
    assert not config.ruleset_path().exists()
    assert main(["categories", "off", "bogus"]) == 2


def test_enable_codex_warns_when_codex_would_not_go_through_omna(monkeypatch, tmp_path, capsys):
    """Security review 2026-11-11, finding 8: Codex on another provider (or a
    line Codex ignores) used to read as wired. Now enable says so, out loud."""
    cfg = tmp_path / ".codex" / "config.toml"
    cfg.parent.mkdir()
    cfg.write_text('model_provider = "azure"\n[model_providers.azure]\nbase_url = "https://x.openai.azure.com/openai"\n')
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: f"/usr/local/bin/{name}")
    monkeypatch.setattr("omna_plugin.codex.settings_file", lambda: cfg)
    assert main(["enable", "codex"]) == 0
    out = capsys.readouterr().out
    assert "NOT protected" in out and "azure" in out


@pytest.mark.parametrize("cfg,expect", [
    # The review's case: the file ends with a section, so an older omna's
    # line landed inside it and Codex ignored it.
    ('[mcp_servers.github]\ncommand = "npx"\nopenai_base_url = "http://127.0.0.1:7788/v1"  # added by omna\n',
     "Not connected"),
    ('openai_base_url = "http://127.0.0.1:7788/v1"  # added by omna\nmodel_provider = "azure"\n',
     'Codex uses the "azure" provider'),
    ('openai_base_url = "http://127.0.0.1:7788/v1"  # added by omna\n', "✓ Codex"),
])
def test_status_tells_the_truth_about_codex(monkeypatch, tmp_path, capsys, cfg, expect):
    """Security review 2026-11-11, finding 8."""
    p = tmp_path / "config.toml"
    p.write_text(cfg)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    monkeypatch.setattr("omna_plugin.cli.shutil.which", lambda name: "/usr/local/bin/codex" if name == "codex" else None)
    monkeypatch.setattr("omna_plugin.codex.settings_file", lambda: p)
    main(["status", "--details"])
    line = " ".join(capsys.readouterr().out.split("Connected\n", 1)[1].split("\n\n", 1)[0].split())
    assert expect in line and ("✓ Codex" in line) == (expect == "✓ Codex"), line


# --- security review 2026-11-11, lead L1: "--no-restore-secrets" was a start
# flag, so every restart that did not go through a healthy running daemon —
# a crash and `omna ensure`, the menu bar's `omna start -d`, the login job —
# silently brought secrets back to "restored locally". It is a saved setting now.
def _spawn_recorder(monkeypatch):
    spawned = []
    monkeypatch.setattr("omna_plugin.cli._spawn", lambda port, smart, no_restore_secrets=False: spawned.append(no_restore_secrets) or 4243)
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", lambda port, seconds: {"engine": "x"})
    monkeypatch.setattr("omna_plugin.cli._who_answers", lambda port: None)
    monkeypatch.setattr("omna_plugin.cli._pair_chrome", lambda quiet=False: None)
    return spawned


def test_no_restore_secrets_is_saved_and_survives_a_crash_and_ensure(monkeypatch):
    spawned = _spawn_recorder(monkeypatch)
    assert main(["start", "-d", "--no-restore-secrets"]) == 0
    assert spawned == [True] and Policy.load().restore_secrets is False
    # The daemon died. Nothing answers on the port, so nobody can be asked
    # how it was running: the saved setting decides.
    assert main(["ensure"]) == 0
    assert main(["start", "-d"]) == 0                 # what the menu bar runs
    assert spawned == [True, True, True], "the switch must not be lost on a restart"


def test_restart_after_a_policy_save_reads_the_saved_setting_not_the_dying_daemon(monkeypatch, tmp_path):
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: tmp_path / "missing.plist")
    pidfile = tmp_path / "omna.pid"
    pidfile.write_text("4242")
    monkeypatch.setattr("omna_plugin.config.pid_path", lambda: pidfile)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)       # the daemon is not answering
    monkeypatch.setattr("os.kill", lambda pid, sig: None)
    spawned = _spawn_recorder(monkeypatch)
    pol = Policy.load()
    pol.restore_secrets = False
    pol.save()
    _real_restart_daemon()
    assert spawned == [True]


def test_restore_secrets_switches_it_back_on_and_says_so(monkeypatch, capsys):
    spawned = _spawn_recorder(monkeypatch)
    main(["start", "-d", "--no-restore-secrets"])
    assert "Saved: secrets stay hidden for good" in capsys.readouterr()[0]
    assert main(["start", "-d", "--restore-secrets"]) == 0
    assert spawned == [True, False] and Policy.load().restore_secrets is True
    assert main(["ensure"]) == 0 and spawned[-1] is False


def test_the_default_is_unchanged_secrets_are_restored_locally(monkeypatch):
    spawned = _spawn_recorder(monkeypatch)
    assert main(["start", "-d"]) == 0 and main(["ensure"]) == 0
    assert spawned == [False, False] and Policy.load().restore_secrets is True


# --- security review 2026-11-11, "not checked: omna uninstall reverses everything"
def test_uninstall_off_a_mac_stops_the_proxy_and_deletes_what_omna_kept(monkeypatch, home, capsys):
    from pathlib import Path

    from omna_plugin import config

    monkeypatch.setattr("sys.platform", "linux")
    (home / "registry.json").write_text('{"tokens": {"[EMAIL_1]": "jane.doe@example.com"}}')
    (home / "receipts.jsonl").write_text("")
    config.pid_path().write_text("4242")
    killed = []

    def fake_kill(pid, sig):
        killed.append((pid, sig))
        if sig == 0:
            raise ProcessLookupError

    monkeypatch.setattr("os.kill", fake_kill)
    assert Path.home() != Path("~").expanduser() or str(Path.home()).startswith(("/private/var", "/var", "/tmp"))
    assert main(["uninstall"]) == 0
    assert killed and killed[0][0] == 4242, "the proxy must not be left running"
    assert not home.exists(), "registry.json holds real values: it must not be left on disk"
    out = capsys.readouterr()[0]
    # The program itself: tests/test_uninstall_removes_the_program.py.
    assert "deleted" in out.lower() and "uv tool uninstall" not in out and "brew uninstall" not in out


def test_uninstall_unwires_claude_code_in_both_places(monkeypatch, tmp_path, capsys):
    import json
    from pathlib import Path

    from omna_plugin import claude_code

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("os.kill", lambda pid, sig: None)
    monkeypatch.chdir(tmp_path)
    user, project = claude_code.settings_file("user"), claude_code.settings_file("project")
    assert str(user).startswith(str(Path.home())) and project != user
    claude_code.init(user, 7788)
    claude_code.init(project, 7788)
    assert "7788" in user.read_text() and "7788" in project.read_text()
    assert main(["uninstall"]) == 0           # no --project: both are still un-wired
    for p in (user, project):
        assert "7788" not in (p.read_text() if p.exists() else ""), p
        assert "ANTHROPIC_BASE_URL" not in json.dumps(json.loads(p.read_text()) if p.exists() else {})


def test_uninstall_deletes_the_records_and_keeps_the_chain_in_the_keychain(monkeypatch, home, capsys, fake_keychain):
    """Decision 17 (owner 2026-12-07): on one computer the record file is deleted
    with Omna (no copy in the home folder); the Keychain keeps the records key
    and the last record's fingerprint, so a reinstall continues the same chain."""
    from pathlib import Path

    from omna_plugin import receipts, vault

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()))
    first = receipts.append({"v": 1, "door": "api", "route": "/v1/messages", "finds": []})
    key_before = fake_keychain.get(vault.RECEIPTS_ACCOUNT)
    assert main(["uninstall"]) == 0
    assert not list(Path.home().glob("omna-receipts-*.jsonl")) and not (home / "receipts.jsonl").exists()
    assert fake_keychain.get(vault.RECEIPTS_ACCOUNT) == key_before            # key kept
    # Reinstall: the first new record links to the last one before uninstall.
    again = receipts.append({"v": 1, "door": "api", "route": "/v1/messages", "finds": []})
    assert again["prev"] == first["hash"]
    assert receipts.verify()[0] is True


def test_uninstall_with_no_receipts_saves_nothing(monkeypatch, home, capsys):
    from pathlib import Path

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()))
    assert main(["uninstall"]) == 0
    assert not list(Path.home().glob("omna-receipts-*.jsonl"))


# --- Muse QA 2026-11-19: `omna mask --smart` silently ran the rules alone ---
# The smart models count as ready only in the process that loaded them, and
# `omna mask` never loaded them, so --smart used fast masking every time.

def test_mask_smart_loads_the_models_and_uses_them(capsys, monkeypatch):
    import omna_pii_mask

    from omna_plugin import smart

    for e in smart._ready.values():
        e.clear()
    loaded: list[str] = []
    monkeypatch.setattr(omna_pii_mask, "download_model", lambda smart_model=None: loaded.append(smart_model))
    seen: list[bool] = []
    real = omna_pii_mask.mask

    def spy(text, model=False, **kw):
        seen.append(model)
        return real(text, model=False, **{k: v for k, v in kw.items() if k != "smart_model"})

    monkeypatch.setattr(omna_pii_mask, "mask", spy)
    try:
        assert main(["mask", "--smart", "mail a@example.com"]) == 0
    finally:
        for e in smart._ready.values():
            e.clear()
    out, err = capsys.readouterr()
    assert loaded and seen == [True]
    assert "fast masking only" not in err


def test_mask_smart_says_so_when_no_model_could_be_loaded(capsys, monkeypatch):
    import omna_pii_mask

    from omna_plugin import smart

    for e in smart._ready.values():
        e.clear()

    def offline(smart_model=None):
        raise OSError("offline")

    monkeypatch.setattr(omna_pii_mask, "download_model", offline)
    assert main(["mask", "--smart", "mail a@example.com"]) == 0
    out, err = capsys.readouterr()
    assert "[EMAIL_1]" in out
    assert "fast masking only" in err


# --- Client test 2026-11-21 ---

def test_a_typo_gets_a_did_you_mean(capsys):
    """#21: `omna mapping` printed the whole usage wall."""
    from omna_plugin import cli
    assert cli.main(["mapping"]) == 2
    err = capsys.readouterr().err
    assert "Did you mean:  omna mappings" in err and "usage:" not in err


def test_output_cut_short_is_not_a_crash(monkeypatch):
    """#20: `omna log | head` raised BrokenPipeError, which was saved as a crash
    and then shown to the person as "omna hit a problem"."""
    from omna_plugin import cli, crashlog
    saved = []
    monkeypatch.setattr(crashlog, "record", lambda *a, **k: saved.append(a))
    monkeypatch.setattr(cli, "cmd_version", lambda a: (_ for _ in ()).throw(BrokenPipeError()), raising=False)
    p = cli.build_parser()
    a = p.parse_args(["version"])
    monkeypatch.setattr(cli, "build_parser", lambda: type("P", (), {"parse_args": lambda self, argv: type("A", (), {"cmd": "version", "fn": staticmethod(lambda a: (_ for _ in ()).throw(BrokenPipeError()))})()})())
    assert cli.main(["version"]) == 0
    assert saved == []


# ---------------------------------------------------------------- #33b: no second copy during a restart
# Found by the checker 2026-11-21: the restart deleted omna.pid before the old
# copy had exited. `omna ensure` (the menu bar every 4 s, Claude Code's
# SessionStart hook) saw nothing answering in that gap and started a SECOND
# copy; omna.pid then named a dead process and `omna stop` / settings changes
# silently did nothing. Gate check G14 counts the starts on the real Mac.

def _restart_with_old_copy_closing(monkeypatch, tmp_path, during_close=None, during_wait=None):
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: tmp_path / "missing.plist")
    pidfile = tmp_path / "omna.pid"
    pidfile.write_text("4242")
    monkeypatch.setattr("omna_plugin.config.pid_path", lambda: pidfile)
    closing = {"checks_left": 3}
    seen = []

    def fake_kill(pid, sig):
        if pid != 4242:
            return None                             # any other process: alive
        if sig == 0:
            seen.append(pidfile.read_text() if pidfile.exists() else None)
            if closing["checks_left"] > 0:
                closing["checks_left"] -= 1
                if during_close and closing["checks_left"] == 1:
                    during_close()
                return None
            raise ProcessLookupError

    inside = []

    def fake_wait_healthy(port, seconds):
        if during_wait and not inside:          # only the restart's own wait, not one inside `ensure`
            inside.append(1)
            during_wait()
            inside.pop()
        return {"engine": "x"}

    monkeypatch.setattr("os.kill", fake_kill)
    monkeypatch.setattr("time.sleep", lambda s: None)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {"smart": False})
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", fake_wait_healthy)
    spawned = []
    monkeypatch.setattr("omna_plugin.cli._spawn",
                        lambda port, smart, no_restore_secrets=False: spawned.append(port) or pidfile.write_text("4243") or 4243)
    return pidfile, seen, spawned


def test_restart_keeps_omna_pid_naming_the_old_copy_until_it_has_exited(monkeypatch, tmp_path):
    pidfile, seen, spawned = _restart_with_old_copy_closing(monkeypatch, tmp_path)
    _real_restart_daemon()
    assert seen and all(s == "4242" for s in seen), f"omna.pid while the old copy was closing: {seen}"
    assert pidfile.read_text() == "4243" and spawned == [7788]


def test_ensure_during_a_restart_does_not_start_a_second_copy(monkeypatch, tmp_path):
    results = []
    run_ensure = lambda: results.append(main(["ensure"]))
    pidfile, seen, spawned = _restart_with_old_copy_closing(monkeypatch, tmp_path,
                                                             during_close=run_ensure, during_wait=run_ensure)
    monkeypatch.setattr("omna_plugin.cli._who_answers", lambda port: "nobody")
    monkeypatch.setattr("omna_plugin.cli._pair_chrome", lambda quiet=False: None)
    _real_restart_daemon()
    assert results == [0, 0]
    assert spawned == [7788], "`omna ensure` started a second copy during the restart"
    from omna_plugin import config
    assert not config.restart_lock_path().exists(), "the restart note must be gone once the restart is over"


def test_a_restart_note_left_by_a_dead_restart_does_not_block_ensure(monkeypatch):
    # If the restarting command itself was killed, its note must not stop
    # `omna ensure` from bringing the service back for good.
    from omna_plugin import config
    config.ensure_home()
    config.restart_lock_path().write_text("999999")          # no such process
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()) if pid == 999999 else None)
    spawned = _spawn_recorder(monkeypatch)
    assert main(["ensure"]) == 0
    assert spawned == [False]


def test_start_d_waits_for_a_restart_in_progress_instead_of_starting_a_second_copy(monkeypatch):
    # The menu bar's Resume runs `omna start -d`.
    import os as _os
    from omna_plugin import config
    config.ensure_home()
    lock = config.restart_lock_path()
    lock.write_text(str(_os.getpid()))                        # a live restarter
    naps = {"n": 0}

    def fake_sleep(s):
        naps["n"] += 1
        if naps["n"] == 3:
            lock.unlink()                                     # the restart finishes
    monkeypatch.setattr("time.sleep", fake_sleep)
    spawned = _spawn_recorder(monkeypatch)
    monkeypatch.setattr("omna_plugin.cli._who_answers", lambda port: "nobody" if lock.exists() else "omna")
    assert main(["start", "-d"]) == 0
    assert spawned == [], "`omna start -d` started a second copy during a restart"


def test_stop_does_not_claim_success_when_the_named_copy_is_gone_but_one_still_answers(monkeypatch, tmp_path, capsys):
    # #33b(b): omna.pid named a dead process while another copy kept running;
    # `omna stop` said "stopped" and nothing stopped.
    from omna_plugin import config
    config.ensure_home()
    config.pid_path().write_text("999999")
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()))
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {"smart": False})
    monkeypatch.setattr("time.sleep", lambda s: None)
    assert main(["stop"]) == 1
    out = capsys.readouterr().out
    assert "stopped —" not in out and "still running" in out


def test_stop_with_an_empty_omna_pid_never_signals_process_zero(monkeypatch, capsys):
    # os.kill(0, …) signals the caller's whole process group.
    from omna_plugin import config
    config.ensure_home()
    config.pid_path().write_text("")
    sent = []
    monkeypatch.setattr("os.kill", lambda pid, sig: sent.append(pid))
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    main(["stop"])
    assert 0 not in sent



# ---------------------------------------------------------------- #34b: a restart that is killed halfway still finishes
# Owner, 2026-11-21: the chat was interrupted while `omna privacy-filter off`
# was restarting the service. The old copy had been stopped, the new one was
# never started, and the whole Mac lost its AI traffic ("connection refused").
# The restart's steps now run in a separate helper process, in its own
# session, so killing the command (Ctrl-C, a cut chat) cannot reach it.

class _FakeHelper:
    def __init__(self, pid=5151, wait_raises=None):
        self.pid = pid
        self.wait_raises = wait_raises
        self.signals = []

    def wait(self, timeout=None):
        if self.wait_raises:
            raise self.wait_raises
        return 0

    def terminate(self):
        self.signals.append("terminate")

    def kill(self):
        self.signals.append("kill")


def _hand_off_setup(monkeypatch, tmp_path, helper):
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: tmp_path / "missing.plist")
    from omna_plugin import config
    config.ensure_home()
    config.pid_path().write_text("4242")
    monkeypatch.setattr("omna_plugin.cli._hand_off_restart", _real_hand_off_restart)
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {"smart": True})
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", lambda port, seconds: {"engine": "x"})
    stopped = []
    monkeypatch.setattr("os.kill", lambda pid, sig: stopped.append((pid, sig)))
    monkeypatch.setattr("omna_plugin.cli._spawn", lambda *a, **k: (_ for _ in ()).throw(AssertionError("the command itself must not start the new copy")))
    started = []

    def fake_popen(cmd, **kw):
        started.append((cmd, kw))
        return helper

    monkeypatch.setattr("subprocess.Popen", fake_popen)
    return config, started, stopped


def test_restart_is_handed_to_a_helper_the_command_kill_cannot_reach(monkeypatch, tmp_path):
    assert _real_hand_off_restart is not None, "no restart hand-off exists yet"
    helper = _FakeHelper()
    config, started, stopped = _hand_off_setup(monkeypatch, tmp_path, helper)
    _real_restart_daemon()
    assert len(started) == 1, "the restart was not handed to a helper process"
    cmd, kw = started[0]
    assert cmd[-4:-1] == ["restart-worker", "--port", "7788"] and cmd[-1] == "--smart", cmd
    assert kw.get("start_new_session") is True, "the helper must run in its own session, out of reach of Ctrl-C / a cut chat"
    assert kw.get("stdin") is not None, "the helper must not read from the command's terminal"
    assert stopped == [], "the command itself stopped the old copy; only the helper may"


def test_killing_the_restart_command_leaves_the_helper_running(monkeypatch, tmp_path):
    assert _real_hand_off_restart is not None, "no restart hand-off exists yet"
    helper = _FakeHelper(wait_raises=KeyboardInterrupt())
    config, started, stopped = _hand_off_setup(monkeypatch, tmp_path, helper)
    with pytest.raises(KeyboardInterrupt):
        _real_restart_daemon()
    assert helper.signals == [], "the command took the helper down with it"
    assert config.restart_lock_path().read_text() == str(helper.pid), \
        "the restart note must name the helper, so `omna ensure` waits for it and does not start a second copy"


def test_restart_command_says_so_when_the_service_is_not_back_after_the_helper(monkeypatch, tmp_path, capsys):
    assert _real_hand_off_restart is not None, "no restart hand-off exists yet"
    helper = _FakeHelper()
    _hand_off_setup(monkeypatch, tmp_path, helper)
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", lambda port, seconds: None)
    _real_restart_daemon()
    assert "did not come back up" in capsys.readouterr().err


def test_restart_worker_command_replaces_the_copy_and_clears_its_note(monkeypatch, tmp_path):
    import os as _os
    from omna_plugin import config
    config.ensure_home()
    config.pid_path().write_text("4242")
    config.restart_lock_path().write_text(str(_os.getpid()))   # written by the command that started this helper
    monkeypatch.setattr("os.kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()) if sig == 0 else None)
    spawned = []
    monkeypatch.setattr("omna_plugin.cli._spawn", lambda port, smart, no_restore_secrets=False: spawned.append((port, smart, no_restore_secrets)) or 4243)
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", lambda port, seconds: {"engine": "x"})
    assert main(["restart-worker", "--port", "7788", "--smart", "--no-restore-secrets"]) == 0
    assert spawned == [(7788, True, True)]
    assert not config.restart_lock_path().exists(), "the restart note must be gone once the helper is done"


def test_the_copy_a_restart_helper_starts_does_not_wait_for_that_same_restart(monkeypatch):
    # Checker 2026-11-21 (seen in a real run): the helper starts the new copy
    # with `omna start`; that copy saw the restart note (naming the helper, its
    # own parent) and waited for the restart to finish, while the helper
    # waited for it to answer. Omna stayed down ~1 minute after every change.
    import os as _os
    from omna_plugin import config
    config.ensure_home()
    config.restart_lock_path().write_text(str(_os.getppid()))     # the note names OUR parent = the helper
    monkeypatch.setattr("time.sleep", lambda s: (_ for _ in ()).throw(AssertionError("the helper's own new copy waited for the helper")))
    monkeypatch.setattr("omna_plugin.cli._who_answers", lambda port: "omna")
    assert main(["start"]) == 0


def test_start_and_ensure_check_and_spawn_under_one_lock(monkeypatch, tmp_path):
    # #42 (checker 2026-11-22): two `start -d` + an `ensure` at once each saw
    # "nothing answers" and spawned; omna.pid named a copy that died, and
    # `omna stop` could no longer stop the one that ran.
    from omna_plugin import cli as c
    held = []
    import contextlib

    @contextlib.contextmanager
    def lock():
        held.append("in"); yield; held.append("out")

    monkeypatch.setattr(c, "_start_lock", lock, raising=False)
    monkeypatch.setattr(c, "_who_answers", lambda port: held.append("who") or None)
    monkeypatch.setattr(c, "_spawn", lambda *a, **k: held.append("spawn") or 1)
    monkeypatch.setattr(c, "_wait_healthy", lambda port, s: held.append("healthy") or {"engine": "x"})
    monkeypatch.setattr(c, "_pair_chrome", lambda quiet=False: None)
    monkeypatch.setattr(c, "_restart_in_progress", lambda: False)
    c.main(["ensure", "--port", "18791"])
    assert held == ["in", "who", "spawn", "healthy", "out"], held


def test_a_restart_swaps_copies_under_the_start_lock(monkeypatch):
    # #42 checker 2026-11-22: an `ensure` waiting on the lock got it in the gap
    # between "old copy stopped" and "new copy answering" during a settings
    # restart, saw nothing on the port and started a second copy.
    from omna_plugin import cli as c
    import contextlib
    seen = []

    @contextlib.contextmanager
    def lock():
        seen.append("lock"); yield; seen.append("unlock")

    monkeypatch.setattr(c, "_start_lock", lock)
    monkeypatch.setattr(c, "_replace_running_copy", lambda *a, **k: seen.append("swap"))
    c._restart_here(18793, False, False)
    assert seen == ["lock", "swap", "unlock"], seen



def _record_spawns_keep_real_who_answers(monkeypatch):
    spawned = []
    monkeypatch.setattr("omna_plugin.cli._spawn", lambda port, smart, no_restore_secrets=False: spawned.append(port) or 4243)
    monkeypatch.setattr("omna_plugin.cli._wait_healthy", lambda port, seconds: {"engine": "x"})
    monkeypatch.setattr("omna_plugin.cli._pair_chrome", lambda quiet=False: None)
    return spawned


@pytest.mark.parametrize("err", ["ReadTimeout", "ConnectTimeout"])
@pytest.mark.parametrize("cmd", [["ensure"], ["start", "-d"], ["start"]])
def test_a_busy_omna_that_answers_slowly_is_not_started_twice(monkeypatch, cmd, err):
    # G14 (2026-12-07): busy with big pastes, Omna took over 1 s to answer its
    # health check; `omna ensure` read that as "nobody", started a second copy
    # (which could not get the port and died) and wrote it into omna.pid, so the
    # next settings change stopped the dead copy and never restarted the live one.
    import httpx
    spawned = _record_spawns_keep_real_who_answers(monkeypatch)
    monkeypatch.setattr("omna_plugin.daemon.run", lambda **k: spawned.append("foreground"))
    monkeypatch.setattr("omna_plugin.cli.httpx.get", lambda *a, **k: (_ for _ in ()).throw(getattr(httpx, err)("busy")))
    assert main(cmd) == 0
    assert spawned == [], "a second copy was started while Omna was busy"


def test_nothing_listening_still_starts_a_copy(monkeypatch):
    import httpx
    spawned = _record_spawns_keep_real_who_answers(monkeypatch)
    monkeypatch.setattr("omna_plugin.cli.httpx.get", lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("refused")))
    assert main(["ensure"]) == 0
    assert spawned == [7788]


def test_a_broken_answer_is_not_read_as_busy(monkeypatch):
    # Reviewer 2026-12-07: only a SLOW answer means "busy"; a dropped
    # connection must not make `omna ensure` say all is well.
    import httpx
    spawned = _record_spawns_keep_real_who_answers(monkeypatch)
    monkeypatch.setattr("omna_plugin.cli.httpx.get", lambda *a, **k: (_ for _ in ()).throw(httpx.RemoteProtocolError("dropped")))
    assert main(["ensure"]) == 0
    assert spawned == [7788]


def test_a_restart_keeps_smart_masking_when_the_busy_copy_does_not_answer(monkeypatch):
    from omna_plugin import config
    config.ensure_home()
    config.pid_path().write_text("4242")
    pol = Policy.load(); pol.smart = "on"; pol.save()
    got = []
    monkeypatch.setattr("omna_plugin.mac.launchd.plist_path", lambda: config.home() / "no-such.plist")
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: None)
    monkeypatch.setattr("omna_plugin.cli._hand_off_restart", lambda port, smart, nrs: got.append(smart))
    _real_restart_daemon()
    assert got == [True]


def test_status_waits_for_a_busy_copy_before_saying_not_running(monkeypatch):
    # G14 run 3 (2026-12-07): a fresh copy loading its smart models took over
    # 1 s to answer, and `omna status` said "NOT running — nothing is masked".
    import httpx
    seen = []

    def get(url, timeout=None, **k):
        seen.append(timeout)
        if timeout is None or timeout < 3:
            raise httpx.ReadTimeout("busy")
        return httpx.Response(200, json={"smart": True, "requests_this_run": 0})
    monkeypatch.setattr("omna_plugin.cli.httpx.get", get)
    from omna_plugin import cli
    assert cli._health(7788, timeout=5.0)["smart"] is True
    assert cli._health(7788) is None


def test_init_says_to_restart_ai_apps_and_browsers(monkeypatch, capsys, tmp_path):
    """An app or browser open since before the setup keeps its old connection:
    the ChatGPT app sends past Omna, an open Claude Code window refuses the new
    certificate. One line says what to do, the same for every app."""
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / ".omna"))
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: {"backup": None})
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: {"sudo_rc": 0})
    assert main(["init"]) == 0
    out = capsys.readouterr()[0]
    assert out.count("To use Omna, restart your AI apps and browsers.") == 1 and "to do once" not in out


def test_init_whose_password_step_failed_does_not_ask_for_a_restart(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / ".omna"))
    monkeypatch.setattr("omna_plugin.claude_code.init", lambda path, port=None, **k: {"backup": None})
    monkeypatch.setattr("omna_plugin.mac.setup.apply", lambda api_port=None: {"sudo_rc": 1})
    monkeypatch.setattr("omna_plugin.cli._mac_apps_route", lambda: None)
    assert main(["init"]) == 1
    assert "restart your AI apps" not in capsys.readouterr()[0]


# ---- reviewer F07/F08 (2026-12-12): never point at a command that does not exist ----
def test_no_command_output_names_a_command_omna_does_not_have(capsys, monkeypatch):
    from omna_plugin import cli
    names = {c for c in cli.build_parser()._subparsers._group_actions[0].choices}
    assert "restart" not in names
    main(["enable", "claude-code"])
    main(["allow", "Zork Plan"])
    main(["mask-always", "Project Falcon"])
    out, err = capsys.readouterr()
    assert "omna restart" not in out + err
    assert "Restart the proxy" not in out + err


def test_a_saved_setting_says_whether_omna_restarted(capsys, monkeypatch):
    monkeypatch.setattr("omna_plugin.cli._restart_daemon", lambda a=None, **kw: True)
    main(["enable", "cursor"])
    assert "Omna restarted" in capsys.readouterr().out
    monkeypatch.setattr("omna_plugin.cli._restart_daemon", lambda a=None, **kw: False)
    main(["enable", "cursor"])
    assert "next time Omna starts" in capsys.readouterr().out


def test_enable_refuses_a_word_that_is_not_a_tool_and_suggests_the_closest(capsys):
    assert main(["enable", "claud-code"]) == 2
    out, err = capsys.readouterr()
    assert "not a tool Omna knows" in err and "claude-code" in err
    assert "claud-code" not in Policy.load().tools
    assert main(["enable", "notatool"]) == 2
    assert "notatool" not in Policy.load().tools


# ---- reviewer B28 / F13 (2026-12-12) ----
def test_omna_dash_dash_version_prints_the_version(capsys):
    assert main(["--version"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("omna-plugin ") and "engine" in out


def test_omna_alone_shows_the_short_help_not_an_error(capsys):
    assert main([]) == 0
    out, err = capsys.readouterr()
    assert "omna status" in out and "omna help" not in err and "error" not in err.lower()


def test_the_help_says_nothing_about_an_uninstall_button():
    """F14: the Mac panel has no Uninstall button (Constitution 5)."""
    from omna_plugin import cli
    text = cli.help_text() + cli.help_all_text()
    assert "Uninstall button" not in text
    for line in text.splitlines():
        if "menu bar" in line:
            assert "Uninstall" not in line, line


def test_omna_smart_does_not_say_on_while_the_model_failed_to_download(capsys, monkeypatch):
    """Reviewer B17 / 'Every command' (2026-12-12): `omna smart` printed "Smart masking is on"
    right after `omna status` said it was not working."""
    from omna_plugin.policy import Policy
    pol = Policy.load(); pol.smart = "on"; pol.save()
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {
        "ok": True, "smart": True, "smart_models": [], "smart_failed": {"compact": "Dns Failed huggingface.co"}})
    assert main(["smart"]) == 0
    out = capsys.readouterr().out
    assert "NOT working" in out and "Smart masking is ON" not in out
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: {
        "ok": True, "smart": True, "smart_models": ["compact"], "smart_failed": {}})
    assert main(["smart"]) == 0
    assert "Smart masking is ON" in capsys.readouterr().out


def test_log_says_when_omna_itself_did_not_send_a_message(capsys):
    """Found 2026-12-25 while building the new log screen: a message Omna refused (a secret it could
    not hide) has status 400, and read as "request rejected by the provider"."""
    from omna_plugin import receipts
    for note in ("secret-not-hidden", "unparseable", "mask-failed"):
        receipts.append({"door": "api", "route": "/v1/messages", "host": "api.anthropic.com", "status": 400, "masked": {}, "note": note})
    assert main(["log"]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert out.count("Omna did not send it") == 3 and "provider" not in out and "rejected" not in out


def test_log_tells_a_pause_a_stop_and_a_resume_apart(capsys):
    """Reviewer 'Every command' (2026-12-12): a stop showed as 'pause' in `omna log`."""
    from omna_plugin import pause
    pause.begin("stop")
    pause.end("start")
    pause.begin("menubar")
    pause.end("click")
    assert main(["log"]) == 0
    out = capsys.readouterr().out
    assert "Omna was stopped" in out and "Omna was paused" in out and out.count("Omna was back on") == 2


def test_status_says_when_a_receipt_could_not_be_written(capsys, monkeypatch, tmp_path):
    # Issue #186: a receipt that could not be written was dropped silently, and
    # status still said "none changed ✓".
    import os
    from omna_plugin import config
    from omna_plugin import receipts as receipts_mod
    from omna_plugin.engine import MaskingSession
    from omna_plugin.pipeline import MaskStats, Pipeline
    monkeypatch.setattr("omna_plugin.cli._health", lambda port, **k: _fake_health(None))   # never this Mac's real proxy
    p = Pipeline(MaskingSession())
    rec = dict(door="api", route="/v1/messages", host="api.anthropic.com", status=200,
               stats=MaskStats(counts={"EMAIL": 1}), nbytes=10, ms=5, stream=False, app=None, note=None, session_id=None)
    p.receipt(**rec)
    os.chmod(config.receipts_path(), 0o444)
    try:
        p.receipt(**rec)                       # still returns: the message itself must go
    finally:
        os.chmod(config.receipts_path(), 0o644)
    assert receipts_mod.count() == 1
    assert main(["status"]) == 0
    out, _ = capsys.readouterr()
    assert "✓" not in out.split("Proof", 1)[1].split("\n", 1)[0]
    assert "1 record could not be written" in out
    receipts_mod.append({"masked": {}})       # writing works again: the warning goes away
    assert main(["status"]) == 0
    assert "could not be written" not in capsys.readouterr()[0]
