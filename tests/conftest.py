import pytest


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def _never_touch_the_real_keychain(monkeypatch):
    """Registry encryption is OFF for the whole suite unless a test opts in.

    `OMNA_HOME` isolates every test's files into a tmp directory, but the macOS
    Keychain is machine-wide: without this, running the tests would mint (and
    leave behind) a real key in the developer's own login keychain. Tests that
    need a working key install the in-memory fake from `test_vault.py`.
    """
    monkeypatch.setenv("OMNA_REGISTRY_ENCRYPTION", "off")


@pytest.fixture(autouse=True)
def _never_touch_the_real_browsers(monkeypatch, tmp_path_factory):
    """Native-messaging registration (finding 6) writes into the browsers'
    own settings folders. No test may touch the developer's real Chrome, or
    read the Mac app's real dev-ID list: by default there are no browsers on
    the machine; a test that needs one points this at its own tmp folder."""
    from omna_plugin import extension_auth

    monkeypatch.setattr(extension_auth, "_browser_roots", lambda: [])
    nowhere = tmp_path_factory.mktemp("no-mac-app") / "dev_extension_ids"
    monkeypatch.setattr(extension_auth, "_mac_app_dev_ids", lambda: nowhere)


@pytest.fixture(autouse=True)
def _never_touch_the_real_home_folder(monkeypatch, tmp_path_factory):
    """Every tool Omna wires keeps its settings under the person's home folder
    (~/.claude, ~/.codex, ~/.aider.conf.yml, ~/.continue). A test that runs
    `omna uninstall` or `omna init` without replacing each of those by hand
    would edit the developer's REAL files — one such test existed
    (found 2026-11-14 while checking that uninstall reverses everything).
    The whole suite now has a throwaway home folder."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    # The ChatGPT app on the developer's Mac must not make a test "find" Codex.
    monkeypatch.setattr("omna_plugin.codex.APP", home / "no-chatgpt-app")
    # The smart models' old cache (smart.old_model_caches) follows HOME, or
    # XDG_CACHE_HOME when set: never let a test move the real one (item 48).
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)


@pytest.fixture(autouse=True)
def _never_reconnect_the_real_browsers(monkeypatch):
    """Omna reconnects Safari and DuckDuckGo when it goes on (item 77). In a test
    no browser is open, unless the test says so."""
    from omna_plugin.mac import browsers

    monkeypatch.setattr(browsers, "_pids", lambda: [])


@pytest.fixture(autouse=True)
def _never_send_install_counts(monkeypatch):
    """`omna init` / `omna uninstall` send one install/uninstall count to
    omna.dev. No test may reach the network or inflate the real count; the
    tests for that ping (test_installping.py) turn this back on with a fake."""
    monkeypatch.setenv("OMNA_NO_TELEMETRY", "1")
    monkeypatch.setenv("OMNA_NO_NOTIFY", "1")       # no real Mac notification from a test run


@pytest.fixture(autouse=True)
def _never_close_real_menu_bars(monkeypatch):
    """#35: stop_other_menu_bars() closes Omna menu-bar processes on this Mac.
    No test may close the developer's real one: it is a no-op unless a test
    calls the real function with its own fake process list."""
    from omna_plugin import menubar

    monkeypatch.setattr(menubar, "stop_other_menu_bars", lambda: None)


@pytest.fixture(autouse=True)
def _never_touch_the_real_menu_bar_app(monkeypatch, tmp_path_factory):
    """2026-11-22: `omna ensure` repairs /Applications/Omna Plugin.app, and a
    test that ran `ensure` rebuilt the developer's REAL app to point at the
    test copy. Every test gets a throwaway app path."""
    from omna_plugin.mac import app_bundle

    monkeypatch.setattr(app_bundle, "APP_PATH", tmp_path_factory.mktemp("apps") / "Omna Plugin.app")
    from omna_plugin.mac import setup

    monkeypatch.setattr(setup, "COMMAND_LINK", tmp_path_factory.mktemp("usr-local-bin") / "omna")


@pytest.fixture(autouse=True)
def _no_wait_for_open_claude_chats(monkeypatch):
    """Row 7: claude_code waits OPEN_CHAT_WAIT_S (5 s) so open Claude Code chats
    take a blanked value before the line is deleted. No test chat is open;
    tests that check the order record the in-between file themselves."""
    from omna_plugin import claude_code

    monkeypatch.setattr(claude_code, "OPEN_CHAT_WAIT_S", 0, raising=False)


@pytest.fixture(autouse=True)
def _no_real_claude_code_sessions(monkeypatch):
    """Bug 4 (1.20): `omna status` looks at this computer's running programs for
    Claude Code sessions that skip the user settings. A developer's own open
    chats must never change a test's result: every test starts with none
    running; a test of that check gives it its own list."""
    from omna_plugin import claude_code

    monkeypatch.setattr(claude_code, "_own_processes", lambda: "")


@pytest.fixture(autouse=True)
def _never_touch_the_real_network_settings(monkeypatch):
    """Issue 17: a Pause switches this Mac's auto-proxy off and back on with
    `networksetup`. No test may change the developer's real network settings:
    every networksetup call that would CHANGE a setting is refused here; tests
    of that code give it their own fake (tests/test_pause_steps_aside.py)."""
    from omna_plugin.mac import netproxy

    import subprocess as real

    from omna_plugin import pause

    # A Pause in any other test leaves the network settings alone entirely.
    monkeypatch.setattr(pause, "_mac_wide", lambda step: [])

    def guarded(cmd, *a, **k):
        if any(str(x).startswith("-set") for x in cmd):
            raise AssertionError(f"a test tried to change this Mac's network settings: {cmd}")
        return real.run(cmd, *a, **k)      # reading the settings is harmless

    monkeypatch.setattr(netproxy, "subprocess", type("OnlyReads", (), {
        "run": staticmethod(guarded), "SubprocessError": real.SubprocessError})())


@pytest.fixture(autouse=True)
def _no_browser_has_the_extension_yet():
    """Decision 18 keeps "which browser has Omna's extension" in memory; every
    test starts with none known, and the extension check-in never runs lsof."""
    from omna_plugin import onemasker, proxy
    onemasker.forget()
    proxy._RESOLVER[:] = [type("NoApp", (), {"resolve": staticmethod(lambda peer: None)})()]
    yield
    onemasker.forget()
    proxy._RESOLVER[:] = []


@pytest.fixture(autouse=True)
def _restore_on_reply_is_on(request, monkeypatch):
    """Most tests check HOW values are put back, so they run as a person who
    turned "Restore on reply" on. The switch itself (one switch for every app,
    off by default — issue 14) is tested in test_restore_switch.py, which marks
    itself ``restore_default``."""
    if request.node.get_closest_marker("restore_default"):
        return
    from omna_plugin import policy, proxy, system_door
    monkeypatch.setattr(policy, "restore_on", lambda: True)
    monkeypatch.setattr(proxy, "restore_on", lambda: True)
    monkeypatch.setattr(system_door.OmnaAddon, "_restore_switch", lambda self: True)


@pytest.fixture(autouse=True)
def _smart_download_state_never_leaks_between_tests():
    """smart.py remembers which models failed to download (and which arrived) in module
    variables. A test that made a download fail used to leave that memory behind, so the
    next test that read it saw a failure it never caused — it depended on test order (B16).
    Every test starts from nothing failed and ends with the state put back."""
    from omna_plugin import smart

    arrived = {name: event.is_set() for name, event in smart._ready.items()}
    smart._failed.clear()
    yield
    smart._failed.clear()
    for name, was in arrived.items():
        smart._ready[name].set() if was else smart._ready[name].clear()
