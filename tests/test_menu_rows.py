"""Issue 14 (owner 2026-12-05: "I like this menu bar but make sure each button
works properly as a real user"): the retired Mac app's menu with the curl
command's words. Every line is black (clickable) — macOS greys anything else."""

import sys
import types

from omna_plugin import menubar, pause

H = {"doors": {"system": True}, "masking": "smart"}
ACTIONS = {"pause", "report", "login", "reports", "restore", "style", "settings", "log", "uninstall", "quit"}


def _lines(rows):
    return [("---" if r[0] == "sep" else r[1]) for r in rows]


def _on(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    monkeypatch.setattr(pause, "minutes_left", lambda now=None: None)


def test_on_menu_is_the_approved_mock_up(monkeypatch):
    _on(monkeypatch)
    v = menubar.menu_view(H, (29, 213), ("Wi-Fi", True), True)
    assert _lines(menubar.menu_rows(v)) == [
        "213 private details hidden today",
        "29 messages to AI · Claude Code, Chrome, Mac apps",
        "---",
        "🛡 Masking: ON — click to pause 15 min",
        "See what Omna hid today…",
        "---",
        "Show real details in AI replies (browsers)",
        "Lifelike stand-ins (browsers)",
        "Launch at login",
        "---",
        "Settings…",
        "Open log",
        "---",
        "Uninstall Omna…",
        "Quit Omna (masking keeps running)",
    ]


def test_shortcuts_are_the_mac_apps(monkeypatch):
    _on(monkeypatch)
    keys = {r[1]: r[4] for r in menubar.menu_rows(menubar.menu_view(H, (1, 1), None, True)) if len(r) > 4}
    # Pause is ⌘P, not the Mac app's ⌘.: macOS reads ⌘. as "cancel" and closes
    # the open menu (issue 10, checked on the real menu 2026-12-07).
    assert keys == {menubar.PAUSE_LABEL: "p", "Settings…": ",", menubar.QUIT_LABEL: "q"}


def test_no_line_is_grey(monkeypatch):
    _on(monkeypatch)
    for v in (menubar.menu_view(H, (1, 1), None, True), menubar.menu_view(None)):
        for r in menubar.menu_rows(v):
            assert r[0] in ("info", "sep") or r[2] in ACTIONS, r


def test_paused_menu_is_red_and_offers_turn_back_on(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: True)
    monkeypatch.setattr(pause, "minutes_left", lambda now=None: 12)
    rows = menubar.menu_rows(menubar.menu_view(H, (1, 1), None, True))
    assert rows[0] == ("info", "Omna is paused — nothing is hidden", "alert")
    assert "Masking: PAUSED — click to turn back on (12 min left)" in _lines(rows)
    assert menubar.PAUSE_LABEL not in _lines(rows) and menubar.REPORT_LABEL not in _lines(rows)


def test_off_menu_when_omna_is_not_running(monkeypatch):
    _on(monkeypatch)
    v = menubar.menu_view(None)
    assert v["panel"] == [("Omna is off — nothing is hidden", "alert"),
                          ("AI apps and websites see everything you send", "text")]
    assert "Masking: OFF — click to turn on" in _lines(menubar.menu_rows(v))


def test_red_lines_and_plain_counts(monkeypatch):
    _on(monkeypatch)
    assert ("Not covered on Wi-Fi — run omna init", "alert") in menubar.menu_view(H, (1, 1), ("Wi-Fi", False), True)["panel"]
    v = menubar.menu_view(H, (1, 1), None, True)
    assert v["panel"] == [("1 private detail hidden today", "text"), ("1 message to AI · Claude Code, Chrome, Mac apps", "text")]
    assert menubar.menu_view(H, (2, 0), None, False)["panel"][1] == ("2 messages to AI · Chrome, Mac apps", "text")
    v = menubar.menu_view({"requests_this_run": 1}, None, None, True)
    assert ("Browsers and Mac AI apps are NOT covered (turned off)", "alert") in v["panel"]
    failed = {**H, "masking": "fast-smart-not-ready", "smart_failed": {"compact": "offline"}}
    assert ("Names in sentences are NOT hidden — restart Omna", "alert") in menubar.menu_view(failed, (0, 0))["panel"]


def _fake_pystray(monkeypatch):
    class Item:
        def __init__(self, text, action, checked=None, enabled=True, **_):
            self.text, self.action, self.checked = text, action, checked

    fake = types.SimpleNamespace(MenuItem=Item, Menu=lambda *items: list(items))
    fake.Menu.SEPARATOR = "sep"
    monkeypatch.setitem(sys.modules, "pystray", fake)
    return Item


def test_every_line_runs_its_own_action_and_every_tick_reads_its_own_setting(monkeypatch):
    called = []
    for name in ("_toggle_masking", "_open_report", "_toggle_login_item", "_toggle_reports", "_open_log",
                 "_toggle_restore_browser", "_toggle_realistic_style", "_confirm_and_uninstall", "_quit",
                 "_settings_dialog"):
        monkeypatch.setattr(menubar, name, lambda *a, n=name, **k: called.append(n))
    for name in ("_reports_enabled", "_restore_browser", "_realistic_style"):
        monkeypatch.setattr(menubar, name, lambda n=name: n)
    monkeypatch.setattr(menubar.threading, "Thread", lambda target, args, daemon: types.SimpleNamespace(
        start=lambda: target(*args)))
    Item = _fake_pystray(monkeypatch)
    _on(monkeypatch)
    actions, checks = menubar._wiring({"paused": False}, {"h": H}, 7788)
    items = [i for i in menubar._to_items(menubar.menu_rows(menubar.menu_view(H, (1, 1), None, True)), actions, checks)
             if isinstance(i, Item)]
    want = {menubar.PAUSE_LABEL: "_toggle_masking", menubar.REPORT_LABEL: "_open_report",
            menubar.LOGIN_LABEL: "_toggle_login_item", menubar.RESTORE_LABEL: "_toggle_restore_browser",
            menubar.STYLE_LABEL: "_toggle_realistic_style", "Settings…": "_settings_dialog", "Open log": "_open_log",
            "Uninstall Omna…": "_confirm_and_uninstall", menubar.QUIT_LABEL: "_quit"}
    by_text = {i.text: i for i in items}
    for i in items[:2]:                  # the two black info lines: a click does nothing
        called.clear()
        i.action()
        assert called == [], i.text
    for text, fn in want.items():
        called.clear()
        act = by_text[text].action
        act(None) if fn in ("_confirm_and_uninstall", "_quit") else act()
        assert called == [fn], text
    assert by_text[menubar.RESTORE_LABEL].checked(None) == "_restore_browser"
    assert by_text[menubar.STYLE_LABEL].checked(None) == "_realistic_style"


def test_settings_dialog_switches_only_the_one_picked(monkeypatch):
    state = {"restore": False, "style": True, "login": True, "reports": True}
    checks = {k: (lambda k=k: state[k]) for k in state}
    actions = {k: (lambda k=k: state.__setitem__(k, not state[k])) for k in state}
    monkeypatch.setattr(menubar.sys, "platform", "darwin")
    answers = iter([f"{menubar.STYLE_LABEL}: ON", "DONE"])
    scripts = []

    def run(cmd, **_):
        scripts.append(cmd[-1])
        return types.SimpleNamespace(stdout=next(answers) + "\n")
    monkeypatch.setattr(menubar.subprocess, "run", run)
    menubar._settings_dialog(actions, checks)
    assert state == {"restore": False, "style": False, "login": True, "reports": True}
    assert f'"{menubar.REPORTS_LABEL}: ON"' in scripts[0] and f'"{menubar.STYLE_LABEL}: OFF"' in scripts[1]
    assert "multiple selections" not in scripts[0]
