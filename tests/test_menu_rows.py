"""Issue 14 (2026-12-03): the menu-bar menu, judged as a non-technical person.
Every line is either the black status block or something you can click —
macOS greys anything else, and grey lines "do not make any sense" (owner)."""


from omna_plugin import menubar, pause

ACTIONS = {"pause", "report", "login", "reports", "restore", "style", "uninstall", "quit"}
H = {"doors": {"system": True}, "masking": "smart"}


def _flat(rows):
    for r in rows:
        yield r
        if r[0] == "menu":
            yield from _flat(r[2])


def _texts(rows):
    out = []
    for r in _flat(rows):
        if r[0] == "panel":
            out += [t for t, _ in r[1]]
        elif r[0] in ("item", "menu"):
            out.append(r[1])
    return out


def test_on_menu_says_on_count_and_coverage(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    v = menubar.menu_view(H, (876, 490), ("Wi-Fi", True), True)
    assert v["panel"][0] == ("Omna is on", "title")
    assert "490 private details hidden today" in _texts([("panel", v["panel"])])
    rows = menubar.menu_rows(v)
    texts = _texts(rows)
    assert menubar.PAUSE_LABEL in texts
    for label in (menubar.LOGIN_LABEL, menubar.REPORTS_LABEL, menubar.RESTORE_LABEL,
                  menubar.STYLE_LABEL, menubar.QUIT_LABEL, "Uninstall Omna…"):
        assert label in texts
    for word in ("shield", "realistic", "on-device", "rules +"):
        assert not any(word in t.lower() for t in texts), word


def test_no_line_is_grey(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    monkeypatch.setattr(pause, "minutes_left", lambda now=None: None)   # never the real pause file
    for v in (menubar.menu_view(H, (1, 1), None, True), menubar.menu_view(None)):
        for r in _flat(menubar.menu_rows(v)):
            assert r[0] in ("panel", "menu", "sep") or r[2] in ACTIONS, r


def test_paused_menu_is_red_and_offers_turn_back_on(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: True)
    monkeypatch.setattr(pause, "minutes_left", lambda now=None: 12)
    v = menubar.menu_view(H, (1, 1), None, True)
    assert v["panel"][0][1] == "alert" and "paused" in v["panel"][0][0]
    assert "12 min" in v["panel"][1][0]
    assert "Turn Omna back on now" in _texts(menubar.menu_rows(v))
    assert menubar.PAUSE_LABEL not in _texts(menubar.menu_rows(v))


def test_wifi_not_routed_is_a_red_line(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    v = menubar.menu_view(H, (1, 1), ("Wi-Fi", False), True)
    assert ("Not covered on Wi-Fi — run omna init", "alert") in v["panel"]


def test_off_menu_when_omna_is_not_running(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    monkeypatch.setattr(pause, "minutes_left", lambda now=None: None)
    v = menubar.menu_view(None)
    assert v["panel"] == [("Omna is off — nothing is hidden", "alert"),
                          ("AI apps and websites see everything you send", "text")]
    texts = _texts(menubar.menu_rows(v))
    assert "Turn Omna on" in texts and "See what Omna hid today…" not in texts


def test_one_detail_reads_as_one_and_missing_doors_do_not_crash(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    assert ("1 private detail hidden today", "text") in menubar.menu_view(H, (1, 1), None, True)["panel"]
    v = menubar.menu_view({"requests_this_run": 1}, None, None, True)
    assert v["panel"][1] == ("0 private details hidden today", "text")
    assert ("Browsers and Mac AI apps are NOT covered (turned off)", "alert") in v["panel"]


def test_failed_smart_download_is_a_red_line_and_loading_is_not(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    failed = {**H, "masking": "fast-smart-not-ready", "smart_failed": {"compact": "offline"}}
    assert ("Names in sentences are NOT hidden — restart Omna", "alert") in menubar.menu_view(failed, (0, 0))["panel"]
    loading = {**H, "masking": "fast-smart-not-ready"}
    assert not any(style == "alert" for _t, style in menubar.menu_view(loading, (0, 0))["panel"])


def test_every_line_runs_its_own_action_and_every_tick_reads_its_own_setting(monkeypatch):
    """Clicks, not just words (review 2026-12-05): each line is wired to the
    right function and each Settings tick reads the right setting."""
    import sys
    import types

    called = []
    for name in ("_toggle_masking", "_open_report", "_toggle_login_item", "_toggle_reports",
                 "_toggle_restore_browser", "_toggle_realistic_style", "_confirm_and_uninstall", "_quit"):
        monkeypatch.setattr(menubar, name, lambda *a, n=name, **k: called.append(n))
    for name in ("_reports_enabled", "_restore_browser", "_realistic_style"):
        monkeypatch.setattr(menubar, name, lambda n=name: n)

    class Item:
        def __init__(self, text, action, checked=None, enabled=True, **_):
            self.text, self.action, self.checked = text, action, checked

    fake = types.SimpleNamespace(MenuItem=Item, Menu=lambda *items: list(items))
    fake.Menu.SEPARATOR = "sep"
    monkeypatch.setitem(sys.modules, "pystray", fake)
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    actions, checks = menubar._wiring({"paused": False}, {"h": H}, 7788)
    items = menubar._to_items(menubar.menu_rows(menubar.menu_view(H, (1, 1), None, True)), actions, checks)

    def flat(xs):
        for x in xs:
            if isinstance(x, Item) and isinstance(x.action, list):
                yield from flat(x.action)
            elif isinstance(x, Item):
                yield x

    by_text = {i.text: i for i in flat(items) if i.action is not None}
    want = {menubar.PAUSE_LABEL: "_toggle_masking", "See what Omna hid today…": "_open_report",
            menubar.LOGIN_LABEL: "_toggle_login_item", menubar.REPORTS_LABEL: "_toggle_reports",
            menubar.RESTORE_LABEL: "_toggle_restore_browser", menubar.STYLE_LABEL: "_toggle_realistic_style",
            "Uninstall Omna…": "_confirm_and_uninstall", menubar.QUIT_LABEL: "_quit"}
    assert set(by_text) == set(want)
    for text, fn in want.items():
        called.clear()
        act = by_text[text].action
        act(None) if fn in ("_confirm_and_uninstall", "_quit") else act()
        assert called == [fn], text
    ticks = {menubar.REPORTS_LABEL: "_reports_enabled", menubar.RESTORE_LABEL: "_restore_browser",
             menubar.STYLE_LABEL: "_realistic_style"}
    for text, setting in ticks.items():
        assert by_text[text].checked(None) == setting, text
