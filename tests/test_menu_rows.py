"""Issue 14 (2026-12-03): the menu-bar menu, judged as a non-technical person.
Every line is either the black status block or something you can click —
macOS greys anything else, and grey lines "do not make any sense" (owner)."""

from datetime import date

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
    rows = menubar.menu_rows(v, ["10:11  Claude Code · 1 email address"])
    texts = _texts(rows)
    assert menubar.PAUSE_LABEL in texts
    for label in (menubar.LOGIN_LABEL, menubar.REPORTS_LABEL, menubar.RESTORE_LABEL,
                  menubar.STYLE_LABEL, menubar.QUIT_LABEL, "Uninstall Omna…"):
        assert label in texts
    for word in ("shield", "realistic", "on-device", "rules +"):
        assert not any(word in t.lower() for t in texts), word


def test_no_line_is_grey(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    for v in (menubar.menu_view(H, (1, 1), None, True), menubar.menu_view(None)):
        for r in _flat(menubar.menu_rows(v, ["10:11  Chrome · 2 names"])):
            assert r[0] in ("panel", "menu", "sep") or r[2] in ACTIONS, r


def test_paused_menu_is_red_and_offers_turn_back_on(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: True)
    monkeypatch.setattr(pause, "minutes_left", lambda now=None: 12)
    v = menubar.menu_view(H, (1, 1), None, True)
    assert v["panel"][0][1] == "alert" and "paused" in v["panel"][0][0]
    assert "12 min" in v["panel"][1][0]
    assert "Turn Omna back on now" in _texts(menubar.menu_rows(v, []))
    assert menubar.PAUSE_LABEL not in _texts(menubar.menu_rows(v, []))


def test_wifi_not_routed_is_a_red_line(monkeypatch):
    monkeypatch.setattr(pause, "masking_off", lambda now=None: False)
    v = menubar.menu_view(H, (1, 1), ("Wi-Fi", False), True)
    assert ("Not covered on Wi-Fi — run omna init", "alert") in v["panel"]


def test_recent_hidden_newest_first_and_each_detail_once():
    d = date.today().isoformat()
    recs = [
        {"ts": f"{d}T09:00:00-0500", "door": "api", "finds": [{"entity": "EMAIL", "fp": ["a"]}]},
        {"ts": f"{d}T09:05:00-0500", "door": "api", "finds": [{"entity": "EMAIL", "fp": ["a"]}]},  # resent history
        {"ts": f"{d}T09:10:00-0500", "door": "chrome", "finds": [{"entity": "PERSON", "fp": ["b", "c"]}]},
        {"ts": "1999-01-01T09:10:00-0500", "door": "chrome", "finds": [{"entity": "PHONE", "fp": ["z"]}]},
    ]
    assert menubar.recent_hidden(3, recs) == ["09:10  Chrome · 2 names", "09:00  Claude Code · 1 email address"]
