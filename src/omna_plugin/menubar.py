"""``omna menubar`` — a small always-visible status icon: on/off, what's covered, Uninstall.

Polls the API door's own ``/omna/health`` (the same data ``omna status`` prints); no new
backend endpoint. Started automatically at login via its own launchd agent (installed by
``mac/setup.py``) — the ONLY launchd agent Omna installs. The proxy itself has no separate
login item; this process supervises it as a plain subprocess (``omna ensure``/``omna stop``/
``omna start -d``, the same pidfile-based primitives the CLI already uses on its own), so a
non-technical person sees exactly one entry in System Settings → Login Items.
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx

from . import config, pause, receipts
from .mac import browsers
from .screen import count as _plural

POLL_SECONDS = 4
LOGO_PATH = Path(__file__).parent / "assets" / "menubar-icon.png"
_last_logo = None   # the last picture that opened (see _icon_image)
# RED — shown whenever Omna is not masking (paused or not running). It was a
# calm grey, for a state in which browsers go to the AI unmasked (security
# review 2026-11-11, finding 16).
OFF_DOT_COLOR = (220, 38, 38, 255)
# #45 (owner 2026-11-22): the logo is the website's own O in its own colours
# on a clear background (scripts/make_menubar_icon.py draws it from favicon.svg).
# OFF: the same O in grey, which reads on a light and on a dark menu bar, with
# the red dot just outside its top-right corner so the ring stays whole.
OFF_LOGO_COLOR = (142, 142, 147, 255)
OFF_DOT_AT = (0.84, 0.16, 0.12)   # centre x, centre y, radius, as parts of the width



_CLIENT: list = []   # one kept-open local connection for the 10-second check (issue 20)


def _health(port: int) -> dict | None:
    try:
        if not _CLIENT:
            # Both ends keep it open longer than the gap between checks
            # (daemon.KEEP_ALIVE_S): httpx's own default dropped it after 5 s.
            _CLIENT.append(httpx.Client(timeout=1.0, trust_env=False, limits=httpx.Limits(keepalive_expiry=60)))
        r = _CLIENT[0].get(f"{config.base_url(port)}/omna/health")
        if r.status_code == 200:
            return r.json()
    except httpx.HTTPError:
        pass
    return None


# Menu words (#44, client test 2026-11-22): plain words, the same as `omna
# status` and Omna for Chrome use.
REPORTS_LABEL = "Keep receipts on this Mac"
RESTORE_LABEL = "Restore on reply"
STYLE_LABEL = "Lifelike stand-ins (browsers)"
LOGIN_LABEL = "Launch at login"
QUIT_LABEL = "Quit Omna (masking keeps running)"
PAUSE_LABEL = "🛡 Masking: ON — click to pause 15 min"
REPORT_LABEL = "See what Omna hid today…"
SETTINGS_LABEL = "Settings…"
LOG_LABEL = "Open log"
UNINSTALL_LABEL = "Uninstall Omna…"
FINISH_LABEL = "Finish update"

ROUTE_SECONDS = 30   # how often to re-read which network carries this Mac's internet
_route_cache: dict = {"at": 0.0, "val": None}
_today_cache: dict = {"key": None, "val": (0, 0)}


def today_counts() -> tuple[int, int]:
    """(messages to AI, private details hidden) today — the same numbers as
    `omna status`, from the receipts of every door (#44: the old counters saw
    only the coding-tools door, so they said 0 while Chrome and the Mac apps
    sent hundreds). Re-read only when the receipts file or the day changed."""
    from datetime import date

    from . import cli

    key = (date.today().isoformat(), receipts.stamp())
    if key != _today_cache["key"]:
        msgs, _refused, details = cli.today_counts()
        _today_cache.update(key=key, val=(msgs, details))
    return _today_cache["val"]


def mac_apps_route():
    """(network service, routed through Omna?) — the same check as `omna
    status` (#44: the menu said "every app" while Wi-Fi was not routed)."""
    from . import cli

    now = time.time()
    if pause.masking_off():
        # Issue 17: a Pause switches the Mac-wide setting off on purpose; saving
        # that answer showed "Not covered on Wi-Fi" for 30 s after Resume (reviewer).
        # The paused menu does not show it, so nothing is read or saved.
        _route_cache.update(at=0.0, val=None)
        return None
    if now - _route_cache["at"] > ROUTE_SECONDS:
        _route_cache.update(at=now, val=cli._mac_apps_route())
    return _route_cache["val"]


def _icon_image(on: bool, logo_color=OFF_LOGO_COLOR):
    from PIL import Image, ImageDraw

    global _last_logo
    try:
        img = Image.open(LOGO_PATH).convert("RGBA")
        _last_logo = img.copy()
    except OSError:
        # An upgrade replaces this file while the icon runs (client test
        # 2026-11-21, #18): the drawing thread died and the icon vanished.
        # Keep drawing with the last good picture, or a plain dot.
        img = _last_logo.copy() if _last_logo is not None else Image.new("RGBA", (44, 44), (0, 0, 0, 0))
        if _last_logo is None:
            ImageDraw.Draw(img).ellipse((8, 8, 36, 36), fill=(30, 30, 30, 255))
    if not on:
        grey = Image.new("RGBA", img.size, logo_color)
        grey.putalpha(img.getchannel("A"))
        img = grey
        w = img.width
        cx, cy, r = (part * w for part in OFF_DOT_AT)
        ImageDraw.Draw(img).ellipse((cx - r, cy - r, cx + r, cy + r), fill=OFF_DOT_COLOR)
    return img


def _toggle_masking(h: dict | None, state: dict) -> None:
    """Pause = Omna keeps running and masks nothing: everything goes to the
    AI UNMASKED, open Claude Code chats included (issue 16, 2026-12-03 — a
    Pause used to stop the proxy, which cut every open chat off).

    So a pause is loud and short (`pause.py`): red in the menu bar, a line in
    the receipts when it starts and when it ends, and it ends by itself after
    15 minutes (the poll loop below). Clicking again while paused resumes.
    `state["paused"]` records a deliberate pause."""
    if h and not pause.masking_off():
        # Issue 16 (2026-12-03): Omna keeps running and masks nothing
        # (pause.masking_off). Stopping it cut off every open Claude Code chat.
        state["paused"] = True
        pause.begin("menubar")
    else:
        _resume(state, "click")


def _resume(state: dict, why: str) -> None:
    state["paused"] = False
    pause.end(why)
    _route_cache.update(at=0.0, val=None)   # the setting was just switched back on
    subprocess.run(config.self_command() + ["start", "-d"], capture_output=True)


def _end_pause_if_over(state: dict) -> bool:
    """A Pause ends by itself after 15 minutes (finding 16). True when it did.
    Any timed pause counts, even one an earlier menu bar started."""
    if pause.expired():
        _resume(state, "auto")
        return True
    return False


def _ensure_daemon(state: dict) -> None:
    """Crash recovery for the proxy: it has no launchd `KeepAlive` of its own, so
    this menu-bar process restarts it if it's down and nobody asked for that.
    Never runs after an `omna stop` (off until somebody starts it)."""
    from . import trash

    if trash.handle():
        # Item 63: this app was dragged to the Trash. It does not bring Omna
        # back; the tools Omna wired are handed back, and the menu bar leaves.
        os._exit(0)
    st = pause.state()
    state["paused"] = st is not None
    if st and st["by"] != "menubar":
        return      # `omna stop`: off until somebody starts it
    # A menu-bar Pause keeps Omna running (issue 16), so it is restarted then too.
    subprocess.run(config.self_command() + ["ensure"], capture_output=True)


def _toggle_login_item() -> None:
    """Launch at Login, same mechanism the native Mac app uses (System Events),
    pointed at the plugin's own ``.app`` wrapper instead of the native app's."""
    from .mac import app_bundle

    app_bundle.disable_login_item() if app_bundle.login_item_enabled() else app_bundle.enable_login_item()


def _reports_enabled() -> bool:
    from .policy import Policy

    return Policy.load().reports_enabled


def _toggle_reports() -> None:
    """Local receipts are counts only, never real values, but someone may not
    want even that kept on their machine. Off takes effect on the very next
    request — `Pipeline.receipt()` re-reads the policy each time, no restart
    needed."""
    from .policy import Policy

    pol = Policy.load()
    pol.reports_enabled = not pol.reports_enabled
    pol.save()


def _restore_browser() -> bool:
    from .policy import Policy

    return Policy.load().restore_browser


def _toggle_restore_browser() -> None:
    """Whether a BROWSER reply shows you real values or the `[EMAIL_1]` labels.

    Masking is not affected and is never optional — this only decides what you
    read back. Scoped to the browser on purpose: the coding tools must always
    get real values, or Claude Code writes `[SECRET_AWS_KEY_1]` into your file
    instead of editing the real line.

    Takes effect on the next request: the system door re-reads policy.json
    whenever its timestamp moves (`OmnaAddon._fresh`). Before 2026-09-21 it did
    NOT — the running daemon kept the copy it started with, so this toggle did
    nothing at all until a restart while saying otherwise right here.
    """
    from .policy import Policy

    pol = Policy.load()
    pol.restore_browser = not pol.restore_browser
    pol.save()


def _realistic_style() -> bool:
    from .policy import Policy
    from .style import REALISTIC

    return Policy.load().style == REALISTIC


def _toggle_realistic_style() -> None:
    """How a masked value is WRITTEN: a numbered token, or a realistic fake one.

    Ticked means an e-mail is sent as something like robert.jones@example.org
    instead of `[EMAIL_1]`, which reads better to the AI. It applies in the
    BROWSER only — style.py refuses it at the coding-tool and per-app doors,
    because a realistic fake value left behind in a file looks like real data
    while a numbered token looks obviously wrong. Secrets are never faked under
    either setting.

    Takes effect on the next request: the system door re-reads policy.json when
    its timestamp moves (`OmnaAddon._fresh`), and so does the answer the Chrome
    extension reads from /omna/health.
    """
    from .policy import Policy
    from .style import REALISTIC, TOKENS

    pol = Policy.load()
    pol.style = TOKENS if pol.style == REALISTIC else REALISTIC
    pol.save()


def _quit(icon) -> None:
    """The menu-bar has no launchd job to fight anymore, so Quit just quits —
    reopen it from Applications/Spotlight, or it comes back on its own at the
    next login if Launch at Login is on. `launchd.bootout` here is a no-op
    cleanup for a machine that still has the old raw menu-bar LaunchAgent from
    before that was replaced by the login item."""
    if sys.platform == "darwin":
        from .mac import launchd

        launchd.bootout(launchd.MENUBAR_LABEL)
    icon.stop()


def _confirm_and_uninstall(icon, state: dict) -> None:
    if sys.platform != "darwin":
        print("\n  Remove Omna:  omna uninstall\n")
        return
    dialog = subprocess.run(
        [
            "osascript", "-e",
            'display dialog "Uninstall Omna? This turns off masking for every app on this Mac." '
            'buttons {"Cancel", "Uninstall"} default button "Cancel" with icon caution',
        ],
        capture_output=True,
    )
    if b"Uninstall" not in dialog.stdout:
        return
    # This process's own poll loop would otherwise see the daemon go down mid-uninstall
    # and respawn it via `_ensure_daemon` within POLL_SECONDS, undoing the wipe `omna
    # uninstall` just did — set paused first (belt), then quit outright (suspenders),
    # since uninstall is about to delete this very .app anyway.
    state["paused"] = True
    # Runs in a real Terminal window, not this process, so the person sees the sudo
    # password prompt and types it themselves — same reason `omna init` needs a real
    # terminal for its own sudo batch.
    subprocess.run(["osascript", "-e", 'tell application "Terminal" to do script "omna uninstall"'])
    icon.stop()


def keep_alive(state: dict, port: int) -> dict | None:
    """Crash recovery + the end of a timed Pause; the service's answer (or None).
    Shared by both menu bars (the native popover, menubar_mac.py)."""
    _end_pause_if_over(state)
    h = _health(port)
    st = pause.state()
    if h and st and st["by"] != "menubar" and time.time() - st["since"] > 30:
        pause.end("running")       # #43: a leftover "off on purpose" note (see _poll_once)
    if h is None:
        _ensure_daemon(state)
        h = _health(port)
    return h


def _poll_once(icon, state: dict, port: int) -> None:
    _end_pause_if_over(state)
    h = _health(port)
    st = pause.state()
    if h and st and st["by"] != "menubar" and time.time() - st["since"] > 30:
        # #43 (checker 2026-11-22): Omna is answering, so this "off on purpose"
        # note is a leftover; kept, it would switch crash recovery off for good.
        # Under 30 s it may be an `omna stop` still on its way. A menu-bar
        # Pause keeps Omna running (issue 16), so it is never a leftover here.
        pause.end("running")
    if h is None:
        _ensure_daemon(state)
        h = _health(port)
    on = bool(h) and not pause.masking_off()
    v = menu_view(h, today_counts(), mac_apps_route(), _claude_code_on()) if h else menu_view(h)
    tip = "\n".join(text for text, _style in v["panel"])   # hover text = the status block (issue 14)

    def draw() -> None:
        # #35: macOS 27 lets only the main thread change a menu-bar icon;
        # from this check thread it trapped the process or left no icon.
        try:
            icon.icon = _icon_image(on)
        except Exception:  # noqa: BLE001 — the icon must keep running (#18)
            pass
        icon.title = tip
        icon.update_menu()

    _on_main(draw)



def _setup(icon, state: dict, port: int) -> None:
    """pystray's start-up step. It runs on pystray's own thread, so the icon is
    shown on the main thread (#35: macOS 27 raced it — sometimes no icon,
    always none when the app was opened from Finder)."""
    _on_main(lambda: setattr(icon, "visible", True))
    threading.Thread(target=_poll_forever, args=(icon, state, port), daemon=True).start()

def _on_main(fn) -> None:
    """Run ``fn`` on the main thread (the one that owns the icon) on a Mac;
    elsewhere, right here."""
    if sys.platform == "darwin":
        from PyObjCTools import AppHelper

        AppHelper.callAfter(fn)
    else:
        fn()


def _poll_forever(icon, state: dict, port: int, sleep=time.sleep) -> None:
    """Every POLL_SECONDS: crash recovery + the icon. One error must never end
    it (#35, 2026-11-21: a single FileNotFoundError on the first round stopped
    crash recovery for good, and nobody noticed for two hours)."""
    while True:
        try:
            _poll_once(icon, state, port)
        except Exception as e:  # noqa: BLE001 — written to menubar.log, then the next round
            print(f"omna menubar: poll round failed: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        sleep(POLL_SECONDS)


# A menu-bar process, either way it can be started: `.../bin/omna menubar`
# (the app's launcher) or `python -m omna_plugin.cli menubar`.
# Only a command line that ENDS like one of those (plus an optional --port N)
# counts — never an editor, grep or rg that merely mentions "omna menubar"
# (checker 2026-11-21).
_MENUBAR_CMD = re.compile(r"(?:/bin/omna|python\S*(?: -\S+)* -m omna_plugin\.cli) menubar(?: --port \d+)?$")
# #35: the Omna Plugin app's own Python, opened with no arguments.
_APP_MENUBAR = re.compile(r"\.app/Contents/MacOS/omna-menubar$")


def stop_other_menu_bars() -> list[int]:
    """#35: close every OTHER Omna menu-bar process. An old one — still running
    from a tool folder an upgrade deleted — shows no icon and makes a click on
    the app (or `omna init`'s `open`) do nothing, because macOS only brings the
    running one forward. Only menu-bar processes are touched; the curl command
    (plugin/proxy) service keeps running. Returns the ids of the processes
    asked to close, so a caller can wait for them."""
    try:
        out = getattr(subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True, text=True), "stdout", "")
        progs = getattr(subprocess.run(["ps", "-axo", "pid=,comm="], capture_output=True, text=True), "stdout", "")
    except OSError:
        return []
    # What program each process really is. A menu bar is always Python (or the
    # packaged `omna`) — never less, vim, grep or sh that merely shows the
    # words "omna menubar" (checker 2, 2026-11-21).
    program = {}
    for line in (progs or "").splitlines():
        pid_s, _, prog = line.strip().partition(" ")
        program[pid_s] = prog.strip().rsplit("/", 1)[-1]
    me = os.getpid()
    stopped = []
    for line in (out or "").splitlines():
        pid_s, _, command = line.strip().partition(" ")
        try:
            pid = int(pid_s)
        except ValueError:
            continue
        name = program.get(pid_s, "")
        is_app = name == "omna-menubar" and bool(_APP_MENUBAR.search(command))
        if pid == me or not (is_app or ((name.startswith("python") or name == "omna") and _MENUBAR_CMD.search(command))):
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            stopped.append(pid)
        except (ProcessLookupError, PermissionError):
            pass
    return stopped


# --- The menu (issue 14, 2026-12-03 mock-ups) -------------------------------
# Built from rows so the words and order are testable without a menu bar:
#   ("panel", [(text, style), ...])   black status block (menuview.py)
#   ("item", text, action, checked)   a line you click; checked = None or a key
#   ("menu", text, [rows])            a submenu
#   ("sep",)


def _claude_code_on() -> bool:
    from . import claude_code

    try:
        return claude_code.status(claude_code.settings_file("user"))["wired"]
    except (SystemExit, OSError, KeyError):
        return False


def _open_report(port: int = config.DEFAULT_PORT) -> None:
    subprocess.Popen(config.self_command() + ["dashboard", "--port", str(port)],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _around() -> list[str]:
    return browsers.around() if sys.platform == "darwin" else []


def menu_view(h: dict | None, today: tuple[int, int] | None = None, route=None,
              claude_code_on: bool = True) -> dict:
    """What the menu says, in plain words. {"on", "paused_min", "panel", "count", "unfinished"}."""
    from . import ruleset, updatecheck

    old = updatecheck.not_finished(h)        # item 68: an update that stopped half-way
    new = None if old else updatecheck.available()            # open item 55
    update = [(f"Update available: Omna {new}", "text")] if new else []
    if old:
        update = [(f"Update not finished. Omna {old} is still running." + ("" if sys.platform == "darwin" else " See: omna status"), "text")]
    update += [(said, "text") for said in ruleset.notes()]
    around = _around() if h and not pause.masking_off() else []       # item 77
    if not h or pause.masking_off():
        left = pause.minutes_left()
        if left is not None:
            return {"on": False, "paused_min": left, "count": None, "unfinished": old, "panel": [
                ("Omna is paused — nothing is hidden", "alert"),
                (f"It turns back on by itself in {left} min", "text"), *update]}
        return {"on": False, "paused_min": None, "count": None, "unfinished": old, "panel": [
            ("Omna is off — nothing is hidden", "alert"),
            ("AI apps and websites see everything you send", "text"), *update]}
    _msgs, details = today or (0, 0)
    doors = h.get("doors") or {}
    count = f"{_plural(details, 'private detail')} hidden today"
    panel = [(count, "text")]
    if not doors.get("system"):
        panel.append(("Browsers and Mac AI apps are NOT covered (turned off)", "alert"))
    elif h.get("door_ready") is False:
        panel.append(("Browsers and Mac AI apps cannot reach Omna — see omna status", "alert"))
    elif route and not route[1]:
        from . import cli

        panel.append((f"Not covered on {route[0]} — " + ("see omna status" if route[0] == cli.VPN else "run omna init"), "alert"))
    else:
        panel.append((f"{_plural(_msgs, 'message')} to AI · "
                       + ("Claude Code, Chrome, Mac apps" if claude_code_on else "Chrome, Mac apps"), "text"))
    if h.get("masking") == "fast-smart-not-ready" and h.get("smart_failed"):
        panel.append(("Names in sentences are NOT hidden — restart Omna", "alert"))
    return {"on": True, "paused_min": None, "count": count, "unfinished": old, "around": around,
            "panel": panel + ([(browsers.said(around), "alert")] if around else []) + update}


TICK_ROWS = [("item", RESTORE_LABEL, "restore", "restore"), ("item", STYLE_LABEL, "style", "style"),
             ("item", LOGIN_LABEL, "login", "login")]


def _pause_row(v: dict):
    if v["on"]:
        return ("item", PAUSE_LABEL, "pause", None, "p")
    if v["paused_min"] is not None:
        return ("item", f"Masking: PAUSED — click to turn back on ({v['paused_min']} min left)", "pause", None, "p")
    return ("item", "Masking: OFF — click to turn on", "pause", None, "p")


def menu_rows(v: dict) -> list:
    """Issue 14 (owner 2026-12-05: "I like this menu bar"): the retired Mac
    app's menu (native/src/menubar/tray.rs) with the curl command's words.
    Info lines, then the two things a person does here, the three ticks,
    settings and the log, then uninstall and quit."""
    rows = [("info", text, style) for text, style in v["panel"]] + [("sep",), _pause_row(v)]
    if sys.platform == "darwin" and v["unfinished"]:
        rows.insert(-2, ("item", FINISH_LABEL, "finish", None))
    if v.get("around"):
        rows.insert(-2, ("item", browsers.button(v["around"]), "reconnect", None))
    if v["on"]:
        rows.append(("item", REPORT_LABEL, "report", None))
    return rows + [("sep",), *TICK_ROWS, ("sep",),
                   ("item", SETTINGS_LABEL, "settings", None, ","), ("item", LOG_LABEL, "log", None), ("sep",),
                   ("item", UNINSTALL_LABEL, "uninstall", None), ("item", QUIT_LABEL, "quit", None, "q")]


def _nothing() -> None:
    """An info line's click. It must have one: macOS greys a line that has no
    action, and grey lines "do not make any sense" (owner). The Mac app's trick."""


def _to_items(rows, actions: dict, checks: dict) -> list:
    import pystray

    out = []
    for row in rows:
        if row[0] == "sep":
            out.append(pystray.Menu.SEPARATOR)
        elif row[0] == "info":
            item = pystray.MenuItem(row[1], _nothing)
            item.omna_style = row[2]
            out.append(item)
        else:
            _, text, act, chk = row[:4]
            item = pystray.MenuItem(text, actions[act], checked=(lambda item, k=chk: checks[k]()) if chk else None)
            item.omna_key = row[4] if len(row) > 4 else None
            out.append(item)
    return out


SETTINGS = [(RESTORE_LABEL, "restore"), (STYLE_LABEL, "style"), (LOGIN_LABEL, "login"),
            (REPORTS_LABEL, "reports")]


def _settings_dialog(actions: dict, checks: dict) -> None:
    """Settings… (⌘,): every setting in one small Mac window, its state in
    words. Pick ONE line and press Switch: only that setting changes, and the
    window comes back with the new state until Done. (A multi-select list was
    tried first: one plain click deselected the others and Save turned them
    off — found clicking the real menu, 2026-12-05.)"""
    if sys.platform != "darwin":
        print("\n  See the settings:  omna status --details\n")
        return
    for _ in range(20):
        lines = {f"{label}: {'ON' if checks[key]() else 'OFF'}": key for label, key in SETTINGS}
        items = "{" + ", ".join(f'"{x}"' for x in lines) + "}"
        script = (f'activate\nset r to choose from list {items} with title "Omna Settings" '
                  f'with prompt "Pick a setting, then click Switch to turn it on or off." '
                  f'OK button name "Switch" cancel button name "Done"\n'
                  f'if r is false then return "DONE"\nreturn item 1 of r')
        out = subprocess.run(["osascript", "-e", script], capture_output=True, text=True).stdout.strip()
        if out not in lines:
            return
        actions[lines[out]]()


def _open_log() -> None:
    p = config.log_path()
    subprocess.Popen(["open", "-a", "Console", str(p)] if p.exists() else ["open", str(p.parent)],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _wiring(state: dict, seen: dict, port: int) -> tuple[dict, dict]:
    """What each menu line does (actions) and what each tick reads (checks)."""
    def _login_on() -> bool:
        if sys.platform != "darwin":
            return False
        from .mac import app_bundle

        return app_bundle.login_item_enabled()

    from . import menupanel

    actions = {
        "pause": lambda: _toggle_masking(seen["h"], state),
        "report": lambda: _open_report(port),
        "login": lambda: _toggle_login_item(),
        "reports": lambda: _toggle_reports(),
        "restore": lambda: _toggle_restore_browser(),
        "style": lambda: _toggle_realistic_style(),
        "settings": lambda: threading.Thread(target=_settings_dialog, args=(actions, checks), daemon=True).start(),
        "log": lambda: _open_log(),
        "finish": lambda: menupanel.finish_update(),
        "reconnect": browsers.reconnect,
        "uninstall": lambda icon: _confirm_and_uninstall(icon, state),
        "quit": lambda icon: _quit(icon),
    }
    checks = {"login": _login_on, "reports": _reports_enabled,
              "restore": _restore_browser, "style": _realistic_style}
    return actions, checks


def run(port: int = config.DEFAULT_PORT) -> int:
    from . import menuview

    stop_other_menu_bars()          # #35: the newest menu bar wins
    st = pause.state()
    if st and st["by"] != "menubar":
        # Item 49: opening Omna undoes Quit / `omna stop`, as the Quit box says. In the background: the icon shows at once.
        subprocess.Popen(config.self_command() + ["start", "-d", "--port", str(port)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if sys.platform == "darwin" and os.environ.get("OMNA_OLD_MENU") != "1":
        # The new menu bar: a native popover (owner decision 22, 2026-12-07).
        from . import menubar_mac
        return menubar_mac.run(port)

    # A pause survives this process being quit and reopened: it is on disk.
    st = pause.state()
    state = {"paused": bool(st and st["by"] == "menubar")}
    seen = {"h": None}

    actions, checks = _wiring(state, seen, port)

    def menu_items():
        h = seen["h"] = _health(port)
        # Only the saved answer here: this runs on the main thread, where a
        # slow networksetup would freeze the menu (review of #44).
        v = (menu_view(h, today_counts(), _route_cache["val"], _claude_code_on()) if h else menu_view(h))
        return _to_items(menu_rows(v), actions, checks)

    try:
        Icon = menuview.icon_class()
        icon = Icon("omna", _icon_image(False), "Omna", menu=__import__("pystray").Menu(menu_items))
        icon.run(setup=lambda i: _setup(i, state, port))
    except Exception as e:  # noqa: BLE001 — no desktop screen (a server, SSH): say so, not a stack trace (F19)
        print("omna: the menu bar icon needs a desktop screen, and none is available here "
              f"({type(e).__name__}). Omna itself is not affected: use `omna status` and `omna report`.", file=sys.stderr)
        return 1
    return 0
