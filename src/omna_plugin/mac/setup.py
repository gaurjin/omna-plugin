"""`omna init` on a Mac: create the CA, trust it, point the system at the PAC, keep the
daemon alive across reboots. The two privileged actions run as ONE `sudo sh` batch so
the person types their password once, and the batch is printed before it runs."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .. import config, vault
from ..system_door import ensure_ca, remove_deep_redirector_app
from . import app_bundle, certs, launchd, netproxy, vscode


# Row 54: an open Terminal window never learns about ~/.local/bin, where uv puts
# the command, but every window already looks in this folder (macOS /etc/paths).
COMMAND_LINK = Path("/usr/local/bin/omna")


def _own_command() -> Path:
    return Path.home() / ".local" / "bin" / "omna"


def command_link_lines() -> list[str]:
    """Put `omna` where an open Terminal finds it. Never over another command
    of that name, and a failure here never stops the setup (``set -e``)."""
    if not _own_command().exists():
        return []                       # Homebrew: already on the PATH
    link, folder, mine = (shlex.quote(str(p)) for p in (COMMAND_LINK, COMMAND_LINK.parent, _own_command()))
    return [f"[ -e {link} ] || {{ mkdir -p {folder} && ln -sf {mine} {link}; }} || true"]


def command_unlink_lines() -> list[str]:
    """Take away only the link Omna made."""
    if not COMMAND_LINK.is_symlink() or COMMAND_LINK.readlink() != _own_command():
        return []
    return [f"rm -f {shlex.quote(str(COMMAND_LINK))}"]


def plan(*, services: list[str], cert: Path, pac_url: str) -> list[str]:
    return [certs.trust_command(cert), *netproxy.pac_on_commands(services, pac_url), *command_link_lines()]


def _run_batch(lines: list[str], why: str, stop_on_error: bool = True) -> int:
    """Run the printed commands as administrator, in one password prompt.

    The commands go to ``sudo sh -s`` on its standard input. They used to be
    written to ``~/.omna/setup.sh`` first, and that file stayed behind after
    setup: a script that had run as administrator, left where any program of
    this user could read it — or rewrite it before the next run (security
    review 2026-11-11, delete list). ``sudo`` asks for the password on the
    terminal itself, not on standard input, so nothing else changes. A file
    left by an older version is removed.

    Setup stops at the first failed line (``set -e``). Uninstall must not: one
    failed line there used to leave every later service and the certificate in
    place (#49), so it runs every line and reads the result back afterwards."""
    try:
        (config.home() / "setup.sh").unlink()
    except OSError:
        pass
    print(f"omna: {why} — these {len(lines)} commands will run as administrator (one password prompt):")
    for l in lines:
        print("      " + l)
    script = ("set -e\n" if stop_on_error else "") + "\n".join(lines) + "\n"
    return subprocess.run(["sudo", "sh", "-s"], input=script, text=True, check=False).returncode


def apply(api_port: int = config.DEFAULT_PORT) -> dict:
    cert = ensure_ca(config.ca_dir())
    services = netproxy.list_services()
    pac_url = f"{config.base_url(api_port)}/omna/proxy.pac"
    rc = _run_batch(plan(services=services, cert=cert, pac_url=pac_url), "certificate + system proxy")
    omna_bin = Path(shutil.which("omna") or sys.argv[0]).resolve()
    # The menu-bar starts via a System Events login item pointed at the branded
    # `.app` (same mechanism the native Mac app uses) — never a raw launchd job
    # pointed at the bare `omna` binary. macOS always renders a bare-binary
    # LaunchAgent in Login Items & Extensions as an unbranded "exec" entry
    # ("Item from unidentified developer"), no matter what; a login item pointed
    # at a real .app bundle shows its real name and icon instead. `launchd.remove()`
    # here is cleanup for a machine that still has an old daemon or menu-bar plist
    # from before this changed. It supervises the daemon as a plain subprocess.
    launchd.remove()
    launchd.remove(label=launchd.MENUBAR_LABEL)
    app_path = app_bundle.install(omna_bin, **app_bundle.own_python())   # #35
    app_bundle.enable_login_item(app_path=app_path)
    # #35: an old menu bar still running (e.g. from a tool folder an upgrade
    # just deleted) would turn this `open` into a no-op. Close it first.
    from .. import menubar
    # And wait until it is gone: `open` during its last moments fails (-600), no icon.
    for mb_pid in menubar.stop_other_menu_bars() or []:
        _wait_for_daemon_exit(mb_pid, 5)
    subprocess.run(["open", str(app_path)], capture_output=True)
    vs_code = None
    if vscode.installed():
        vs_ch = vscode.init_proxy_setting()
        ca_ch = vscode.enable_node_ca_trust(cert)
        if not ca_ch["applied"]:
            vs_ch["skipped"] = (vs_ch.get("skipped") or "") + (" | " if vs_ch.get("skipped") else "") + ca_ch["skipped"]
        vs_code = vs_ch
    return {
        "cert": str(cert),
        "services": services,
        "pac_url": pac_url,
        "sudo_rc": rc,
        "app_bundle": str(app_path),
        "vscode": vs_code,
    }


def _wait_for_daemon_exit(pid: int, timeout: float = 2.0) -> None:
    """`omna stop` (cli.py:cmd_stop) sends SIGTERM and returns immediately — it does
    not wait for the process to actually exit — so without this, the daemon can
    still be mid-write into config.home() when revert() deletes it moments later.
    Bounded so a daemon that ignores SIGTERM can never hang `omna uninstall`."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError):
            return
        time.sleep(0.05)


def _points_at_omna(service: str) -> bool:
    """Does this network service still use Omna's routing file? (A read.) When it
    cannot be read, the answer is yes: turning Omna's setting off is harmless, and
    uninstall must never call a service clean that it could not check (#49)."""
    try:
        url, on = netproxy.current_pac(service)
    except Exception:  # noqa: BLE001
        return True
    # On with a blank URL = what the old pac_off_commands order left behind
    # (2026-11-24). A blank URL is nobody's proxy file, so it counts as Omna's.
    return "/omna/proxy.pac" in (url or "") or (on and not (url or "").strip())


def revert() -> dict:
    cert = config.ca_dir() / "mitmproxy-ca-cert.pem"
    services = netproxy.list_services(include_disabled=True)
    # Client test 2026-11-26 row 6: `omna uninstall` typed in Terminal left the
    # menu bar running. The menu bar restarts a stopped service, and the "off
    # on purpose" note it checks lives in config.home(), deleted below — so it
    # must be closed FIRST, and gone, before the service is stopped.
    from .. import menubar
    for mb_pid in menubar.stop_other_menu_bars() or []:
        _wait_for_daemon_exit(mb_pid)
    # The daemon has no launchd job to bootout anymore; stop the supervised
    # subprocess directly so it doesn't keep running after uninstall. Read its
    # pid before stopping it (cmd_stop unlinks the pidfile immediately), then
    # give it a moment to actually exit before the files under it get deleted.
    try:
        pid = int(config.pid_path().read_text().strip() or 0)
    except (FileNotFoundError, ValueError):
        pid = 0
    subprocess.run(config.self_command() + ["stop"], capture_output=True)
    if pid:
        _wait_for_daemon_exit(pid)
    launchd.remove()
    launchd.remove(label=launchd.MENUBAR_LABEL)
    app_bundle.disable_login_item()
    app_bundle.remove()
    remove_deep_redirector_app()
    # Unconditional, unlike apply()'s vscode.installed() gate: if VS Code.app
    # was removed before `omna uninstall` ran, the settings.json edit,
    # NODE_EXTRA_CA_CERTS and its LaunchAgent must still be cleaned up rather
    # than orphaned forever. Each of these already self-guards on the files
    # it actually touches, same as aider/codex/continue_dev's uninstall().
    vscode.revert_proxy_setting()
    vscode.disable_node_ca_trust(cert)
    # Only what is really Omna's, read from the Mac itself: never a company's
    # own proxy file, and no password prompt when nothing of Omna's is set.
    # The certificate FILE may already be gone (somebody deleted ~/.omna by
    # hand) while this Mac still routes to Omna and still trusts its
    # certificate (security review 2026-11-11).
    lines = netproxy.pac_off_commands([s for s in services if _points_at_omna(s)])
    if cert.exists():
        lines.append(certs.untrust_command(cert))
    if certs.in_system_keychain():
        lines.append(certs.delete_command())
    lines += command_unlink_lines()
    rc = _run_batch(lines, "remove certificate + system proxy", stop_on_error=False) if lines else 0
    # Read back what is still there, so the person is told the truth (#49).
    proxy_left = [s for s in services if _points_at_omna(s)]
    cert_left = certs.in_system_keychain()
    # Leave no trace: the cert is untrusted above, but the files themselves —
    # registry, receipts, policy, ruleset, the CA on disk, logs, pidfile — all
    # live under config.home() and survive that. Delete the whole directory so
    # a fresh `omna init` later starts completely clean, same as day one.
    # Errors are NOT swallowed (no ignore_errors) — a permission error or a
    # relocated ~/.omna (e.g. a symlink into an iCloud-synced folder) must be
    # reported, not silently presented to the person as a clean uninstall while
    # registry.json (real secret/PII values) is still sitting on disk.
    home = config.home()
    home_error = None
    # Decision 17: the records key and the last record's fingerprint stay in
    # the Keychain forever, so a reinstall continues the same chain.
    try:
        from .. import receipts
        receipts.keep_anchor()
    except Exception:  # noqa: BLE001 — never stop an uninstall
        pass
    if home.exists():
        try:
            shutil.rmtree(home)
        except OSError as e:
            home_error = str(e)
    # The registry's encryption key lives in the Keychain, not under home(), so
    # rmtree does not reach it. Leaving it behind is litter that opens a file
    # that no longer exists (#131).
    key_removed = vault.delete_key(vault.ACCOUNT)
    # Receipts have their own key. Decision 17 (owner 2026-12-07): it is KEPT
    # forever, with the last record's fingerprint, so a reinstall continues the chain.
    return {"services": services, "sudo_rc": rc, "proxy_left": proxy_left, "cert_left": cert_left,
            "home_removed": home_error is None,
            "home_error": home_error, "key_removed": key_removed}


def status() -> dict:
    cert = config.ca_dir() / "mitmproxy-ca-cert.pem"
    services = netproxy.list_services()
    return {"cert_exists": cert.exists(), "pac": {s: netproxy.current_pac(s) for s in services}, "launchd": launchd.is_loaded(launchd.MENUBAR_LABEL)}
