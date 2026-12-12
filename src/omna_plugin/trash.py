"""The Omna app dragged to the Trash (item 63, owner 2026-12-09 and 2026-12-12).

Dragging "Omna Plugin" to the Trash removes only the menu-bar app. The tools
Omna wired by hand (Claude Code, Codex, aider, Continue, VS Code) are told to
ALWAYS go through Omna, with no way around it, so they stopped working once
Omna was gone. Apps that follow the Mac's own network setting are not on this
list: that setting goes direct when Omna does not answer.

Owner decision 2026-12-12: no timer and no background work. This is looked
at only at moments that already happen — Claude Code opening (its start hook
runs `omna ensure`) and the menu bar trying to bring Omna back. When the app
is in the Trash, every hand-wired tool is handed back to normal, once, and
the person is told the one command that finishes the job (the Mac-wide
setting and the certificate need their password)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from . import config

# Written when Omna makes its app (mac/app_bundle.install): a missing app means
# something only where Omna made one.
APP_INSTALLED = "app_installed"
_DONE = "removed_from_trash"

MESSAGE = "To finish removing Omna, type omna uninstall in Terminal."


def _in_trash(name: str) -> bool:
    trash = Path.home() / ".Trash"
    return any(trash.glob(f"{name}*.app")) if trash.is_dir() else False


def app_removed() -> bool:
    """The app Omna made is gone from its folder and sits in the Trash. One
    look at two folders; only a Mac where Omna made the app."""
    if sys.platform != "darwin":
        return False
    from .mac import app_bundle

    if app_bundle.APP_PATH.exists() or not (config.home() / APP_INSTALLED).exists():
        return False
    return _in_trash(app_bundle.APP_NAME)


def unwire_tools() -> None:
    """Every tool Omna wired by hand goes back to how it was. Needs no password."""
    from . import aider, claude_code, codex, continue_dev

    claude_code.uninstall(claude_code.settings_file("user"))
    aider.uninstall()
    codex.uninstall(codex.settings_file())
    continue_dev.uninstall()
    from .mac import app_bundle, vscode

    vscode.revert_proxy_setting()
    vscode.disable_node_ca_trust(config.ca_dir() / "mitmproxy-ca-cert.pem")
    app_bundle.disable_login_item()


def _tell(text: str) -> None:
    """A box that stays until the person clicks OK (owner 2026-12-12: a
    notification was gone before it could be read). Not waited for: Claude
    Code's start must not hang on it."""
    script = f'display alert "Omna is in the Trash" message "{text}" buttons {{"OK"}} default button "OK"'
    subprocess.Popen(["osascript", "-e", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def handle() -> bool:
    """True when the app is in the Trash. The tools are handed back the first
    time only; later calls just answer."""
    if not app_removed():
        return False
    done = config.home() / _DONE
    if not done.exists():
        try:
            unwire_tools()
        finally:
            done.touch()
            _tell(MESSAGE)
    return True


def mark_app_made() -> None:
    """Omna made (or remade) its app: a fresh setup, so start over."""
    config.ensure_home()
    (config.home() / APP_INSTALLED).touch()
    (config.home() / _DONE).unlink(missing_ok=True)
