"""Wire Claude Code to the proxy by editing its ``settings.json``.

Claude Code reads an ``env`` block from its settings, so we set
``ANTHROPIC_BASE_URL`` there (no shell-profile edits) and add a ``SessionStart``
hook that runs ``omna ensure`` so the proxy is started on demand. Both edits are
marked and reversible; ``uninstall`` removes only what ``init`` added.
"""

from __future__ import annotations

import copy
import json
import shutil
import sys
import time
from pathlib import Path

from . import config

ENV_KEY = "ANTHROPIC_BASE_URL"
PROXY_KEY = "HTTPS_PROXY"
CA_KEY = "NODE_EXTRA_CA_CERTS"
HOOK_MARK = "omna ensure"

# Client test 2026-11-21 (#22): Claude Code's Remote Control refuses to start
# when ANTHROPIC_BASE_URL points anywhere but api.anthropic.com ("Remote Control
# is only available when using Claude via api.anthropic.com"). On a Mac with the
# Mac-wide door, Claude Code is sent through that door instead (HTTPS_PROXY +
# Omna's local certificate): it still talks to api.anthropic.com, so Remote
# Control works, and /v1/messages is masked and restored exactly as before
# (verified live the same day). A proxy the person already set is never
# overwritten: then the API door (ANTHROPIC_BASE_URL) is used, as before.


# Row 7 (client gate G28b, 2026-12-01): a Claude Code chat that is already open
# copies this file's ``env`` values into its own memory whenever the file
# changes, but never DELETES one (2.1.334: ``Object.assign(process.env, ...)``).
# Removing our line therefore left every open chat pointing at Omna's port after
# Omna was gone: "api_retry ... unknown" until it gave up. An EMPTY value does
# reach open chats and means "no proxy" / "default address" there. So a value of
# ours is first set to "", open chats get OPEN_CHAT_WAIT_S to take it, and only
# then is the line deleted; the file ends exactly as before Omna.
# Measured live 2026-12-01 (Claude Code 2.1.334): waits of 0.05/0.5/1.0 s FAIL,
# 1.5/2.0/2.5/3.0 s PASS (its file watcher waits ~1 s for the file to settle);
# 5 s leaves room for a busy Mac. Live check: scripts/live/open_chat_after_uninstall.py.
OPEN_CHAT_WAIT_S = 5.0


def _write(path: Path, data: dict, dropped: list[str]) -> None:
    """Write ``data``; if it drops env values of ours, blank them for open chats first."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if dropped:
        interim = copy.deepcopy(data)
        interim.setdefault("env", {}).update({k: "" for k in dropped})
        path.write_text(json.dumps(interim, indent=2) + "\n")
        try:
            time.sleep(OPEN_CHAT_WAIT_S)
        finally:   # Ctrl-C during the wait must not leave the blanks behind (reviewer 2026-12-01)
            path.write_text(json.dumps(data, indent=2) + "\n")
        return
    path.write_text(json.dumps(data, indent=2) + "\n")


def _door_url() -> str:
    return f"http://{config.DEFAULT_HOST}:{config.SYSTEM_PORT}"


def _ca_path() -> str:
    return str(config.ca_dir() / "mitmproxy-ca-cert.pem")


def _ours_base(v) -> bool:
    return isinstance(v, str) and v.startswith(f"http://{config.DEFAULT_HOST}:")


def settings_file(scope: str = "user") -> Path:
    if scope == "project":
        return Path.cwd() / ".claude" / "settings.json"
    return Path.home() / ".claude" / "settings.json"


def _load(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text() or "{}")
    except ValueError as e:
        raise SystemExit(f"omna: {path} is not valid JSON ({e}); fix it first, nothing was changed")


def _omna_command() -> str:
    """Absolute command for the hook, so it works even if ~/.local/bin is not on PATH."""
    exe = shutil.which("omna")
    if exe:
        return f'"{exe}" ensure' if " " in exe else f"{exe} ensure"
    return " ".join(f'"{p}"' if " " in p else p for p in config.self_command()) + " ensure"


def _is_ours(hook: dict) -> bool:
    cmd = str(hook.get("command", "")).strip()
    return "omna" in cmd and cmd.endswith(" ensure")


def init(path: Path, port: int = config.DEFAULT_PORT, system: bool = False) -> dict:
    """Add our env vars + SessionStart hook. Returns what changed.

    ``system``: the Mac-wide door is on — send Claude Code through it, so
    Remote Control keeps working (see the top of this file)."""
    data = _load(path)
    changes = {"backup": None, "env": False, "hook": False}
    if path.exists():
        backup = path.with_name(path.name + ".omna-backup")
        if not backup.exists():
            shutil.copyfile(path, backup)
            changes["backup"] = str(backup)
    env = data.setdefault("env", {})
    dropped = []
    _forget_pause_blanks(path, env)
    # Anything the person set themselves wins: their own proxy (either
    # spelling) or their own certificate file (checker finding 2026-11-21).
    theirs = (env.get(PROXY_KEY) not in (None, _door_url())
              or env.get("https_proxy") not in (None, _door_url())
              or env.get(CA_KEY) not in (None, _ca_path())
              or path.parent.name == ".claude" and path.parent.parent != Path.home())   # --project: a shared file
    if system and not theirs:
        want = {PROXY_KEY: _door_url(), CA_KEY: _ca_path()}
        if _ours_base(env.get(ENV_KEY)):
            del env[ENV_KEY]
            dropped.append(ENV_KEY)
            changes["env"] = True
    else:
        want = {ENV_KEY: config.base_url(port)}
        if env.get(PROXY_KEY) == _door_url():
            env.pop(PROXY_KEY, None)
            dropped.append(PROXY_KEY)
            if env.pop(CA_KEY, None) is not None:
                dropped.append(CA_KEY)
            changes["env"] = True
    for k, v in want.items():
        if env.get(k) != v:
            env[k] = v
            changes["env"] = True
    hooks = data.setdefault("hooks", {})
    starts = hooks.setdefault("SessionStart", [])
    already = any(_is_ours(h) for entry in starts for h in entry.get("hooks", []))
    if not already:
        starts.append({"hooks": [{"type": "command", "command": _omna_command(), "timeout": 30}]})
        changes["hook"] = True
    _write(path, data, dropped)
    return changes


def uninstall(path: Path) -> dict:
    """Remove exactly what ``init`` added; leave everything else untouched."""
    changes = {"env": False, "hook": False, "backup": False}
    backup = path.with_name(path.name + ".omna-backup")
    if backup.exists():
        backup.unlink()
        changes["backup"] = True
    if not path.exists():
        return changes
    data = _load(path)
    env = data.get("env") or {}
    dropped = [k for k, ours in ((ENV_KEY, _ours_base(env.get(ENV_KEY))),
                                 (PROXY_KEY, env.get(PROXY_KEY) == _door_url()),
                                 (CA_KEY, env.get(CA_KEY) == _ca_path())) if ours]
    for k in dropped:
        del env[k]
        changes["env"] = True
    if _forget_pause_blanks(path, env):
        changes["env"] = True
    if not env:
        data.pop("env", None)
    hooks = data.get("hooks") or {}
    starts = hooks.get("SessionStart") or []
    kept = []
    for entry in starts:
        inner = [h for h in entry.get("hooks", []) if not _is_ours(h)]
        if len(inner) != len(entry.get("hooks", [])):
            changes["hook"] = True
        if inner:
            entry = dict(entry, hooks=inner)
            kept.append(entry)
    if starts:
        if kept:
            hooks["SessionStart"] = kept
        else:
            hooks.pop("SessionStart", None)
        if not hooks:
            data.pop("hooks", None)
    _write(path, data, dropped)
    return changes


def status(path: Path) -> dict:
    data = _load(path) if path.exists() else {}
    env = data.get("env") or {}
    starts = (data.get("hooks") or {}).get("SessionStart") or []
    paused = any(env.get(k) == "" for k in _stash().get(str(path), {}))
    return {
        "file": str(path),
        "base_url": env.get(ENV_KEY),
        "via_system": env.get(PROXY_KEY) == _door_url(),
        "wired": _ours_base(env.get(ENV_KEY)) or env.get(PROXY_KEY) == _door_url() or paused,
        "paused": paused,
        "hook": any(_is_ours(h) for e in starts for h in e.get("hooks", [])),
    }


# Issue 16 (owner 2026-12-02): a Pause (or `omna stop`) stops the proxy, but
# Claude Code was still told to use it, so the chat could not send until
# Resume. Browsers have the PAC's DIRECT fallback; Claude Code had none. So
# while protection is off on purpose, OUR values are blanked — an open chat
# takes a blank as "no proxy" / "default address" (row 7 above) — and put back
# when protection comes on. Only a value that is still ours is blanked, and
# only a blank that is still blank is refilled: a change the person made
# during the pause wins. pause.py calls these; a failure never blocks a pause.
def _stash_path() -> Path:
    return config.home() / "claude-paused.json"


def _stash() -> dict:
    """{settings file: {key: the value Omna blanked}} while paused."""
    try:
        data = json.loads(_stash_path().read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {p: v for p, v in data.items() if isinstance(v, dict)}


def _save_stash(stash: dict) -> None:
    if stash:
        config.ensure_home()
        _stash_path().write_text(json.dumps(stash))
    else:
        _stash_path().unlink(missing_ok=True)


def _read_quietly(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text() or "{}")
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("env"), dict) else None


def pause_wiring(path: Path | None = None) -> list[str]:
    """Blank Omna's own Claude Code values. Returns the keys blanked."""
    path = path or settings_file()
    data = _read_quietly(path)
    if data is None:
        return []
    env = data["env"]
    # Only Omna's own ports (reviewer 2026-12-03: a person's own local
    # gateway on 127.0.0.1:4000 is theirs, never ours to blank).
    ours = {k: env[k] for k, mine in ((ENV_KEY, env.get(ENV_KEY) == config.base_url()),
                                      (PROXY_KEY, env.get(PROXY_KEY) == _door_url())) if mine}
    if not ours:
        return []
    stash = _stash()
    stash[str(path)] = {**stash.get(str(path), {}), **ours}
    _save_stash(stash)                    # first: a crash after it can still be undone
    env.update({k: "" for k in ours})
    path.write_text(json.dumps(data, indent=2) + "\n")
    return sorted(ours)


def resume_wiring() -> list[str]:
    """Put back every value pause_wiring blanked that is still blank."""
    back, left = [], {}
    for p, vals in _stash().items():
        path = Path(p)
        data = _read_quietly(path)
        if data is None:
            # Unreadable right now (half written?): keep the note so the next
            # resume or start still puts it back (reviewer 2026-12-03).
            left[p] = vals
            continue
        env = data["env"]
        put = {k: v for k, v in vals.items() if env.get(k) == "" and isinstance(v, str)}
        if put:
            env.update(put)
            path.write_text(json.dumps(data, indent=2) + "\n")
            back += sorted(put)
    _save_stash(left)
    return back


def _forget_pause_blanks(path: Path, env: dict) -> bool:
    """init/uninstall during a pause: drop this file's blanks and its stash entry."""
    stash = _stash()
    vals = stash.pop(str(path), None)
    if vals is None:
        return False
    _save_stash(stash)
    gone = [k for k in vals if env.get(k) == ""]
    for k in gone:
        del env[k]
    return bool(gone)
