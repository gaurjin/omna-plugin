"""Wire aider to the proxy by editing its own config files.

aider reads two different places depending on which provider you're using:
- OpenAI: the ``openai-api-base`` key in ``~/.aider.conf.yml``, aider's own
  dedicated config file (https://aider.chat/docs/config/aider_conf.html).
- Anthropic/Claude: aider runs on litellm underneath, which honours the
  standard ``ANTHROPIC_BASE_URL`` environment variable directly; aider itself
  has no YAML key for this. Rather than touch the person's shell profile
  (which affects every program in every terminal — the exact mistake that
  caused real, hours-long confusion earlier today, 2026-09-19), we set it in
  aider's own auto-loaded ``~/.env`` instead
  (https://aider.chat/docs/config/dotenv.html) — the officially documented
  mechanism for exactly this, and scoped to aider (and anything else that
  chooses to read that file), not every terminal session on the machine.

Both files are edited as marked lines, not round-tripped through a YAML or
dotenv library, so any other settings a person already has stay untouched.
The ``.env`` edit puts its marker on its own comment line above the value
(rather than a trailing inline comment) since dotenv parsers vary on whether
an inline ``#`` after an unquoted value is treated as a comment or as part of
the value — getting that wrong here would silently point aider at a broken
address instead of Omna, an easy way to end up sending things unmasked.

A person's own address for Claude (a company gateway) stays in their ``.env``,
untouched. Omna's line goes below it (aider takes the last one) and points at
``/aider`` on the proxy, which masks and then sends on to that own address.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

import httpx

from . import config

MARK = "# added by omna"
_YAML_KEY_RE = re.compile(r'^openai-api-base:.*$', re.MULTILINE)
# aider takes the first name over the second.
_NAMES = ("ANTHROPIC_API_BASE", "ANTHROPIC_BASE_URL")
_ENV_BLOCK_RE = re.compile(rf'^{re.escape(MARK)}\n(?:{"|".join(_NAMES)})=.*$', re.MULTILINE)
# Every way python-dotenv (aider's reader) accepts: `export`, spaces, quotes, a note after the value.
_ENV_KEY_RE = re.compile(
    rf"""^[ \t]*(?:export[ \t]+)?'?({"|".join(_NAMES)})'?[ \t]*=[ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|(.*))""", re.MULTILINE)
OWN_PATH = "/aider"      # the proxy sends what arrives here on to the person's own address


def conf_file() -> Path:
    return Path.home() / ".aider.conf.yml"


def env_file() -> Path:
    return Path.home() / ".env"


def _read(path: Path) -> str:
    return path.read_text() if path.exists() else ""


def _addresses(text: str) -> dict[str, str]:
    """The Claude addresses in a ``.env``, by name; the last of a name counts, as in aider."""
    out = {}
    for name, double, single, bare in _ENV_KEY_RE.findall(text):
        out[name] = double or single or re.sub(r"(^|\s+)#.*", "", bare).strip()
    return out


def _used(found: dict[str, str]) -> str:
    return next((found[n] for n in _NAMES if found.get(n)), "")


def own_address(port: int) -> str | None:
    """The person's own address for Claude in ``~/.env``, or None. ValueError: there is one Omna cannot use."""
    own = _used(_addresses(_ENV_BLOCK_RE.sub("", _read(env_file()))))
    if not own:
        return None
    try:
        url = httpx.URL(own)
    except httpx.InvalidURL:
        url = httpx.URL("")
    if url.host in ("127.0.0.1", "localhost", "::1") and url.port == port:
        return None      # Omna itself, written by hand: sending on to it would go round forever
    if "$" in own or url.scheme not in ("http", "https") or not url.host:
        raise ValueError("Omna cannot read your own address for Claude in ~/.env. Write it in full, starting with https://")
    return own.rstrip("/").removesuffix("/v1/messages")


def _refused(own: str) -> bool:
    """Omna does not trust this address's certificate, so it could not pass anything on.
    Any other failure (no network, VPN off) would stop aider itself too."""
    from .upstream_tls import ssl_context

    try:
        httpx.head(own, timeout=5, verify=ssl_context())
    except httpx.HTTPError as e:
        return "CERTIFICATE" in str(e).upper()
    return False


def _backup(path: Path, changes: dict, key: str) -> None:
    if path.exists():
        backup = path.with_name(path.name + ".omna-backup")
        if not backup.exists():
            shutil.copyfile(path, backup)
            changes[key] = str(backup)


def _set_yaml_key(port: int, changes: dict) -> None:
    path = conf_file()
    text = path.read_text() if path.exists() else ""
    new_line = f'openai-api-base: "{config.base_url(port)}/v1"  {MARK}'
    existing = _YAML_KEY_RE.search(text)
    if existing and MARK not in existing.group(0):
        return  # someone set this deliberately; don't fight it silently
    _backup(path, changes, "openai_backup")
    if existing:
        if existing.group(0).strip() == new_line.strip():
            return
        text = _YAML_KEY_RE.sub(new_line, text, count=1)
    else:
        sep = "" if not text or text.endswith("\n") else "\n"
        text = f"{text}{sep}{new_line}\n"
    path.write_text(text)
    changes["openai_base"] = True


def _set_env_block(port: int, changes: dict) -> None:
    path = env_file()
    text = _read(path)
    rest = re.sub(_ENV_BLOCK_RE.pattern + r"\n?", "", text, flags=re.MULTILINE)
    try:
        own = own_address(port)
        if own and _refused(own):
            raise ValueError("Omna does not trust the certificate of your own address for Claude, so it cannot pass messages on to it.")
    except ValueError as e:
        # Omna cannot pass messages on: aider keeps working the way the person set it up.
        changes["problem"] = str(e)
        if rest != text:
            path.write_text(rest)
        return
    # The name aider takes first: Omna's line has to win from the person's own.
    name = _NAMES[0] if _addresses(rest).get(_NAMES[0]) else _NAMES[1]
    sep = "" if not rest or rest.endswith("\n") else "\n"
    new = f"{rest}{sep}{MARK}\n{name}={config.base_url(port)}{OWN_PATH if own else ''}\n"
    if new == text:
        return
    _backup(path, changes, "anthropic_backup")
    path.write_text(new)
    changes["anthropic_base"] = True


def init(port: int = config.DEFAULT_PORT) -> dict:
    changes = {"openai_base": False, "anthropic_base": False, "openai_backup": None, "anthropic_backup": None, "problem": None}
    _set_yaml_key(port, changes)
    _set_env_block(port, changes)
    return changes


def uninstall() -> dict:
    """Remove exactly what ``init`` added; leave everything else untouched."""
    changes = {"openai_base": False, "anthropic_base": False, "openai_backup": False, "anthropic_backup": False}

    conf = conf_file()
    conf_backup = conf.with_name(conf.name + ".omna-backup")
    if conf_backup.exists():
        conf_backup.unlink()
        changes["openai_backup"] = True
    if conf.exists():
        text = conf.read_text()
        m = _YAML_KEY_RE.search(text)
        if m and MARK in m.group(0):
            text = _YAML_KEY_RE.sub("", text, count=1)
            text = re.sub(r"\n{3,}", "\n\n", text)
            conf.write_text(text)
            changes["openai_base"] = True

    env = env_file()
    env_backup = env.with_name(env.name + ".omna-backup")
    if env_backup.exists():
        env_backup.unlink()
        changes["anthropic_backup"] = True
    if env.exists():
        text = env.read_text()
        m = _ENV_BLOCK_RE.search(text)
        if m:
            text = _ENV_BLOCK_RE.sub("", text, count=1)
            text = re.sub(r"\n{3,}", "\n\n", text)
            env.write_text(text)
            changes["anthropic_base"] = True

    return changes


def status() -> dict:
    conf_text = conf_file().read_text() if conf_file().exists() else ""
    env_text = env_file().read_text() if env_file().exists() else ""
    m1 = _YAML_KEY_RE.search(conf_text)
    m2 = _ENV_BLOCK_RE.search(env_text)
    return {
        "openai_base_file": str(conf_file()),
        "openai_base": m1.group(0).split(":", 1)[1].split(MARK)[0].strip().strip('"') if m1 else None,
        "anthropic_base_file": str(env_file()),
        "anthropic_base": m2.group(0).splitlines()[1].split("=", 1)[1].strip() if m2 else None,
    }


def problem(port: int = config.DEFAULT_PORT) -> str | None:
    """Why what aider sends does not go through Omna, or None. Reads the files aider
    would read when started in this folder: home, the project, this folder."""
    st, here = status(), Path.cwd()
    project = next((d for d in (here, *here.parents) if (d / ".git").exists()), here)
    found, where = {n: os.environ.get(n, "") for n in _NAMES}, dict.fromkeys(_NAMES, "your Terminal settings")
    for path in dict.fromkeys((env_file(), project / ".env", here / ".env")):
        try:
            here_found = _addresses(_read(path))
        except (OSError, ValueError):
            continue
        found.update(here_found)
        where.update(dict.fromkeys(here_found, str(path)))
    if re.search(rf"^[^#\n]*(?:{'|'.join(_NAMES)})", _read(conf_file()), re.MULTILINE):
        return f"Its messages for Claude go to the address in {conf_file()}, not through Omna. Move that address to {env_file()} first."
    used = _used(found)
    if used and not used.startswith(config.base_url(port)):
        name = next(n for n in _NAMES if found.get(n))
        move = "" if where[name] == str(env_file()) else f" Move that address to {env_file()} first."
        return f"Its messages for Claude go to the address in {where[name]}, not through Omna.{move}"
    if not st["anthropic_base"] or not st["openai_base"]:
        return "Not set up."
    try:
        own = own_address(port)
    except ValueError as e:
        return str(e)
    if own and used == config.base_url(port):     # written after Omna was set up
        return f"Its messages for Claude do not go to your own address in {env_file()} yet."
    if st["openai_base"] != f"{config.base_url(port)}/v1":
        return f"Its messages for OpenAI go to the address in {conf_file()}, not through Omna. Take that line out first."
    return None
