"""This computer in a company (open item 17): join and leave.

Only for a computer that joined with a company's install line
(`omna enroll --key ...`). Any other computer has no ``company.json`` and
nothing in this file ever runs for it.

Joining sends the computer's name, its system, the Omna version, a random id
and a public key. Never a message, a hidden value, a file name or a user name.
The private half of the key stays in ``~/.omna/company.json`` (0600).
"""

from __future__ import annotations

import base64
import json
import os
import platform
import secrets
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import config

TIMEOUT = 10.0
UNREACHABLE = "Your company's Omna service could not be reached. Check the internet and try again."


class CompanyError(Exception):
    """Written for the person, in plain words."""


def path() -> Path:
    return config.home() / "company.json"


def load() -> dict:
    try:
        d = json.loads(path().read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def joined() -> bool:
    return bool(load().get("token"))


def _save(d: dict) -> None:
    config.ensure_home()
    tmp = path().with_suffix(".json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=2)
    os.replace(tmp, path())


def _call(service: str, service_key: str, name: str, args: dict) -> dict:
    """One call to the company service. Its own refusals start with "omna:"; anything else is ours to word."""
    try:
        r = httpx.post(f"{service}/rest/v1/rpc/{name}", json=args, headers={"apikey": service_key}, timeout=TIMEOUT)
        body = r.json()
    except (httpx.HTTPError, ValueError):
        raise CompanyError(UNREACHABLE) from None
    if not isinstance(body, dict):
        raise CompanyError(UNREACHABLE)
    refusal = str(body.get("error") or body.get("message") or "")
    if refusal.startswith("omna:"):
        raise CompanyError(refusal[5:].strip())
    if r.status_code != 200:
        raise CompanyError(UNREACHABLE)
    return body


def _service(url: str) -> str:
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise CompanyError("The install line is not complete. Copy the whole line from your Omna admin again.")
    return url.rstrip("/")


def join(key: str, team: str, service: str, service_key: str) -> dict:
    """Join with the company's key. Raises CompanyError, with nothing changed, when it did not work."""
    service = _service(service)
    old = load()
    # The id and key stay the same when this computer joins again, so it is never counted twice.
    device_id = old.get("device_id") or secrets.token_hex(16)
    if old.get("private_key"):
        private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(old["private_key"]))
    else:
        private = Ed25519PrivateKey.generate()
    answer = _call(service, service_key, "omna_join", {
        "p_key": key, "p_device_id": device_id,
        "p_public_key": base64.b64encode(private.public_key().public_bytes_raw()).decode(),
        "p_computer_name": platform.node().removesuffix(".local"),
        "p_os": {"Darwin": "macOS"}.get(platform.system(), platform.system()),
        "p_plugin_version": config.plugin_version(), "p_team": team})
    if not answer.get("token") or not answer.get("company_name"):
        raise CompanyError(UNREACHABLE)
    d = {"device_id": device_id, "private_key": base64.b64encode(private.private_bytes_raw()).decode(),
         "service": service, "service_key": service_key, "token": answer["token"],
         "company_name": answer["company_name"], "team": answer.get("team") or "",
         "check_minutes": answer.get("check_minutes") or 5, "rules": answer.get("rules")}
    _save(d)
    return d


def leave() -> bool:
    """Leave the company, always. False when the company could not be told (offline)."""
    d = load()
    told = True
    try:
        _call(d["service"], d["service_key"], "omna_leave", {"p_token": d["token"]})
    except (CompanyError, KeyError):
        told = False
    _save({k: d[k] for k in ("device_id", "private_key") if k in d})
    return told
