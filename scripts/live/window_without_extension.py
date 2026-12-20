"""Both products on: a Chrome window WITHOUT Omna for Chrome (Omna 1.20, bug 7).

Runs the real Mac-wide door (mitmproxy, real TLS) and the real API door (the
web server Omna for Chrome talks to) in one process, like `omna start`, and
sends two messages to "perplexity.ai" through them the way Chrome would:

  1. from a window without the extension: no word from Omna for Chrome
  2. from a normal window: Omna for Chrome's signed "sent" record comes first

and prints what the site received and which records were written.

Never touches the real Omna: HOME and OMNA_HOME point at a throwaway folder,
both doors listen on free ports, nothing changes this computer's network
settings, and "perplexity.ai" is a fake site on this computer (the door is
told to connect there instead of the internet). Every value is made up.

    .venv/bin/python scripts/live/window_without_extension.py
"""

from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

_SANDBOX = Path(tempfile.mkdtemp(prefix="omna-live-"))
(_SANDBOX / ".omna").mkdir()
atexit.register(shutil.rmtree, _SANDBOX, True)
os.environ.update(HOME=str(_SANDBOX), OMNA_HOME=str(_SANDBOX / ".omna"), OMNA_REGISTRY_ENCRYPTION="off",
                  OMNA_NO_TELEMETRY="1", OMNA_NO_NOTIFY="1")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import asyncio  # noqa: E402
import json  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import threading  # noqa: E402

import httpx  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from mitmproxy.certs import CertStore  # noqa: E402

from omna_plugin import cli, daemon, extension_auth, proxy, receipts  # noqa: E402
from omna_plugin.engine import MaskingSession  # noqa: E402
from omna_plugin.pipeline import Pipeline  # noqa: E402
from omna_plugin.policy import Policy  # noqa: E402
from omna_plugin.system_door import OmnaAddon, build_master  # noqa: E402

HOST = "www.perplexity.ai"
BROWSER = "Google Chrome"
EMAIL = "keanu.halloran" + "@" + "driftwoodlabs.io"
KEPT = "mira.oyelaran" + "@" + "pinecrestmail.net"       # "Send as-is" in the normal window
HIDDEN = "[EMAIL_" "1]"                                   # what Omna for Chrome wrote in the box


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeSite:
    """Stands in for perplexity.ai: keeps what it received, answers with it."""

    def __init__(self) -> None:
        self.got: list[bytes] = []

    async def start(self, cert: str, key: str, port: int) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.server = await asyncio.start_server(self._serve, "127.0.0.1", port, ssl=ctx)

    async def _serve(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                head = await r.readuntil(b"\r\n\r\n")
                n = next((int(h.split(b":")[1]) for h in head.split(b"\r\n") if h.lower().startswith(b"content-length:")), 0)
                body = await r.readexactly(n) if n else b""
                self.got.append(body)
                out = json.dumps({"answer": "you wrote: " + json.loads(body or b"{}").get("query_str", "")}).encode()
                w.write(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n%s" % (len(out), out))
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass


def _site_cert(ca_dir: Path) -> tuple[str, str]:
    entry = CertStore.from_store(ca_dir, "mitmproxy", 2048).get_cert(HOST, [])
    cert, key = _SANDBOX / "site.pem", _SANDBOX / "site.key"
    cert.write_bytes(entry.cert.to_pem())
    key.write_bytes(entry.privatekey.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
    return str(cert), str(key)


def _to_fake_site(port: int) -> None:
    real = asyncio.open_connection

    async def open_connection(host=None, port_=None, *a, **kw):
        if host == HOST and port_ == 443:
            host, port_ = "127.0.0.1", port
        return await real(host, port_, *a, **kw)
    asyncio.open_connection = open_connection


async def _extension(api: str, path: str, body: dict) -> int:
    """One signed call, the way Omna for Chrome makes it."""
    raw = json.dumps(body).encode()
    headers = {"content-type": "application/json", "x-omna-extension": "1", **extension_auth.sign("POST", path, raw)}
    async with httpx.AsyncClient() as c:
        return (await c.post(api + path, content=raw, headers=headers)).status_code


def _ask(text: str) -> dict:
    return {"params": {"language": "en-US", "dsl_query": text}, "query_str": text}


def _show(title: str, lines: list[str]) -> None:
    print(f"\n--- {title}")
    for line in lines:
        print("  " + line)


async def main() -> int:
    api_port, door_port, site_port = _free_port(), _free_port(), _free_port()
    api = f"http://127.0.0.1:{api_port}"
    policy = Policy.load()
    session = MaskingSession()
    extension_auth.ensure_token()
    chrome = type("Chrome", (), {"resolve": staticmethod(lambda peer: (1, BROWSER))})()
    proxy._RESOLVER[:] = [chrome]                         # both doors see the caller as Chrome
    server = daemon.api_server(proxy.create_app(session), api_port)
    server.install_signal_handlers = lambda: None
    threading.Thread(target=lambda: asyncio.run(server.serve()), daemon=True).start()
    addon = OmnaAddon(Pipeline(session), policy, door="system", resolver=chrome.resolve)
    ca = _SANDBOX / ".omna" / "ca"
    master = build_master(policy, addon, port=door_port, ca_dir=ca)
    master.options.update(ssl_insecure=True)              # the fake site's certificate is our own
    _to_fake_site(site_port)
    task = asyncio.create_task(master.run())
    site = FakeSite()
    await site.start(*_site_cert(ca), site_port)
    for _ in range(100):
        if server.started:
            break
        await asyncio.sleep(0.05)

    ok = True
    trust = ssl.create_default_context(cafile=str(ca / "mitmproxy-ca-cert.pem"))
    assert await _extension(api, "/omna/extension-checkin", {"version": "1.19", "enabled": True}) == 200
    print("Omna for Chrome checked in from Chrome (switched on). Both products are on.")

    async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{door_port}", verify=trust) as window:
        text = f"write to {EMAIL}"
        r = await window.post(f"https://{HOST}/rest/sse/perplexity_ask", json=_ask(text))
        got = json.loads(site.got[-1])["query_str"]
        door = [x for x in receipts.tail(0) if x.get("door") == "system"]
        _show("1. A window WITHOUT Omna for Chrome (private, Guest, another profile)", [
            f"typed:             {text}",
            f"the AI received:   {got}",
            f"the page shows:    {r.json()['answer']}",
            f"record written:    {'yes' if door else 'NO'}" + (f" (app {door[-1].get('app')}, hidden {door[-1].get('masked')})" if door else ""),
            f"messages today:    {cli.today_counts()[0]}",
        ])
        ok &= EMAIL not in got and len(door) == 1 and cli.today_counts()[0] == 1

    await asyncio.sleep(3)                                # the person moves to the other window
    async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{door_port}", verify=trust) as window:
        text = f"write to {HIDDEN} and copy {KEPT}"      # Omna for Chrome hid one, the person sent one as-is
        assert await _extension(api, "/omna/record", {"kind": "sent", "site": HOST, "finds": []}) == 200
        r = await window.post(f"https://{HOST}/rest/sse/perplexity_ask", json=_ask(text))
        got = json.loads(site.got[-1])["query_str"]
        recs = receipts.tail(0)
        door = [x for x in recs if x.get("door") == "system"]
        _show("2. A normal window WITH Omna for Chrome (it said: I let a message go)", [
            f"left the page as:  {text}",
            f"the AI received:   {got}",
            f"curl command's records: {len(door)} (still only the one from step 1)",
            f"Omna for Chrome's records: {[x.get('kind') for x in recs if x.get('door') == 'chrome']}",
            f"messages today:    {cli.today_counts()[0]}",
        ])
        ok &= got == text and len(door) == 1 and cli.today_counts()[0] == 2

    print("\nRESULT:", "PASS" if ok else "FAIL")
    master.shutdown()
    await asyncio.gather(task, return_exceptions=True)
    server.should_exit = True
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
