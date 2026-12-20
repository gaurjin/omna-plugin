"""Idle CPU (Constitution: under 1% of one core with AI sites open, nothing
sent). Three causes found in the code, 2026-12-09:

1. The app behind a connection was looked up again on every request when the
   first lookup found no app (`lsof` + `ps` are separate programs).
2. A browser that has Omna for Chrome was still opened (TLS) and read request
   by request, only to be let through untouched (decision 18). From 1.10 to
   1.19 its connections were passed through unopened instead. That left every
   window of that browser WITHOUT the extension (private, Guest, another
   profile) masked by nobody (Omna 1.20, bug 7), so it is opened again; what
   it sends on its own (page loads, polls) is let through without being read.
3. The menu bar's 10-second check opened a new connection each time: the
   service closed the kept-open one after 5 seconds.

The benchmark that measures the effect: scripts/bench_idle_cpu.py."""

import asyncio
import socket
import threading
import time
from types import SimpleNamespace

import pytest
from mitmproxy.test import tflow

from omna_plugin import onemasker, receipts
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.system_door import OmnaAddon


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    onemasker.forget()
    yield
    onemasker.forget()


def _addon(resolver):
    return OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=resolver)


def _hello(sni: str, cid: str = "c1"):
    client = SimpleNamespace(id=cid, peername=("127.0.0.1", 50001), proxy_mode=SimpleNamespace(), sni=sni)
    return SimpleNamespace(context=SimpleNamespace(client=client),
                           client_hello=SimpleNamespace(sni=sni), ignore_connection=False)


# ---- cause 1: one app lookup per connection, even when it finds no app
async def test_a_connection_whose_app_is_not_found_is_looked_up_once():
    calls = []
    addon = _addon(lambda peer: calls.append(peer) or None)      # lsof found nothing
    f = tflow.tflow()
    f.request.host, f.request.path, f.request.method = "chatgpt.com", "/backend-api/conversations", "GET"
    for _ in range(20):                                             # background polls on one connection
        await addon._request(f)
    assert len(calls) == 1, f"the app was looked up {len(calls)} times for 20 requests on one connection"
    addon.client_disconnected(f.client_conn)
    await addon._request(f)
    assert len(calls) == 2, "a new connection is looked up again"


# ---- cause 2: what a browser with Omna for Chrome sends on its own is not read
@pytest.mark.parametrize("host", ["claude.ai", "gemini.google.com", "grok.com", "chat.deepseek.com"])
async def test_what_the_extensions_browser_sends_on_its_own_is_let_through_unread(host, monkeypatch):
    """Opened since 1.20 (bug 7: a window without the extension must be seen),
    but a page load or a poll costs one app lookup per connection and no
    masking work, and gets no record."""
    onemasker.saw("Google Chrome")
    calls = []
    addon = _addon(lambda peer: calls.append(peer) or (1, "Google Chrome"))
    hello = _hello(host)
    await addon.tls_clienthello(hello)
    assert not hello.ignore_connection, "a window without the extension would be masked by nobody"
    monkeypatch.setattr("omna_plugin.system_door.for_host", lambda h: pytest.fail("a poll was handed to the masker"))
    f = tflow.tflow()
    f.request.host, f.request.path, f.request.method = host, "/api/poll", "GET"
    f.request.set_content(b"")
    for _ in range(20):
        await addon._request(f)
    assert f.metadata.get("omna_hands_off"), "a poll of the extension's browser was read"
    assert len(calls) == 2, "one lookup for the hello's connection, one for the polls' connection"
    assert receipts.tail(0) == [], "background traffic gets no record"


@pytest.mark.parametrize("app,sni", [
    ("Safari", "claude.ai"),                  # a browser without the extension: still masked
    ("Google Chrome", "chat.mistral.ai"),     # a site the extension does not run on
    ("Google Chrome", "api.openai.com"),      # an agent API, even from that browser
    ("codex", "chatgpt.com"),                 # Codex CLI on ChatGPT sign-in: not the browser
    ("Google Chrome", "chatgpt.com"),         # its Codex address is an agent API: decided per request
])
async def test_everything_else_is_still_opened(app, sni):
    onemasker.saw("Google Chrome")
    addon = _addon(lambda peer: (1, app))
    hello = _hello(sni)
    await addon.tls_clienthello(hello)
    assert not hello.ignore_connection, f"{app} -> {sni} must still be opened and masked"


# ---- cause 3: the menu bar's check reuses one connection
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_the_menu_bar_check_reuses_one_connection_across_its_10_second_gap():
    """The service is the real API door web server (daemon.api_server). Its
    old default closed a kept-open connection after 5 s, so the menu bar's
    check every 10 s opened a new one each time."""
    from omna_plugin import daemon, menubar
    from omna_plugin.proxy import create_app

    try:
        from omna_plugin.menubar_mac import TICK_SECONDS
    except ImportError:   # no AppKit here; the native menu bar's own number
        TICK_SECONDS = 10
    ports: set[int] = set()
    app = create_app(MaskingSession(), anthropic_upstream="http://a.test", openai_upstream="http://o.test")

    async def counting(scope, receive, send):
        if scope["type"] == "http":
            ports.add(scope["client"][1])      # one client port = one connection
        await app(scope, receive, send)

    port = _free_port()
    server = daemon.api_server(counting, port)
    server.install_signal_handlers = lambda: None
    t = threading.Thread(target=lambda: asyncio.run(server.serve()), daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    menubar._CLIENT.clear()
    try:
        assert menubar._health(port) is not None
        time.sleep(6)                                   # longer than the old 5 s
        assert menubar._health(port) is not None
        assert len(ports) == 1, f"{len(ports)} connections for 2 checks"
        assert server.config.timeout_keep_alive > TICK_SECONDS, (
            f"the service drops a kept-open connection after {server.config.timeout_keep_alive}s; "
            f"the menu bar asks every {TICK_SECONDS}s")
    finally:
        for c in menubar._CLIENT:
            c.close()
        menubar._CLIENT.clear()
        server.should_exit = True
        t.join(5)


def test_extension_label_hosts_match_the_hosts_still_opened():
    """shared.json `extension_label_hosts` = the hosts where only some
    addresses are an agent's (chatgpt.com: Codex). Omna for Chrome sends the
    x-omna-extension label only there (#165)."""
    import json
    from importlib import resources
    from omna_plugin import sites
    shared = json.loads(resources.files("omna_plugin").joinpath("shared.json").read_text())
    assert sorted(shared["extension_label_hosts"]) == sorted({h for h, _ in sites._AGENT_PATHS})
