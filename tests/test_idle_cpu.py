"""Idle CPU (Constitution: under 1% of one core with AI sites open, nothing
sent). Three causes found in the code, 2026-12-09:

1. The app behind a connection was looked up again on every request when the
   first lookup found no app (`lsof` + `ps` are separate programs).
2. A browser that has Omna for Chrome was still opened (TLS) and read request
   by request, only to be let through untouched (decision 18).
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


# ---- cause 2: a browser with Omna for Chrome is never opened on the extension's sites
@pytest.mark.parametrize("sni", ["claude.ai", "gemini.google.com", "grok.com", "chat.deepseek.com"])
async def test_a_browser_with_the_extension_is_tunnelled_not_opened(sni):
    onemasker.saw("Google Chrome")
    addon = _addon(lambda peer: (1, "Google Chrome"))
    hello = _hello(sni)
    await addon.tls_clienthello(hello)
    assert hello.ignore_connection, f"{sni}: the extension's browser was opened (TLS) for nothing"
    assert receipts.tail(0) == [], "background traffic gets no record"
    addon._ext_watch.cancel()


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


async def test_a_tunnelled_connection_is_closed_when_the_extension_goes_away(monkeypatch):
    """Constitution: if the extension goes away, the curl command takes over
    again. A kept-open tunnel must not outlive it: it is closed, the browser
    opens a new connection, and that one is masked."""
    onemasker.saw("Google Chrome")
    addon = _addon(lambda peer: (1, "Google Chrome"))
    hello = _hello("claude.ai", cid="c9")
    await addon.tls_clienthello(hello)
    assert hello.ignore_connection
    closed = []
    server = SimpleNamespace(connections={"c9": SimpleNamespace(close_connection=closed.append)})
    monkeypatch.setattr("omna_plugin.system_door.ctx", SimpleNamespace(master=SimpleNamespace(
        addons=SimpleNamespace(get=lambda name: server))))
    await asyncio.sleep(0.05)
    assert closed == [], "still checked in: the tunnel stays"
    onemasker.forget("Google Chrome")                    # switched off / stopped checking in
    await asyncio.wait_for(addon._close_tunnels_when_extension_goes(every=0.01), 2)
    assert closed == [hello.context.client]
    again = _hello("claude.ai", cid="c10")
    await addon.tls_clienthello(again)
    assert not again.ignore_connection, "without the extension the browser is masked again"
    addon._ext_watch.cancel()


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
    """shared.json `extension_label_hosts` = the hosts the curl command still
    opens in a browser that has Omna for Chrome. Omna for Chrome sends the
    x-omna-extension label only there; anywhere else it would reach the AI
    company, because a passed-through connection is never read (#165)."""
    import json
    from importlib import resources
    from omna_plugin import sites
    shared = json.loads(resources.files("omna_plugin").joinpath("shared.json").read_text())
    assert sorted(shared["extension_label_hosts"]) == sorted({h for h, _ in sites._AGENT_PATHS})
