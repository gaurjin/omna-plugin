"""Idle CPU of the system door, measured on this Mac without the real install.

Drives "background" traffic (the small requests an open AI tab sends on its
own: polls, telemetry) through a real in-process system door (mitmproxy +
OmnaAddon, the real `lsof` app lookup) and prints the CPU it cost.

Never touches the real Omna: HOME and OMNA_HOME point at a throwaway folder,
the door listens on a free port, nothing changes the Mac's network settings,
and the "AI site" is a fake one on this Mac (the door is told to connect
there instead of the internet).

    .venv/bin/python scripts/bench_idle_cpu.py               # both cases
    .venv/bin/python scripts/bench_idle_cpu.py --case extension --conns 6 --reqs 50

Cases:
  extension  a browser that has Omna for Chrome (its check-in is fresh). Opened
             since Omna 1.20 like any browser (bug 7: a window of it without
             the extension must be seen), so it costs about what "plain" costs
  plain      a browser without it (background requests are opened and left alone)

Output: CPU-seconds of the door process, of the `lsof`/`ps` it ran, and the
number of lookups, per case.
"""

from __future__ import annotations

import argparse
import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path


_SANDBOX = Path(tempfile.mkdtemp(prefix="omna-bench-"))
(_SANDBOX / ".omna").mkdir()
atexit.register(shutil.rmtree, _SANDBOX, True)
os.environ.update(HOME=str(_SANDBOX), OMNA_HOME=str(_SANDBOX / ".omna"), OMNA_REGISTRY_ENCRYPTION="off",
                  OMNA_NO_TELEMETRY="1", OMNA_NO_NOTIFY="1")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import asyncio  # noqa: E402
import resource  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402

from cryptography.hazmat.primitives import serialization  # noqa: E402
from mitmproxy.certs import CertStore  # noqa: E402

from omna_plugin import onemasker, procs  # noqa: E402
from omna_plugin.engine import MaskingSession  # noqa: E402
from omna_plugin.pipeline import Pipeline  # noqa: E402
from omna_plugin.policy import Policy  # noqa: E402
from omna_plugin.system_door import OmnaAddon, build_master  # noqa: E402

HOST = "claude.ai"
BROWSER = "Google Chrome"

# The browser side AND the fake AI site, in one child process (so its CPU is
# not counted as the door's). Keep-alive connections, like a real tab's.
CLIENT = r'''
import socket, ssl, sys, threading, time
proxy_port, up_port, cert, key, conns, reqs, gap = sys.argv[1:8]
proxy_port, up_port, conns, reqs, gap = int(proxy_port), int(up_port), int(conns), int(reqs), float(gap)

srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); srv_ctx.load_cert_chain(cert, key)
srv_ctx.set_alpn_protocols(["http/1.1"])
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("127.0.0.1", up_port)); ls.listen(64)

def read_msg(f):
    line = f.readline()
    if not line:
        return None
    n = 0
    while True:
        h = f.readline()
        if h in (b"\r\n", b""):
            break
        if h.lower().startswith(b"content-length:"):
            n = int(h.split(b":")[1])
    body = f.read(n) if n else b""
    return line, body

def serve(c):
    try:
        s = srv_ctx.wrap_socket(c, server_side=True)
        f = s.makefile("rb")
        while read_msg(f):
            body = b'{"ok":true,"items":[]}'
            s.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n%s" % (len(body), body))
    except Exception:
        pass

def accept():
    while True:
        c, _ = ls.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()
threading.Thread(target=accept, daemon=True).start()

cli_ctx = ssl.create_default_context(); cli_ctx.check_hostname = False; cli_ctx.verify_mode = ssl.CERT_NONE
cli_ctx.set_alpn_protocols(["http/1.1"])
done = []
def tab(i):
    s = socket.create_connection(("127.0.0.1", proxy_port))
    s.sendall(b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += s.recv(4096)
    t = cli_ctx.wrap_socket(s, server_hostname="claude.ai")
    f = t.makefile("rb")
    for n in range(reqs):
        if n % 2:
            body = b'{"events":[{"type":"page_view","ts":1}]}'
            t.sendall(b"POST /ces/v1/t HTTP/1.1\r\nHost: claude.ai\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n%s" % (len(body), body))
        else:
            t.sendall(b"GET /backend-api/conversations?offset=0&limit=28 HTTP/1.1\r\nHost: claude.ai\r\naccept: application/json\r\n\r\n")
        assert read_msg(f)
        time.sleep(gap)
    t.close(); done.append(i)
ths = [threading.Thread(target=tab, args=(i,)) for i in range(conns)]
[x.start() for x in ths]; [x.join() for x in ths]
print("requests", conns * reqs, "ok", len(done) == conns)
'''


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _site_cert(ca_dir: Path) -> tuple[str, str]:
    store = CertStore.from_store(ca_dir, "mitmproxy", 2048)
    entry = store.get_cert(HOST, [])
    cert, key = _SANDBOX / "site.pem", _SANDBOX / "site.key"
    cert.write_bytes(entry.cert.to_pem())
    key.write_bytes(entry.privatekey.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
    return str(cert), str(key)


def _to_fake_site(port: int) -> None:
    """The door's connections to claude.ai:443 go to the fake site on this
    Mac instead (at the socket, so the door still sees claude.ai:443 and
    keeps reusing its connection to it, as it does for the real site)."""
    real = asyncio.open_connection

    async def open_connection(host=None, port_=None, *a, **kw):
        if host == HOST and port_ == 443:
            host, port_ = "127.0.0.1", port
        return await real(host, port_, *a, **kw)
    asyncio.open_connection = open_connection


def _cpu(who) -> float:
    r = resource.getrusage(who)
    return r.ru_utime + r.ru_stime


async def run_case(case: str, conns: int, reqs: int, gap: float) -> dict:
    onemasker.forget()
    if case == "extension":
        onemasker.saw(BROWSER)
    lookups = {"lsof": 0, "ps": 0, "opened": 0}
    real_lsof, real_name = procs._run_lsof, procs._display_name

    def lsof(port):
        lookups["lsof"] += 1
        return real_lsof(port)

    def name(pid):
        lookups["ps"] += 1
        real_name(pid)
        return BROWSER            # the child is a Python process; call it the browser

    door_port, up_port = _free_port(), _free_port()
    resolver = procs.ProcessResolver(runner=lsof, display_name=name, door_port=door_port)
    policy = Policy.load()
    addon = OmnaAddon(Pipeline(MaskingSession()), policy, door="system", resolver=resolver.resolve)
    real_request = addon.request

    async def request(flow):            # counts the requests the door opened and read
        lookups["opened"] += 1
        await real_request(flow)
    addon.request = request
    ca =_SANDBOX / ".omna" / "ca"
    master = build_master(policy, addon, port=door_port, ca_dir=ca)
    master.options.update(ssl_insecure=True)   # the fake site's certificate is our own
    _to_fake_site(up_port)
    task = asyncio.create_task(master.run())
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", door_port), timeout=0.1).close()
            break
        except OSError:
            await asyncio.sleep(0.05)
    cert, key = _site_cert(ca)

    self0, kids0 = _cpu(resource.RUSAGE_SELF), _cpu(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    child = subprocess.Popen([sys.executable, "-c", CLIENT, str(door_port), str(up_port), cert, key,
                              str(conns), str(reqs), str(gap)], stdout=subprocess.PIPE, text=True)

    def wait_child():
        _pid, status, ru = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        return ru.ru_utime + ru.ru_stime

    client_cpu = await asyncio.to_thread(wait_child)
    out = child.stdout.read().strip()
    wall = time.perf_counter() - t0
    door_cpu = _cpu(resource.RUSAGE_SELF) - self0
    tools_cpu = _cpu(resource.RUSAGE_CHILDREN) - kids0 - client_cpu
    master.shutdown()
    await asyncio.gather(task, return_exceptions=True)
    return {"case": case, "client": out, "requests": conns * reqs, "wall_s": wall, "door_cpu_s": door_cpu,
            "lsof_ps_cpu_s": max(tools_cpu, 0.0), **lookups}


def main() -> None:
    if os.environ.get("BENCH_DEBUG"):
        import logging
        logging.basicConfig(level=logging.DEBUG)
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", choices=["extension", "plain", "both"], default="both")
    ap.add_argument("--conns", type=int, default=6, help="open tabs (keep-alive connections)")
    ap.add_argument("--reqs", type=int, default=40, help="background requests per tab")
    ap.add_argument("--gap", type=float, default=0.02, help="seconds between a tab's requests")
    a = ap.parse_args()
    cases = ["extension", "plain"] if a.case == "both" else [a.case]
    for case in cases:
        r = asyncio.run(run_case(case, a.conns, a.reqs, a.gap))
        total = r["door_cpu_s"] + r["lsof_ps_cpu_s"]
        print(f"{r['case']:<10} {r['client']:<22} wall {r['wall_s']:.2f}s  door CPU {r['door_cpu_s']:.3f}s  "
              f"lsof/ps CPU {r['lsof_ps_cpu_s']:.3f}s  total {total:.3f}s  "
              f"= {total / r['requests'] * 1000:.2f} ms CPU per request  (lsof runs {r['lsof']}, ps runs {r['ps']}, requests opened {r['opened']})")


if __name__ == "__main__":
    main()
