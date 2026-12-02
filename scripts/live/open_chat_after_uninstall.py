"""Live check (row 7, client gate G28b): a Claude Code chat opened while Omna
is on must still reach Anthropic after Omna's settings are removed.

Safe by design — it never touches ~/.claude/settings.json, the Mac's network
proxy setting, or any other chat:
  * the chat under test runs in a throwaway folder and gets Omna's setting
    from THAT folder's .claude/settings.json (project settings);
  * "Omna's door" is a plain pass-through tunnel this script runs on
    127.0.0.1:<SYSTEM_PORT> (7789); only the test chat is pointed at it.

Steps: open the chat with the door in its settings -> turn 1 must go through
the door -> run `claude_code.uninstall()` on that settings file and shut the
door (what `omna uninstall` does) -> turn 2 must answer.

    uv run python scripts/live/open_chat_after_uninstall.py [results-file] [--api-door]

--api-door: the chat uses Omna's API door instead (ANTHROPIC_BASE_URL =
http://127.0.0.1:7788, what `omna init` writes off the Mac or with --project);
the stand-in forwards plain HTTP to api.anthropic.com.

Prints PASS or FAIL as its last line (exit 0 / 1); 2 = the setup itself failed.
"""

from __future__ import annotations

import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from omna_plugin import claude_code, config

API_DOOR = "--api-door" in sys.argv
_args = [a for a in sys.argv[1:] if a != "--api-door"]
OUT = Path(_args[0]) if _args else None
_lines: list[str] = []


def log(msg: str) -> None:
    line = f"{time.strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    _lines.append(line)
    if OUT:
        OUT.write_text("\n".join(_lines) + "\n")


class Door:
    """A CONNECT tunnel standing in for Omna's Mac-wide door (no TLS changes)."""

    def __init__(self, port: int):
        self.connects = 0
        self.socks: list[socket.socket] = []
        self.srv = socket.create_server((config.DEFAULT_HOST, port))
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c: socket.socket):
        self.socks.append(c)
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = c.recv(4096)
                if not chunk:
                    return
                head += chunk
            parts = head.split(b" ", 2)
            if parts[0] != b"CONNECT":
                c.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return
            host, port = parts[1].decode().rsplit(":", 1)
            up = socket.create_connection((host, int(port)), timeout=30)
            self.socks.append(up)
            self.connects += 1
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            rest = head.split(b"\r\n\r\n", 1)[1]
            if rest:
                up.sendall(rest)
            pair = {c: up, up: c}
            while True:
                r, _, _ = select.select(list(pair), [], [], 300)
                if not r:
                    return
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    pair[s].sendall(data)
        except OSError:
            return
        finally:
            for s in (c,):
                try:
                    s.close()
                except OSError:
                    pass

    def close(self):
        self.srv.close()
        for s in self.socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
                s.close()
            except OSError:
                pass


class ApiDoor:
    """Stands in for Omna's API door: plain HTTP in, forwarded to api.anthropic.com."""

    def __init__(self, port: int):
        import http.client
        import http.server

        door = self
        self.connects = 0

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"     # close after each answer: no length bookkeeping

            def log_message(self, *a):
                pass

            def _fwd(self):
                door.connects += 1
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "content-length")}
                up = http.client.HTTPSConnection("api.anthropic.com", timeout=300)
                up.request(self.command, self.path, body=body or None, headers=hdrs)
                r = up.getresponse()
                self.send_response(r.status)
                for k, v in r.getheaders():
                    if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(k, v)
                self.end_headers()
                while chunk := r.read1(65536):
                    self.wfile.write(chunk)
                    self.wfile.flush()

            do_GET = do_POST = do_HEAD = _fwd

        self.srv = http.server.ThreadingHTTPServer((config.DEFAULT_HOST, port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Chat:
    def __init__(self, cwd: Path):
        env = {k: v for k, v in os.environ.items()
               if k != "CLAUDECODE" and k.upper() not in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "ANTHROPIC_BASE_URL")}
        self.p = subprocess.Popen(
            ["claude", "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"],
            cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.events: list[dict] = []
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            try:
                self.events.append(json.loads(line))
            except ValueError:
                self.events.append({"type": "text", "text": line.strip()})

    def say(self, text: str, timeout: float = 150) -> tuple[bool, str]:
        start = len(self.events)
        self.p.stdin.write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
        self.p.stdin.flush()
        end = time.time() + timeout
        while time.time() < end:
            new = self.events[start:]
            for e in new:
                if e.get("type") == "result":
                    return (not e.get("is_error"), f"result is_error={e.get('is_error')}: {str(e.get('result'))[:120]}")
                if e.get("subtype") == "api_retry":
                    return (False, f"api_retry: {json.dumps(e)[:300]}")
            if self.p.poll() is not None:
                return (False, f"chat exited ({self.p.returncode})")
            time.sleep(0.5)
        return (False, f"no answer in {timeout:.0f} s")

    def close(self):
        try:
            self.p.kill()
        except OSError:
            pass


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="omna-row7-"))
    settings = tmp / ".claude" / "settings.json"
    settings.parent.mkdir()
    # Exactly what `omna init` writes on a Mac with the Mac-wide door on.
    env = ({claude_code.ENV_KEY: config.base_url(config.DEFAULT_PORT)} if API_DOOR
           else {claude_code.PROXY_KEY: claude_code._door_url()})
    settings.write_text(json.dumps({"env": env}, indent=2) + "\n")
    door = chat = None
    try:
        door = ApiDoor(config.DEFAULT_PORT) if API_DOOR else Door(config.SYSTEM_PORT)
        log(f"{'API door (HTTP forwarder)' if API_DOOR else 'door (pass-through tunnel)'}: settings env {env}; file {settings}")
        chat = Chat(tmp)
        ok, why = chat.say("Reply with only the word ONE.")
        log(f"turn 1 (Omna on): {'answered' if ok else 'NO ANSWER'} — {why}; went through the door {door.connects}x")
        if not ok or door.connects == 0:
            log("SETUP-FAIL: the chat did not answer through the door, so this run proves nothing")
            return 2
        t0 = time.time()
        ch = claude_code.uninstall(settings)
        log(f"claude_code.uninstall() took {time.time() - t0:.1f} s, changed {ch}; file now: {settings.read_text().strip()}")
        door.close()
        log("door closed (Omna gone)")
        ok, why = chat.say("Reply with only the word TWO.")
        log(f"turn 2 (after uninstall): {'answered' if ok else 'NO ANSWER'} — {why}")
        log("PASS" if ok else "FAIL")
        return 0 if ok else 1
    finally:
        if chat:
            chat.close()
        if door:
            door.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
