"""Live check (issue 16): a Claude Code chat that is OPEN when the menu bar's
Pause is clicked must keep answering — unmasked while paused, masked again
after Resume.

Safe by design — it never touches the real Omna, ~/.claude/settings.json, the
Mac's network settings or any other chat:
  * a sandbox Omna (its own OMNA_HOME, API door 17796, Mac-wide door 17789)
    runs from this source tree;
  * the chat under test runs in a throwaway folder whose .claude/settings.json
    points it at the sandbox door only;
  * Pause and Resume run the menu bar's own functions in a child process whose
    OMNA_HOME and HOME are the sandbox, so `omna stop` can only end the
    sandbox process (its pid file is the sandbox's).
A safety timer ends everything after 10 minutes.

    .venv/bin/python scripts/live/open_chat_during_pause.py [results-file]

Prints PASS or FAIL as its last line (exit 0 / 1); 2 = the setup itself failed.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx

API, DOOR = 17796, 17789
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else None
_lines: list[str] = []
SB = Path(tempfile.mkdtemp(prefix="omna-pause-check-"))
OMNA_HOME, FAKE_HOME, CHAT_DIR = SB / "omna", SB / "home", SB / "chat"
REAL_SETTINGS = Path.home() / ".claude" / "settings.json"
procs: list[subprocess.Popen] = []


def log(msg: str) -> None:
    line = f"{time.strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    _lines.append(line)
    if OUT:
        OUT.write_text("\n".join(_lines) + "\n")


def cleanup() -> None:
    for p in procs:
        try:
            p.kill()
        except OSError:
            pass
    shutil.rmtree(SB, ignore_errors=True)


def _safety() -> None:
    log("SAFETY TIMER: 10 minutes passed — stopping everything")
    log("FAIL")
    cleanup()
    os._exit(1)


def sandbox_env(**extra) -> dict:
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "ANTHROPIC_BASE_URL", "CLAUDECODE")}
    env.update(OMNA_HOME=str(OMNA_HOME), OMNA_REGISTRY_ENCRYPTION="off", OMNA_NO_TELEMETRY="1", OMNA_NO_NOTIFY="1")
    env.update(extra)
    return env


def health() -> dict | None:
    try:
        r = httpx.get(f"http://127.0.0.1:{API}/omna/health", timeout=2, trust_env=False)
        return r.json() if r.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        return None


def hidden() -> int:
    """Private details hidden so far, added up from the sandbox's receipts
    (the health counters cover the API door only)."""
    time.sleep(2)   # the receipt is written when the reply ends
    r = subprocess.run([sys.executable, "-c", "from omna_plugin import receipts\n"
                        "print(sum(receipts.summary(receipts.tail(0)).values()))"],
                       env=sandbox_env(), capture_output=True, text=True, timeout=60)
    try:
        return int(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return -1


def menubar(code: str) -> str:
    """Run menu-bar code the way the menu bar does, inside the sandbox."""
    r = subprocess.run([sys.executable, "-c", "from omna_plugin import menubar\n" + code],
                       env=sandbox_env(HOME=str(FAKE_HOME)), capture_output=True, text=True, timeout=120)
    return (r.stdout + r.stderr).strip()


def paused_receipts() -> int:
    """The Pause itself, written down. Since issue 17 a request sent during a
    Pause is passed through untouched (never opened), so it has no receipt of
    its own; the Pause's start receipt says protection was off."""
    r = subprocess.run([sys.executable, "-c", "from omna_plugin import receipts\n"
                        "print(sum(1 for x in receipts.tail(0) if str(x.get('note')) == 'protection-paused'))"],
                       env=sandbox_env(), capture_output=True, text=True, timeout=60)
    try:
        return int(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return -1


class Chat:
    def __init__(self, ca: str):
        env = sandbox_env(NODE_EXTRA_CA_CERTS=ca, HTTPS_PROXY=f"http://127.0.0.1:{DOOR}")
        for k in ("OMNA_HOME", "OMNA_REGISTRY_ENCRYPTION"):
            env.pop(k)
        self.p = subprocess.Popen(
            ["claude", "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"],
            cwd=CHAT_DIR, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1)
        procs.append(self.p)
        self.events: list[dict] = []
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            try:
                self.events.append(json.loads(line))
            except ValueError:
                self.events.append({"type": "text", "text": line.strip()})

    def say(self, text: str, timeout: float = 90) -> tuple[bool, str]:
        start = len(self.events)
        self.p.stdin.write(json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n")
        self.p.stdin.flush()
        end = time.time() + timeout
        while time.time() < end:
            for e in self.events[start:]:
                if e.get("type") == "result":
                    return (not e.get("is_error"), f"is_error={e.get('is_error')}: {str(e.get('result'))[:100]}")
                if e.get("subtype") == "api_retry":
                    return (False, f"api_retry: {json.dumps(e)[:200]}")
            if self.p.poll() is not None:
                return (False, f"chat exited ({self.p.returncode})")
            time.sleep(0.5)
        return (False, f"no answer in {timeout:.0f} s")


def main() -> int:
    timer = threading.Timer(600, _safety)
    timer.daemon = True
    timer.start()
    before = hashlib.sha256(REAL_SETTINGS.read_bytes()).hexdigest() if REAL_SETTINGS.exists() else None
    for d in (OMNA_HOME, FAKE_HOME, CHAT_DIR / ".claude"):
        d.mkdir(parents=True)
    d = subprocess.Popen([sys.executable, "-c",
                          f"from omna_plugin import daemon; daemon.run(api_port={API}, system_port={DOOR}, smart=False)"],
                         env=sandbox_env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(d)
    (OMNA_HOME / "omna.pid").write_text(str(d.pid))
    ca = OMNA_HOME / "ca" / "mitmproxy-ca-cert.pem"
    end = time.time() + 60
    while time.time() < end and not (health() and ca.exists()):
        time.sleep(0.5)
    if not (health() and ca.exists()):
        log("setup: the sandbox Omna did not start")
        return 2
    (CHAT_DIR / ".claude" / "settings.json").write_text(json.dumps(
        {"env": {"HTTPS_PROXY": f"http://127.0.0.1:{DOOR}", "NODE_EXTRA_CA_CERTS": str(ca)}}))
    log(f"sandbox Omna up (pid {d.pid}); chat goes through 127.0.0.1:{DOOR}")
    chat = Chat(str(ca))
    results = []

    n0 = hidden()
    ok, why = chat.say("My email is jordan.miles@fastmail.com. Reply with only the word OK.")
    n1 = hidden()
    results.append(ok and n1 > n0)
    log(f"turn 1 (Omna on):   answered={ok} ({why}); hidden {n0} -> {n1} (must go up)")

    log("Pause (menu bar): " + (menubar("menubar._toggle_masking({'ok': True}, {'paused': False})") or "done"))
    time.sleep(3)
    ok, why = chat.say("My email is casey.north@fastmail.com. Reply with only the word OK.")
    n2, p2 = hidden(), paused_receipts()
    results.append(ok and n2 == n1 and p2 > 0)
    log(f"turn 2 (PAUSED):    answered={ok} ({why}); hidden {n1} -> {n2} (must stay: nothing masked); "
        f"Pause receipts: {p2} (must be > 0)")

    log("Resume (menu bar): " + (menubar("menubar._resume({'paused': True}, 'click')") or "done"))
    time.sleep(3)
    ok, why = chat.say("My email is riley.stone@fastmail.com. Reply with only the word OK.")
    n3 = hidden()
    results.append(ok and n3 > n2)
    log(f"turn 3 (RESUMED):   answered={ok} ({why}); hidden {n2} -> {n3} (must go up)")

    after = hashlib.sha256(REAL_SETTINGS.read_bytes()).hexdigest() if REAL_SETTINGS.exists() else None
    results.append(before == after)
    log(f"real ~/.claude/settings.json unchanged: {before == after}")
    log("PASS" if all(results) else "FAIL")
    return 0 if all(results) else 1


if __name__ == "__main__":
    try:
        code = main()
    finally:
        cleanup()
    sys.exit(code)
