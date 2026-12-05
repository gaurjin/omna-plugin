"""Issue 17 live check: while paused, is an AI site's connection left untouched,
and is it closed once the Pause ends?

    ~/.local/share/uv/tools/omna-plugin/bin/python scripts/live/pause_passthrough.py

Uses the RUNNING Omna (Mac-wide door 127.0.0.1:7789). Starts a Pause, opens a
connection to grok.com through Omna and reads who signed the certificate:
  - untouched  = grok.com's real certificate (PASS)
  - opened     = "Omna Local Certificate Authority" (FAIL: Omna is still in the way)
Then ends the Pause and checks that same connection is closed within 3 s, so
nothing keeps flowing unmasked after protection is back. Last line PASS / FAIL.
Always ends the Pause it started.
"""
import socket
import ssl
import time

from omna_plugin import pause

HOST, DOOR = "grok.com", ("127.0.0.1", 7789)


def tunnel() -> ssl.SSLSocket:
    s = socket.create_connection(DOOR, timeout=10)
    s.sendall(f"CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n".encode())
    reply = s.recv(4096)
    assert b" 200" in reply.split(b"\r\n")[0], reply
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # we only READ who signed it
    return ctx.wrap_socket(s, server_hostname=HOST)


def issuer(t: ssl.SSLSocket) -> str:
    from cryptography import x509
    cert = x509.load_der_x509_certificate(t.getpeercert(binary_form=True))
    return cert.issuer.rfc4514_string()


ok = True
started = pause.state() is None
pause.begin("menubar")
try:
    t = tunnel()
    who = issuer(t)
    untouched = "Omna" not in who
    print(f"{'PASS' if untouched else 'FAIL'}  paused: {HOST} certificate signed by {who}")
    ok &= untouched
    t.sendall(f"HEAD / HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
    t.settimeout(10)
    first = t.recv(200).split(b"\r\n")[0].decode(errors="replace")
    print(f"      paused: first request answered: {first}")
finally:
    if started:
        pause.end("pause_passthrough check")
# Protection is back: the untouched connection must be gone.
closed = False
deadline = time.time() + 3
t.settimeout(0.5)
while time.time() < deadline:
    try:
        while t.recv(65536):
            pass                         # drain the rest of the HEAD reply
        closed = True                    # b"" = the other side closed it
        break
    except (socket.timeout, TimeoutError):
        continue
    except (OSError, ssl.SSLError):
        closed = True
        break
print(f"{'PASS' if closed else 'FAIL'}  after the Pause ended, the untouched connection was {'closed' if closed else 'STILL OPEN (could carry unmasked messages)'}")
ok &= closed
after = tunnel()
who2 = issuer(after)
masked_again = "Omna" in who2
print(f"{'PASS' if masked_again else 'FAIL'}  after the Pause: a new {HOST} connection goes through Omna again ({who2})")
ok &= masked_again
print("RESULT: PASS" if ok else "RESULT: FAIL")
