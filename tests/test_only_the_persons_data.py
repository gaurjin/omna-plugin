"""Owner's golden rule (2026-11-15), enforced (issue 19, 2026-12-05): Omna masks
only the person's data going to an AI. A request that is not a chat message is
left byte for byte, except an upload or a field the site is recorded to fill
with what the person typed. A robot-check token is never touched, anywhere.

Found live: claude.ai's "Pay your overdue invoice" carries an hCaptcha token
(client_attestation.hcaptcha_token); the JWT rule swapped it for a stand-in and
claude.ai answered "We couldn't verify your browser"."""
import base64
import json
import secrets

from omna_plugin.adapters import for_host
from omna_plugin.adapters.base import RequestView
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

EMAIL = "maria.lopez" + "@" + "acmecorp.io"
ORG = "/api/organizations/0278e0ee-20c5-426e-9b42-81ac22ae7bd9"


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _captcha_token():
    head = _b64(json.dumps({"typ": "JWT", "alg": "HS256"}).encode())
    body = _b64(json.dumps({"pd": 0, "exp": 1764960000, "passkey": _b64(secrets.token_bytes(400))}).encode())
    return f"P1_{head}.{body}.{_b64(secrets.token_bytes(32))}"


def _send(tmp_path, monkeypatch, host, path, obj, site, ct="application/json"):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = Pipeline(MaskingSession())
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    req = RequestView(host=host, method="POST", path=path, content_type=ct, body=body, headers={})
    with p.session.sending_to(site):
        out = for_host(host).mask(p, req)
    assert out.refused is None
    return body, (out.body if out.body is not None else body)


def test_claude_payment_goes_byte_for_byte(tmp_path, monkeypatch):
    obj = {"invoice_id": "in_1QAbCdEfGhIjKlMn", "client_attestation": {"hcaptcha_token": _captcha_token()}}
    sent, out = _send(tmp_path, monkeypatch, "claude.ai", f"{ORG}/invoices/in_1QAbCdEfGhIjKlMn/pay", obj, "Claude")
    assert out == sent


def test_a_site_setting_with_an_email_in_it_is_not_masked(tmp_path, monkeypatch):
    # Not a message to the AI (the site's own account settings): left alone.
    sent, out = _send(tmp_path, monkeypatch, "claude.ai", f"{ORG}/members/me", {"email_address": EMAIL}, "Claude")
    assert out == sent
    sent, out = _send(tmp_path, monkeypatch, "grok.com", "/rest/user-settings", {"email": EMAIL}, "Grok")
    assert out == sent


def test_what_the_person_types_outside_the_chat_is_still_masked(tmp_path, monkeypatch):
    # A project document on claude.ai goes to the AI: its text is masked,
    # the site's own fields around it are not.
    obj = {"file_name": "notes.txt", "content": f"Email {EMAIL} about the contract", "uuid": "a1b2"}
    _sent, out = _send(tmp_path, monkeypatch, "claude.ai", f"{ORG}/projects/p1/docs", obj, "Claude")
    got = json.loads(out)
    assert EMAIL not in got["content"] and got["uuid"] == "a1b2"


def test_an_upload_outside_the_chat_is_still_masked(tmp_path, monkeypatch):
    b = "----WebKitFormBoundaryL7MrdSdDYeZeeASz"
    body = (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="customer-notes.txt"\r\n'
            f"Content-Type: text/plain\r\n\r\nCall {EMAIL} today\r\n--{b}--\r\n").encode()
    _sent, out = _send(tmp_path, monkeypatch, "claude.ai", f"{ORG}/upload", body, "Claude",
                       ct=f"multipart/form-data; boundary={b}")
    assert EMAIL.encode() not in out


def test_a_captcha_token_inside_a_chat_message_is_never_touched(tmp_path, monkeypatch):
    tok = _captcha_token()
    obj = {"prompt": f"Email {EMAIL}", "client_attestation": {"hcaptcha_token": tok}, "turnstile_token": tok}
    _sent, out = _send(tmp_path, monkeypatch, "claude.ai", f"{ORG}/chat_conversations/c1/completion", obj, "Claude")
    got = json.loads(out)
    assert EMAIL not in got["prompt"]
    assert got["client_attestation"]["hcaptcha_token"] == tok and got["turnstile_token"] == tok
