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


# Fresh review 2026-12-05: these sites send the chat message to an address
# without "chat" in it. Their message must stay masked (a leak here is the
# product failing). Each must FAIL if the message goes out as it is.
import pytest  # noqa: E402

CHAT_SENDS = [
    ("www.perplexity.ai", "/rest/sse/perplexity_ask", "Perplexity", "application/json",
     lambda e: json.dumps({"query_str": f"email {e}", "params": {"version": "2.18"}}).encode()),
    ("www.meta.ai", "/api/graphql", "Meta AI", "application/json",
     lambda e: json.dumps({"variables": {"message": {"sensitive_string_value": f"email {e}"}}}).encode()),
    ("www.meta.ai", "/api/graphql", "Meta AI", "application/x-www-form-urlencoded",
     lambda e: ("variables=" + json.dumps({"message": {"sensitive_string_value": f"email {e}"}})).encode()),
    ("poe.com", "/api/gql_POST", None, "application/json",
     lambda e: json.dumps({"queryName": "sendMessageMutation", "variables": {"query": f"email {e}"}}).encode()),
]


@pytest.mark.parametrize("host,path,site,ct,make", CHAT_SENDS, ids=[c[0] + c[1] + ":" + c[3].split("/")[1] for c in CHAT_SENDS])
def test_a_chat_message_at_any_address_is_still_masked(tmp_path, monkeypatch, host, path, site, ct, make):
    body = make(EMAIL)
    _sent, out = _send(tmp_path, monkeypatch, host, path, body, site, ct=ct)
    assert EMAIL.encode() not in out and EMAIL.replace("@", "%40").encode() not in out


def test_project_document_sent_as_plain_text_is_still_masked(tmp_path, monkeypatch):
    obj = {"file_name": "notes.txt", "content": f"Email {EMAIL} about the contract"}
    _sent, out = _send(tmp_path, monkeypatch, "claude.ai", f"{ORG}/projects/p1/docs",
                       json.dumps(obj).encode(), "Claude", ct="text/plain;charset=UTF-8")
    assert EMAIL.encode() not in out


def test_a_captcha_token_in_a_web_form_is_never_touched(tmp_path, monkeypatch):
    # Re-review 2026-12-05: the JSON skip did not cover a classic form post.
    from urllib.parse import parse_qs, urlencode
    tok = _captcha_token()
    body = urlencode({"email": EMAIL, "h-captcha-response": tok, "g-recaptcha-response": tok}).encode()
    _sent, out = _send(tmp_path, monkeypatch, "www.perplexity.ai", "/api/login", body, "Perplexity",
                       ct="application/x-www-form-urlencoded")
    got = parse_qs(out.decode())
    assert got["h-captcha-response"] == [tok] and got["g-recaptcha-response"] == [tok]


def test_claude_ai_file_ids_are_never_masked(tmp_path, monkeypatch):
    # Found live 2026-12-14: with a picture attached, the smart model read the
    # picture's id in "files" as a secret, swapped it, and claude.ai refused the
    # message ("files.0: Input should be a valid UUID"). Stand in for that catch:
    # a masker that hides every UUID it is given.
    import re
    import uuid
    from omna_plugin.engine import MaskingSession as MS
    real = MS.mask_text
    uuid_re = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

    def hides_uuids(self, text, *a, **k):
        r = real(self, text, *a, **k)
        r.masked = uuid_re.sub("[GENERIC_SECRET_1]", r.masked)
        return r
    monkeypatch.setattr(MS, "mask_text", hides_uuids)
    files = [str(uuid.uuid4()), str(uuid.uuid4())]
    obj = {"prompt": f"Email {EMAIL}", "files": files,
           "attachments": [{"file_name": "notes.txt", "extracted_content": f"Call {EMAIL}",
                            "origin": "user_upload", "file_uuid": str(uuid.uuid4())}]}
    _sent, out = _send(tmp_path, monkeypatch, "claude.ai", f"{ORG}/chat_conversations/c1/completion", obj, "Claude")
    got = json.loads(out)
    assert got["files"] == files
    assert EMAIL not in got["prompt"] and EMAIL not in got["attachments"][0]["extracted_content"]


def test_an_upload_forms_own_fields_get_fast_masking_only(monkeypatch):
    # Found live 2026-12-14: claude.ai's upload form is the file plus
    # client_upload_id (a fresh random id) and reuse_first_upload ("true"). The
    # smart model read the id as a secret, so every clean file raised "Fields
    # masked". Stand in for that catch: a smart check that hides every UUID.
    import re
    import uuid
    from omna_plugin import smart
    from omna_plugin.engine import MaskingSession as MS
    from omna_plugin.pipeline import Pipeline
    real = MS.mask_text
    uuid_re = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

    def smart_hides_uuids(self, text, *a, **k):
        r = real(self, text, *a, **k)
        if not smart._rules_only.get() and uuid_re.search(r.masked):
            r.masked = uuid_re.sub("[GENERIC_SECRET_1]", r.masked)
            r.counts = {**r.counts, "GENERIC_SECRET": 1}
        return r
    monkeypatch.setattr(MS, "mask_text", smart_hides_uuids)
    b, u = "----WebKitFormBoundaryHozCzTnq2APFRLmE", str(uuid.uuid4())
    body = (f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="notes.txt"\r\n'
            f'Content-Type: text/plain\r\n\r\nMeeting notes for the launch plan.\r\n'
            f'--{b}\r\nContent-Disposition: form-data; name="client_upload_id"\r\n\r\n{u}\r\n'
            f'--{b}\r\nContent-Disposition: form-data; name="reuse_first_upload"\r\n\r\ntrue\r\n--{b}--\r\n').encode()
    ms = MS()
    with ms.sending_to("Claude"):
        r = Pipeline(ms)._mask_multipart(body, f"multipart/form-data; boundary={b}", "tokens")
    assert r.body == body and not r.stats.counts
    assert r.stats.files == 1                      # the clean file still counts as checked


def test_words_typed_into_an_upload_form_still_get_smart_masking(monkeypatch):
    # A transcription form's "prompt" is typed by the person (finding 7): the
    # smart check must still see it after the 2026-12-14 upload-form fix.
    from omna_plugin import smart
    from omna_plugin.engine import MaskingSession as MS
    from omna_plugin.pipeline import Pipeline
    real, seen = MS.mask_text, []

    def spy(self, text, *a, **k):
        seen.append((text.strip(), smart._rules_only.get()))
        return real(self, text, *a, **k)
    monkeypatch.setattr(MS, "mask_text", spy)
    b = "----b"
    body = (f'--{b}\r\nContent-Disposition: form-data; name="prompt"\r\n\r\nMeeting with the launch team\r\n'
            f'--{b}\r\nContent-Disposition: form-data; name="model"\r\n\r\nwhisper-1\r\n--{b}--\r\n').encode()
    ms = MS()
    with ms.sending_to("Claude"):
        Pipeline(ms)._mask_multipart(body, f"multipart/form-data; boundary={b}", "tokens")
    assert ("Meeting with the launch team", False) in seen    # smart allowed
    assert ("whisper-1", True) in seen                       # the form's own field: fast only


@pytest.mark.parametrize("site,field,smart_on", [
    (None, 'name="description"', True),        # a developer API: the whole form is the agent's data
    (None, 'name="instructions"', True),
    ("Claude", 'name="Prompt"', True),         # capitals do not matter
    ("Claude", "name=message", True),          # nor quote marks
    ("Claude", 'name="client_upload_id"', False),
])
def test_which_upload_form_fields_keep_smart_masking(monkeypatch, site, field, smart_on):
    # Fresh reviewer 2026-12-14: only the general list kept smart, on every site and API.
    from omna_plugin import smart
    from omna_plugin.engine import MaskingSession as MS
    real, seen = MS.mask_text, []

    def spy(self, text, *a, **k):
        seen.append((text.strip(), smart._rules_only.get()))
        return real(self, text, *a, **k)
    monkeypatch.setattr(MS, "mask_text", spy)
    b = "----b"
    body = f'--{b}\r\nContent-Disposition: form-data; {field}\r\n\r\nWrite to the launch team\r\n--{b}--\r\n'.encode()
    ms = MS()
    with ms.sending_to(site):
        Pipeline(ms)._mask_multipart(body, f"multipart/form-data; boundary={b}", "tokens")
    assert ("Write to the launch team", not smart_on) in seen
