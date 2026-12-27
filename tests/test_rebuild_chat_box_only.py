"""Rebuild 2026-12-07 (owner decisions 1, 8): open ONLY the chat box.

The two breaks that started the rebuild, replayed in the shape the sites send:

- Lovable sign-in ("suspicious activity"): Omna masked the email in
  api.lovable.dev /auth/check-auth-provider (400) and /auth/castle-event (403).
- ChatGPT picture send (422, 3 of 3): one PERSON masked in ChatGPT's own
  fields of /backend-api/f/conversation. The exact word was not logged; the
  old code checked every ChatGPT field with fast masking and re-hid every value
  Omna already knew, so ANY known value sitting in a label (the picture's file
  name, the time zone, the model) was changed. Replayed here by making every
  label a known value first.

Each check FAILS on the 1.8 code and PASSES on the rebuild.
"""
import json

from omna_plugin import sites
from omna_plugin.adapters import for_host
from omna_plugin.adapters.base import RequestView
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

EMAIL = "rhea.castellano" + "@" + "brightmoor.io"
TYPED = "what does this screen say?"


def _send(tmp_path, monkeypatch, host, path, raw, session=None):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = Pipeline(session or MaskingSession())
    req = RequestView(host=host, method="POST", path=path, content_type="application/json", body=raw, headers={})
    with p.session.sending_to(sites.site_of(host)):
        out = for_host(host).mask(p, req)
    assert out.refused is None
    return out.body if out.body is not None else raw, out


def _compact(o) -> bytes:
    return json.dumps(o, separators=(",", ":")).encode()


# ---------------------------------------------------------------- Lovable sign-in

LOVABLE = [
    ("/auth/check-auth-provider", {"email": EMAIL}),
    ("/auth/castle-event", {"email": EMAIL, "event": "$login",
                            "castle_request_token": "eyJ0eXAiOiJjYXN0bGUifQ.c2lnbmVkLXRva2Vu.Zm9vYmFy"}),
]


def test_lovable_sign_in_requests_pass_untouched(tmp_path, monkeypatch):
    for path, obj in LOVABLE:
        raw = _compact(obj)
        sent, out = _send(tmp_path, monkeypatch, "api.lovable.dev", path, raw)
        assert sent == raw, f"{path}: Lovable's sign-in was changed"
        assert out.passthrough and not out.stats.counts


# ---------------------------------------------------------------- ChatGPT picture send

def _chatgpt_picture(typed: str, name: str = "Screenshot 2026-12-07 at 8.52.13 PM.png") -> dict:
    """The ChatGPT website's send with one attached picture (shape of 2026-12)."""
    fid = "file_000000007ce882129daa0ef12c58bf84"
    return {
        "action": "next",
        "messages": [{
            "id": "a1b2c3d4-0000-4000-8000-000000000001", "author": {"role": "user"}, "create_time": 1765158643.1,
            "content": {"content_type": "multimodal_text", "parts": [
                {"content_type": "image_asset_pointer", "asset_pointer": "sediment://" + fid,
                 "size_bytes": 56212, "width": 1206, "height": 874},
                typed]},
            "metadata": {"attachments": [{"id": fid, "size": 56212, "name": name, "mime_type": "image/png",
                                          "width": 1206, "height": 874, "source": "local"}],
                         "selected_github_repos": [], "dictation": False}}],
        "conversation_id": "6938e1a2-0000-8000-9000-0000000000aa", "parent_message_id": "client-created-root",
        "model": "auto", "timezone_offset_min": 300, "timezone": "America/New_York",
        "conversation_mode": {"kind": "primary_assistant"}, "supports_buffering": True,
        "client_contextual_info": {"is_dark_mode": False, "page_height": 900, "page_width": 1440,
                                   "app_name": "chatgpt.com"},
    }


def _leaves(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _leaves(v, f"{path}.{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _leaves(v, f"{path}[{i}]")
    else:
        yield path, o


TYPED_AT = ".messages[0].content.parts[1]"


def test_chatgpt_picture_send_changes_nothing_but_the_typed_text(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    obj = _chatgpt_picture(f"{TYPED} mail {EMAIL}", name="Rhea Castellano passport.png")
    session = MaskingSession()
    # Every label of ChatGPT's own becomes a value Omna already knows (the
    # old list held 2,224 of them): none of them may be touched.
    for path, v in _leaves(obj):
        if path != TYPED_AT and isinstance(v, str) and len(v) >= 3:
            session.mask_always(v)
    session.mask_text(f"Rhea Castellano wrote {EMAIL}")   # her name is a known value too
    raw = _compact(obj)
    sent, _ = _send(tmp_path, monkeypatch, "chatgpt.com", "/backend-api/f/conversation", raw, session)
    got = json.loads(sent)
    changed = [p for (p, a), (_, b) in zip(_leaves(obj), _leaves(got)) if a != b]
    assert changed == [TYPED_AT], f"ChatGPT's own fields were changed: {changed}"


def test_an_email_typed_in_chatgpt_is_still_hidden(tmp_path, monkeypatch):
    raw = _compact(_chatgpt_picture(f"{TYPED} mail {EMAIL}"))
    sent, out = _send(tmp_path, monkeypatch, "chatgpt.com", "/backend-api/f/conversation", raw)
    typed = json.loads(sent)["messages"][0]["content"]["parts"][1]
    assert EMAIL not in typed and "[EMAIL_" in typed
    assert out.stats.counts.get("EMAIL") == 1


def test_a_request_that_is_not_the_chat_send_goes_byte_for_byte(tmp_path, monkeypatch):
    # Decision 8: any other request of an AI site, even with an email in it.
    for host, path in [("chatgpt.com", "/backend-api/settings/user"), ("claude.ai", "/api/account/profile"),
                       ("lovable.dev", "/api/projects/p1/rename"), ("gemini.google.com", "/_/BardChatUi/jserror")]:
        raw = _compact({"display_name": "Rhea Castellano", "contact": EMAIL})
        sent, out = _send(tmp_path, monkeypatch, host, path, raw)
        assert sent == raw, f"{host}{path} was changed"


# ---------------------------------------------------------------- records (decision 15)

def test_records_only_for_the_chat_send_never_for_background_traffic(tmp_path, monkeypatch):
    import asyncio

    from mitmproxy.test import tflow

    from omna_plugin import receipts
    from omna_plugin.policy import Policy
    from omna_plugin.system_door import OmnaAddon
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "Google Chrome"))

    def send(host, path, obj):
        f = tflow.tflow()
        f.request.host, f.request.port, f.request.scheme = host, 443, "https"
        f.request.headers["host"] = host
        f.request.path, f.request.method = path, "POST"
        f.request.headers["content-type"] = "application/json"
        f.request.set_content(_compact(obj))
        asyncio.run(addon.request(f))
        f.response = __import__("mitmproxy").http.Response.make(200, b"{}", {"content-type": "application/json"})
        addon.responseheaders(f)
        addon.response(f)
        return f

    for path, obj in LOVABLE:
        send("api.lovable.dev", path, obj)
    send("chatgpt.com", "/backend-api/settings/user", {"contact": EMAIL})
    assert receipts.tail(0) == [], "background traffic was recorded"
    send("chatgpt.com", "/backend-api/f/conversation", _chatgpt_picture(f"mail {EMAIL}"))
    recs = receipts.tail(0)
    assert len(recs) == 1 and recs[0]["route"].startswith("/backend-api/f/conversation")
    send("chatgpt.com", "/backend-api/f/steer_turn", _chatgpt_picture("about coral reefs"))      # sent while it still answers
    assert [r["route"] for r in receipts.tail(0)][1:] == ["/backend-api/f/steer_turn"]


# ---------------------------------------------------------------- decision 20's exception, any bytes

def test_an_unreadable_message_with_a_secret_in_plain_letters_is_refused(tmp_path, monkeypatch):
    """Fresh review 2026-12-08: a packed / not-UTF-8 body, or a form body that
    writes the key %-encoded, is still checked for a secret before it is let go."""
    from omna_plugin.adapters.generic import _let_go
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = Pipeline(MaskingSession())
    key = "AKIA" + "Q7WZLMNOPS3XTUV2"
    for body in (b"\x0a\xff\xfe\x12" + f"aws_access_key_id={key} region".encode() + b"\xff",
                 f"f.req=%5B%22aws_access_key_id%3D{key}%22%5D".encode()):
        req = RequestView(host="claude.ai", method="POST", path="/x", content_type="application/proto", body=body, headers={})
        assert _let_go(p, req).refused == "secret-not-hidden", body[:20]
    plain = RequestView(host="claude.ai", method="POST", path="/x", content_type="application/proto",
                        body=b"\x0a\xff\xfe hello there", headers={})
    assert _let_go(p, plain).refused is None
