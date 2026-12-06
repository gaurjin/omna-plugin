"""Golden rule on every website (issue 20, owner 2026-12-05): per site, two checks.

1. The chat message is masked — FAILS if what the person typed leaves as is.
2. A request that is not a chat message (a setting, the site's own report)
   goes out byte for byte — FAILS if Omna edits the site's own data.

Each site's message address and the fields that hold the person's words were
recorded live in the hidden test Chrome (extension/test-browser/record-send.mjs,
made-up message, no Omna in the way) and are written in sites.py."""
import json

import pytest

from omna_plugin import sites
from omna_plugin.adapters import for_host
from omna_plugin.adapters.base import RequestView
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from tests.test_gemini_website import CHANNEL, FORM, SESSION_PATH, form, start, values

EMAIL = "maria.lopez" + "@" + "acmecorp.io"
JSON = "application/json"


def compact(o):
    """Bodies as the sites send them: no spaces (a re-written body would differ)."""
    return json.dumps(o, separators=(",", ":")).encode()


def _send(tmp_path, monkeypatch, host, path, body, ct=JSON):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = Pipeline(MaskingSession())
    req = RequestView(host=host, method="POST", path=path, content_type=ct, body=body, headers={})
    with p.session.sending_to(sites.site_of(host)):
        out = for_host(host).mask(p, req)
    assert out.refused is None, out.refused
    return out.body if out.body is not None else body


def _perplexity_ask(e):
    # Recorded 2026-12-05: POST www.perplexity.ai/rest/sse/perplexity_ask.
    return json.dumps({"params": {"language": "en-US", "timezone": "America/New_York", "mode": "copilot",
                                  "frontend_uuid": "b002a85f-6292-4c0e-9bac-1f2d3e4c5b6a",
                                  "dsl_query": f"write to {e}"},
                       "query_str": f"write to {e}"}).encode()


def _gemini_message(e):
    return form(start(f"write to {e}"))


AISTUDIO = "alkalimakersuite-pa.clients6.google.com"
MAKERSUITE = "/$rpc/google.internal.alkali.applications.makersuite.v1.MakerSuiteService/"
JSPB = "application/json+protobuf"


def _aistudio(e):
    # Recorded 2026-12-05: lists without field names; the message 5 levels in.
    return json.dumps(["models/gemini-3-pro", [[[[None, f"write to {e}"]], "user"]], None, [None, None, None, 65536]]).encode()


def _deepseek(e):
    return json.dumps({"chat_session_id": "9b1c2d3e-0000-4a5b-8c9d-1e2f3a4b5c6d", "parent_message_id": None,
                       "prompt": f"write to {e}", "ref_file_ids": [], "thinking_enabled": False}).encode()


def _poe(e):
    return json.dumps({"queryName": "sendMessageMutation", "variables": {
        "chatId": None, "bot": "Assistant", "query": f"write to {e}", "fullChatInput": f"write to {e}",
        "source": {"sourceType": "chat_input"}, "clientNonce": "pX9kQ2mW7sLc4hTz"}}).encode()


def _copilot_title(e):
    # Recorded 2026-12-05: POST copilot.com/chat saves the chat, its title cut from the message.
    return json.dumps({"action": "ConversationResponseComplete", "isNewChat": True,
                       "conversationTitle": f"write to {e}", "turnState": "Completed"}).encode()


# (site, host, path, content type, body with the email in the person's words)
CHAT = [
    ("Perplexity", "www.perplexity.ai", "/rest/sse/perplexity_ask", JSON, _perplexity_ask),
    ("Gemini", CHANNEL, SESSION_PATH, FORM, _gemini_message),
    ("AI Studio", AISTUDIO, MAKERSUITE + "GenerateContent", JSPB, _aistudio),
    ("AI Studio", AISTUDIO, MAKERSUITE + "CreatePrompt", JSPB, _aistudio),
    ("DeepSeek", "chat.deepseek.com", "/api/v0/chat/completion", JSON, _deepseek),
    ("Poe", "poe.com", "/api/gql_POST", JSON, _poe),
    ("Copilot", "copilot.com", "/chat", JSON, _copilot_title),
    ("Le Chat", "chat.mistral.ai", "/api/chat", JSON,
     lambda e: json.dumps({"content": [{"type": "text", "text": f"write to {e}"}], "mode": "create",
                           "modelConfig": {"model_alias": "mistral-medium"}, "files": []}).encode()),
    ("Meta AI", "www.meta.ai", "/api/graphql", JSON,
     lambda e: json.dumps({"doc_id": "9a1b", "variables": {"message": {"sensitive_string_value": f"write to {e}"}}}).encode()),
]

# (site, host, path, content type, body) — the site's own data, an email in a
# field that is NOT the person's message: must go byte for byte.
NOT_CHAT = [
    ("Perplexity", "www.perplexity.ai", "/rest/user/save-settings", JSON,
     compact({"email": EMAIL, "frontend_uuid": "b002a85f-6292-4c0e-9bac-1f2d3e4c5b6a"})),
    ("Gemini", "gemini.google.com", "/_/BardChatUi/jsonsettings", JSON,
     compact({"hl": "en", "client": "bard-web", "session": "8_hQvyAYH"})),
    ("AI Studio", AISTUDIO, MAKERSUITE + "ListPrompts", JSPB, compact([["prompts/1aBcDeFgHiJkLmNoP"], 50, None, "models/gemini-3-pro"])),
    ("DeepSeek", "chat.deepseek.com", "/api/v0/users/update_settings", JSON,
     compact({"email": EMAIL, "theme": "dark"})),
    # Poe sends EVERY call to /api/gql_POST: a settings call there is not the message.
    ("Poe", "poe.com", "/api/gql_POST", JSON,
     compact({"queryName": "settingsPageQuery", "variables": {"email": EMAIL}})),
    ("Copilot", "copilot.com", "/c/api/user/settings", JSON, compact({"email": EMAIL})),
    # Muse: the message never goes to muse.ai (encrypted by the page, sent to
    # hatch.metaaivm.com) — everything on muse.ai is the site's own.
    ("Le Chat", "chat.mistral.ai", "/api/trpc/user.trackExperimentExposure", JSON,
     compact({"0": {"json": {"email": EMAIL, "experiment": "agentic-harness"}}})),
    ("Meta AI", "www.meta.ai", "/api/graphql", JSON,
     compact({"doc_id": "77c2", "variables": {"account_email": EMAIL}})),
    ("Meta AI", "www.meta.ai", "/api/graphql", "application/x-www-form-urlencoded",
     ("fb_dtsg=NAcN1x2Y3z4%3A12%3A1796531000&doc_id=77c2&variables="
      + compact({"account_email": EMAIL}).decode().replace('"', "%22").replace("@", "%40")).encode()),
    ("Muse", "muse.ai", "/api/auth/check", JSON, compact({"email": EMAIL, "machineId": "m-81f2"})),
]


@pytest.mark.parametrize("site,host,path,ct,make", CHAT, ids=[c[0] for c in CHAT])
def test_the_chat_message_is_masked(tmp_path, monkeypatch, site, host, path, ct, make):
    assert sites.site_of(host) == site
    out = _send(tmp_path, monkeypatch, host, path, make(EMAIL), ct)
    seen = out + b"".join(values(out)) if ct == FORM else out
    assert EMAIL.encode() not in seen and EMAIL.replace("@", "%40").encode() not in seen


@pytest.mark.parametrize("site,host,path,ct,body", NOT_CHAT, ids=[c[0] for c in NOT_CHAT])
def test_a_request_that_is_not_a_chat_message_goes_byte_for_byte(tmp_path, monkeypatch, site, host, path, ct, body):
    assert sites.site_of(host) == site
    assert _send(tmp_path, monkeypatch, host, path, body, ct) == body


def test_perplexity_copies_the_message_into_its_analytics_only_that_copy_is_masked(tmp_path, monkeypatch):
    # Recorded 2026-12-05: /rest/event/analytics carries event_data.queryStr =
    # the message. The person's words are masked there too; the site's own
    # fields beside them are not.
    body = json.dumps({"client_event_id": "a26cecb0-6dc7-4913-ac4f-0288e509b004", "event_name": "submit query",
                       "event_data": {"queryStr": f"write to {EMAIL}", "account_email": EMAIL}}).encode()
    got = json.loads(_send(tmp_path, monkeypatch, "www.perplexity.ai", "/rest/event/analytics", body))
    assert EMAIL not in got["event_data"]["queryStr"]
    assert got["event_data"]["account_email"] == EMAIL and got["event_name"] == "submit query"


def test_copilot_message_websocket_masks_only_the_persons_text(tmp_path, monkeypatch):
    # Recorded 2026-12-05: SignalR frames to substrate.office.com/m365Copilot/Chathub/,
    # each JSON record ended by \x1e; the message in arguments[].message.text.
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = Pipeline(MaskingSession())
    sid = "3a7b892e-db6e-b3a5-a58a-cc410d335105"
    rec = {"arguments": [{"source": "officeweb", "clientCorrelationId": sid, "clientInfo": {"clientSessionId": sid},
                          "message": {"author": "user", "text": f"write to {EMAIL}", "locale": "en-us",
                                      "entityAnnotationTypes": ["People", "Email"]}}],
           "invocationId": "0", "target": "chat", "type": 4}
    frame = json.dumps(rec) + "\x1e"
    with p.session.sending_to("Copilot"):
        out, _ = p.mask_ws_message(frame, "tokens")
    assert out.endswith("\x1e")
    got = json.loads(out[:-1])
    assert EMAIL not in got["arguments"][0]["message"]["text"]
    assert got["arguments"][0]["clientInfo"]["clientSessionId"] == sid


def test_ai_studio_text_at_another_address_gets_fast_masking_never_smart(tmp_path, monkeypatch):
    # Fresh review 2026-12-06: AI Studio's next message is saved through a call
    # that was not recorded (UpdatePrompt). Its lists have no field names, so
    # Omna cannot tell the person's words from the site's: the owner's
    # tiebreaker — fast masking (the email goes), never smart (a name stays).
    from omna_plugin import smart
    from omna_plugin.engine import MaskingSession as S
    calls = []
    real = S.mask_text

    def spy(self, text, *a, **k):
        if "Cosima" in text:
            calls.append(smart._rules_only.get())
        return real(self, text, *a, **k)
    monkeypatch.setattr(S, "mask_text", spy)
    body = compact([["prompts/abc", None, [[[[None, f"Ask Cosima Varghese, mail {EMAIL}"]], "user"]]]])
    out = _send(tmp_path, monkeypatch, AISTUDIO, MAKERSUITE + "UpdatePrompt", body, JSPB)
    assert EMAIL.encode() not in out and b"Cosima Varghese" in out
    assert calls and all(calls), "AI Studio text outside its message address must get fast masking only (tiebreaker)"


def test_gemini_json_at_another_address_gets_fast_masking(tmp_path, monkeypatch):
    out = _send(tmp_path, monkeypatch, CHANNEL, "/v1/saveDraft", compact({"draft": f"mail {EMAIL}"}))
    assert EMAIL.encode() not in out


def test_the_recorded_message_addresses_are_the_ones_tested():
    assert sites.sends(AISTUDIO, MAKERSUITE + "GenerateContent")
    assert sites.sends("substrate.office.com", "/m365Copilot/Chathub/00000000-0000-0000-5332-0600dc3542e7@84df")
    assert sites.sends("www.perplexity.ai", "/rest/sse/perplexity_ask")
    assert not sites.sends("substrate.office.com", "/search/api/v1/suggestions")   # Outlook search too
    assert sites.sends("chat.deepseek.com", "/api/v0/chat/completion")
    assert not sites.sends("poe.com", "/api/gql_POST")      # shared by every call: fields only


@pytest.mark.parametrize("site", sorted({c[0] for c in CHAT + NOT_CHAT}))
def test_every_tested_site_is_recorded(site):
    assert sites.recorded(site), f"{site}: record its message address or person's fields in sites.py"



def test_a_body_naming_a_field_twice_is_never_sent_as_its_bytes(tmp_path, monkeypatch):
    # 2nd fresh review: the reader keeps the last copy only; the first held an email.
    body = ('{"queryName":"x","variables":{"query":"mail ' + EMAIL + '","query":"hi"}}').encode()
    out = _send(tmp_path, monkeypatch, "poe.com", "/api/gql_POST", body)
    assert EMAIL.encode() not in out
