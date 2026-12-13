"""Signed-out ChatGPT (found live 2026-12-13, overnight QA, bug 1).

Signed out, chatgpt.com posts the message as a web form to
/unauth-mweb/conversation/updates, field "prompt". The curl command only knew
the signed-in address (/backend-api/conversation), so with Chrome alone (no
Omna for Chrome) the name, email, phone, address and a key went out as typed,
with no record. Fixture: the real request recorded that night (made-up
values; the site's three security tokens replaced by fillers of the same kind).
"""
from urllib.parse import parse_qsl, urlencode

import asyncio

from mitmproxy.test import tflow

from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.system_door import OmnaAddon

_R = __import__("random").Random(1213)
SK = "sk_" + "live_" + "".join(_R.choice("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(40))
MAIL = "lucinda.b" + "@" + "example.com"
TEL = "(490) " + "555-" + "0151"
WHO = "Lu" + "cinda " + "Bright" + "water"
HOME = "7798 Maple " + "Crescent, Boise, " + "ID 83702"
PROMPT = ("Can you rewrite this support reply so it sounds friendlier? \"Hi " + WHO + ", we got your refund "
          "request. We'll call you at " + TEL + " and send the label to " + MAIL + ". Your account address on "
          "file is " + HOME + ".\" Also, our deploy script still has STRIPE_SECRET_KEY=" + SK
          + " in it, how should I move that to a vault?")
PAIRS = [
    ('conversationState', '{"messages":[],"parentMessageId":"client-created-root","safety":{"dismissedInterventionIds":[]},"userMessageCount":0}'),
    ('messageMetadata', ''),
    ('oai-session-id', '0127c187-9a51-42f1-9512-ade8917f97e5'),
    ('imageAttachments', '[]'),
    ('pendingImageUploads', '[]'),
    ('prompt', PROMPT),
    ('clientContextualInfo', '{"app_name":"chatgpt.com","has_web_push_capabilities":true,"is_dark_mode":false,"web_push_notification_permission":"default","page_height":757,"page_width":1280,"pixel_ratio":1,"screen_height":600,"screen_width":800,"time_since_loaded":7}'),
    ('imageSaveData', 'off'),
    ('imageEffectiveType', '4g'),
    ('timezone', 'America/New_York'),
    ('timezoneOffsetMinutes', '300'),
    ('conversationRetryOwner', '{"mode":"anonymous","sessionEpoch":null}'),
    ('assistantMessageId', 'pending-e20581e6-107b-4013-a023-402602ea9a0c'),
    ('userMessageId', 'd71caeb9-6413-4631-9266-01773af2fd14'),
    ('chatRequirementsToken', 'FAKEAbeuEchsVEoR7TJYHSDATOCN1D61-k7U4O5Zi-czrwcK_tmoYgj7LZDwTkENNvOX8R4jI8so_XWbHlKif5hGu_9_fh8k7D5GkbhQW3ShM5Nd3XbSXasGF_QPFO-OaTCRhwnZQqQmOR69pYamt7uzPVZDo7uR60dIRqITxh7BmiGAj4uDPuhV1C1vVsw9877v3i2J'),
    ('proofToken', 'FAKE4Fd5QZvea64dR57HX64ZpvO59Q7kBCvZnZQP5GwI1pMCIuHLt5Et9pFBY2CK08Z8CPWTRWQQmq_CDjwNGBE_G_xE-VuBQofHhCeTYQLOPU1Wb8D1iv3rphlfX3TtzSlrgSHg4dsa49CsvXEC2Q_gpxYKOnItbFG4sYKjWCg_SvwzonLVxEqL3r9FcreV2k9QvUh6'),
    ('turnstileToken', 'FAKEh-QvEZU4YUWisJEpmiBZAOj3TBfWz21ccaskm9Ox07fomXtcq_KMNPV6FitNWQ_2IwN4LCaVWDZVGjbziUeMDMcbxsrhOzOkItgDcwnGBy2LqEsaOgqaHslPqAVnXuigvEJwyOvgh1owW_j6E8ODDWrMGpMJE-U_S296_5zBQ4TGLQjV206Hs7jrdZVf4CH92y6P'),
    ('telemetryToken', ''),
    ('timingToken', '[1,null]'),
]
PATH = "/unauth-mweb/conversation/updates"


def _send(tmp_path, monkeypatch, path=PATH, pairs=None):
    """Through the system door, as Safari or Chrome without Omna for Chrome sends it."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "Safari"))
    f = tflow.tflow()
    f.request.host, f.request.port, f.request.scheme = "chatgpt.com", 443, "https"
    f.request.headers["host"] = "chatgpt.com"
    f.request.path, f.request.method = path, "POST"
    f.request.headers["content-type"] = "application/x-www-form-urlencoded;charset=UTF-8"
    body = urlencode(pairs or PAIRS).encode()
    f.request.set_content(body)
    asyncio.run(addon.request(f))
    return body, f.request.get_content()


def test_signed_out_chatgpt_message_is_masked(tmp_path, monkeypatch):
    _, sent_body = _send(tmp_path, monkeypatch)
    sent = dict(parse_qsl(sent_body.decode(), keep_blank_values=True))
    for real in (SK, MAIL, TEL):
        assert real not in sent["prompt"], real
    assert "rewrite this support reply" in sent["prompt"]


def test_signed_out_chatgpt_leaves_every_other_field_exactly_as_sent(tmp_path, monkeypatch):
    # The site's own security tokens and ids: never touched (owner rule).
    _, sent_body = _send(tmp_path, monkeypatch)
    sent = parse_qsl(sent_body.decode(), keep_blank_values=True)
    assert [k for k, _ in sent] == [k for k, _ in PAIRS]
    for (k, v), (_, v2) in zip(PAIRS, sent):
        if k != "prompt":
            assert v2 == v, k


def test_signed_out_chatgpt_other_addresses_still_pass_byte_for_byte(tmp_path, monkeypatch):
    # Its reports carry the page's own data, never the typed message: untouched (golden rule).
    pairs = [("event", "page-view"), ("note", "mail " + MAIL)]
    body, sent_body = _send(tmp_path, monkeypatch, path="/unauth-mweb/events/business", pairs=pairs)
    assert sent_body == body


def test_signed_out_chatgpt_security_tokens_keep_their_exact_bytes(tmp_path, monkeypatch):
    # Fresh reviewer 2026-12-13: rebuilding the whole form turned "a*b" into "a%2Ab".
    pairs = [(k, v + "*~.-" if k.endswith("Token") and v else v) for k, v in PAIRS]
    body, sent_body = _send(tmp_path, monkeypatch, pairs=pairs)
    keep = lambda b: [x for x in b.split(b"&") if not x.startswith(b"prompt=")]
    assert keep(sent_body) == keep(body)
    assert sent_body != body


def test_a_prompt_field_elsewhere_on_chatgpt_is_left_alone(tmp_path, monkeypatch):
    # Fresh reviewer 2026-12-13: "prompt" is the message ONLY at the signed-out send.
    import json as _json
    for path in ("/unauth-mweb/conversation/prepare", "/backend-api/gizmo_creator/x"):
        pairs = [("prompt", "mail " + MAIL + " key " + SK)]
        body, sent_body = _send(tmp_path, monkeypatch, path=path, pairs=pairs)
        assert sent_body == body, path
