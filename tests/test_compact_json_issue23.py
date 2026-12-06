"""Issue 23: AI Studio refused (403) every message the curl command had changed —
Omna rewrote Google's compact JSON with spaces. A changed body keeps the
form the site wrote it in. Live check: omna-workspace record-send.mjs daily aistudio."""

import json

from omna_plugin.adapters import for_host
from omna_plugin.adapters.base import RequestView
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

HOST = "alkalimakersuite-pa.clients6.google.com"
PATH = "/$rpc/google.internal.alkali.applications.makersuite.v1.MakerSuiteService/GenerateContent"
AT = chr(64)
EMAIL = "zq.marker" + AT + "example.com"


def body() -> bytes:
    # The recorded shape (2026-12-05), shortened: a list, no field names, compact.
    obj = ["models/gemini-4-hydrogen", [[[[None, f"Test only, made-up data: write to {EMAIL}. Reply OK."]], "user"]],
           [[None, None, 7, 5], [None, None, 8, 5]], [None, None, None, 32768, 1, 0.95, 64], "!" + "a" * 200]
    return json.dumps(obj, separators=(",", ":")).encode()


def test_a_changed_ai_studio_message_stays_compact(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    p = Pipeline(MaskingSession())
    b = body()
    with p.session.sending_to("AI Studio"):
        out = for_host(HOST).mask(p, RequestView(host=HOST, method="POST", path=PATH,
                                                    content_type="application/json+protobuf", body=b, headers={}))
    new = out.body
    assert new and EMAIL.encode() not in new
    assert new.count(b", ") == b.count(b", "), new[:120]      # no spaces added between items
    # everything but the email is byte for byte the same
    before, after = b.split(EMAIL.encode())
    assert new.startswith(before) and new.endswith(after)
