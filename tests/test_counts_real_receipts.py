"""Row 33 (release review of 1.19): one real send = exactly 1 message in
`omna status`, `omna report` and the PDF; the sites' own background calls = 0.

Receipts here are written the way the doors really write them: real-length
claude.ai ids (a path longer than 80 characters), the Claude desktop app's
PerformAction, Copilot's and Meta AI's WebSocket receipt (written when the
socket closes), and Codex signed in with ChatGPT (the API door, chatgpt.com).
"""

from __future__ import annotations

import uuid

import pytest
from mitmproxy import http

from omna_plugin import cli, receipts, report
from omna_plugin.pipeline import MaskStats
from omna_plugin.style import TOKENS
from tests.test_system_door import _ws, a_prompt_flow, an_addon

ORG, CHAT = str(uuid.uuid4()), str(uuid.uuid4())
CHATS = f"/api/organizations/{ORG}/chat_conversations/{CHAT}"
MAIL = "jane.doe" + "@" + "example.com"
RPC = "/claudeai-rpc/anthropic.claude.v1.ConversationService"


def _door_send(addon, host, path, body=b'{"prompt": "hello there"}'):
    """What the Mac-wide door writes for one request it passed."""
    f = a_prompt_flow(body)
    f.request.host, f.request.path = host, path
    f.metadata.update(omna_nbytes=len(body), omna_checked=True)   # as request() leaves them
    addon._receipt(f, 200, True)
    return receipts.tail(1)[0]


def _ws_send(addon, host, path, text):
    f = a_prompt_flow()
    f.request.host, f.request.path = host, path
    f.response = http.Response.make(101, b"", {})
    _ws(f, True, text)
    return f


@pytest.fixture
def addon(tmp_path, monkeypatch):
    return an_addon(tmp_path, monkeypatch, "system", TOKENS)


def _messages() -> tuple[int, int]:
    """(omna status / menu bar, omna report and its PDF)."""
    return cli.today_counts()[0], report.build(1)["plain"]["messages_checked"]


@pytest.mark.parametrize("path", [f"{CHATS}/completion", f"{CHATS}/retry_completion",
                                  f"/api/organizations/{ORG}/projects/{CHAT}/docs"])
def test_a_claude_ai_send_with_real_ids_is_one_message(addon, path):
    rec = _door_send(addon, "claude.ai", path)
    assert len(rec["route"]) > 80
    assert _messages() == (1, 1)


def test_a_new_chat_first_message_and_its_title_are_one_message(addon):
    _door_send(addon, "claude.ai", f"{CHATS}/completion")
    _door_send(addon, "claude.ai", f"{CHATS}/title", b'{"message_content": "hello there"}')
    assert _messages() == (1, 1)


def test_the_claude_desktop_app_send_is_one_message(addon):
    _door_send(addon, "claude.ai", f"{RPC}/PerformAction", b"\x0a\x05hello")
    assert _messages() == (1, 1)


def test_background_calls_are_no_message(addon):
    for host, path in (("claude.ai", f"{RPC}/ReportViewing"), ("claude.ai", f"{RPC}/GetAtmItems"),
                       ("claude.ai", f"{RPC}/ListRecents"),
                       ("gemini.google.com", "/_/BardChatUi/data/batchexecute")):
        _door_send(addon, host, path, b'{"x": 1}')
    assert _messages() == (0, 0)


@pytest.mark.parametrize("host,path", [("substrate.office.com", "/m365Copilot/Chathub/abc"),
                                       ("gateway.meta.ai", "/ws/clippy")])
async def test_a_websocket_chat_send_is_one_message(addon, host, path):
    f = _ws_send(addon, host, path, '{"text": "mail ' + MAIL + '"}')
    await addon.websocket_message(f)
    if not (f.metadata.get("omna_stats") and f.metadata["omna_stats"].counts):
        f.metadata["omna_note"] = "websocket-binary-not-masked"   # Meta AI: a binary frame
    addon.websocket_end(f)
    assert receipts.tail(1)[0]["status"] == 101
    assert _messages() == (1, 1)


@pytest.mark.parametrize("route", ["/v1/responses", "/backend-api/codex/responses"])
def test_codex_signed_in_with_chatgpt_is_one_message(addon, route):
    addon.pipeline.receipt(door="api", route=route, host="chatgpt.com", status=200, stats=MaskStats(),
                           nbytes=900, ms=10, stream=True, app=None, note=None, session_id=None,
                           style=TOKENS, checked=True)
    assert _messages() == (1, 1)


def test_an_older_receipt_cut_at_80_characters_counts_as_before(addon):
    """Doors before 1.19 cut the route at 80 characters: the end that says
    "completion" is gone, so such a receipt counts as it did then (1), never 0."""
    addon.pipeline.receipt(door="system", route=f"{CHATS}/completion"[:80], host="claude.ai", status=200,
                           stats=MaskStats(), nbytes=900, ms=10, stream=True, app="Google Chrome", note=None,
                           session_id=None, style=TOKENS, checked=True)
    assert _messages() == (1, 1)
