"""Omna 1.20, bug 7: with both products installed, a Chrome window WITHOUT
Omna for Chrome (a private window, Guest, another profile) was masked by
nobody. The curl command stepped aside for the whole Chrome app as soon as the
extension checked in.

How the curl command now tells the two kinds of window apart: by the message,
not by the app. Each time Omna for Chrome lets a message or a file go, it tells
the curl command so (its signed record, POST /omna/record). The curl command
leaves a message alone only when that word is there for the site. A window
without the extension never sends that word, so its message is masked and
recorded like any other browser's.

Every value here is made up.
"""

import asyncio
import json
import time
from types import SimpleNamespace

import httpx
import pytest
from mitmproxy import http
from mitmproxy.test import tflow
from mitmproxy.websocket import WebSocketData, WebSocketMessage
from wsproto.frame_protocol import Opcode

from omna_plugin import cli, onemasker, receipts
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.proxy import create_app
from omna_plugin.system_door import OmnaAddon

from tests.ext_helpers import EXT

CHROME = "Google Chrome"
EMAIL = "keanu.halloran" + "@" + "driftwoodlabs.io"
OTHER_EMAIL = "mira.oyelaran" + "@" + "pinecrestmail.net"
STAND_IN = "[EMAIL_" "1]"
PERPLEXITY = "www.perplexity.ai"


@pytest.fixture(autouse=True)
def _a_short_wait(monkeypatch):
    # How long the curl command waits for the extension's word when it found
    # something to hide. Short here so the tests are quick.
    monkeypatch.setattr(onemasker, "VOUCH_WAIT_SECONDS", 0.3, raising=False)


def _door(tmp_path, monkeypatch, app=CHROME):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, app))


def _ask(text, host=PERPLEXITY):
    """Perplexity's chat send, as recorded 2026-12-05."""
    f = tflow.tflow()
    f.request.host, f.request.port, f.request.scheme = host, 443, "https"
    f.request.headers["host"] = host
    f.request.path, f.request.method = "/rest/sse/perplexity_ask", "POST"
    f.request.headers["content-type"] = "application/json"
    f.request.set_content(json.dumps({"params": {"language": "en-US", "dsl_query": text}, "query_str": text}).encode())
    return f


def _answer(addon, f, text="ok"):
    """The AI's reply comes back through the door; returns what the page gets."""
    f.response = http.Response.make(200, json.dumps({"answer": text}).encode(), {"content-type": "application/json"})
    addon.responseheaders(f)
    addon.response(f)
    return f.response.get_content().decode()


async def _extension_says(kind="sent", site=PERPLEXITY, auth=EXT, **more):
    """Omna for Chrome's own record, through the real endpoint, signed."""
    app = create_app(MaskingSession())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788") as c:
        return await c.post("/omna/record", auth=auth, json={"kind": kind, "site": site, "finds": [], **more})


def _door_records():
    return [r for r in receipts.tail(0) if r.get("door") == "system"]


def _hello(sni):
    client = SimpleNamespace(id="c1", peername=("127.0.0.1", 50001), proxy_mode=SimpleNamespace(), sni=sni)
    return SimpleNamespace(context=SimpleNamespace(client=client),
                           client_hello=SimpleNamespace(sni=sni), ignore_connection=False)


# ---------------------------------------------------------------- the bug

@pytest.mark.parametrize("sni", ["www.perplexity.ai", "claude.ai", "gemini.google.com", "grok.com"])
async def test_the_extensions_browser_is_opened_so_each_message_can_be_told_apart(tmp_path, monkeypatch, sni):
    onemasker.saw(CHROME)                                  # Omna for Chrome checked in from a normal window
    door = _door(tmp_path, monkeypatch)
    hello = _hello(sni)
    await door.tls_clienthello(hello)
    assert not hello.ignore_connection, (
        f"{sni}: the whole Chrome app is passed through unread, so a window without the extension is masked by nobody")


async def test_a_message_from_a_window_without_the_extension_is_masked_and_recorded(tmp_path, monkeypatch):
    """The real-user retest on 1.19: both products on, a private window on
    perplexity.ai, a fake email typed. The AI got it and no record was written."""
    onemasker.saw(CHROME)                                  # the extension is alive in a normal window
    door = _door(tmp_path, monkeypatch)
    f = _ask(f"write to {EMAIL}")                          # typed in a window that has no extension
    await door.request(f)
    sent = f.request.get_content().decode()
    assert EMAIL not in sent, "the fake email reached the AI unhidden"
    assert STAND_IN in sent
    _answer(door, f)
    recs = _door_records()
    assert len(recs) == 1, "no record was written"
    assert recs[0]["app"] == CHROME and recs[0]["masked"].get("EMAIL")   # the email, hidden, on the record
    assert cli.today_counts()[0] == 1                      # one message


async def test_a_clean_message_from_a_window_without_the_extension_is_recorded_and_not_held(tmp_path, monkeypatch):
    monkeypatch.setattr(onemasker, "VOUCH_WAIT_SECONDS", 5.0, raising=False)
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    f = _ask("what is the capital of Peru")
    t0 = time.monotonic()
    await door.request(f)
    assert time.monotonic() - t0 < 2.0, "a message with nothing to hide must not wait"
    _answer(door, f)
    assert len(_door_records()) == 1 and cli.today_counts()[0] == 1


async def test_what_a_site_sends_while_you_type_is_blocked_in_a_window_without_the_extension(tmp_path, monkeypatch):
    # Omna for Chrome blocks these inside the page, so from a window that has
    # it they never arrive here. One that arrives is from a window without it.
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    f = _ask("half typed")
    f.request.host = f.request.headers["host"] = "chatgpt.com"
    f.request.path = "/backend-api/f/conversation/prepare"
    await door.request(f)
    assert f.response is not None and f.response.status_code == 403


async def test_a_file_from_a_window_without_the_extension_is_masked(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    f = _upload(f"contact: {EMAIL}\n".encode())
    await door.request(f)
    assert EMAIL.encode() not in f.request.get_content()
    _answer(door, f)
    assert len(_door_records()) == 1


async def test_a_websocket_message_from_a_window_without_the_extension_is_masked(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    f = _copilot_socket()
    await door.request(f)                                  # the socket opens
    _frame(f, _copilot_message(f"write to {EMAIL}"))
    await door.websocket_message(f)
    assert EMAIL not in f.websocket.messages[-1].content.decode()


# ------------------------------------------- a normal window: once only

async def test_a_message_the_extension_checked_is_left_alone_one_record_one_message(tmp_path, monkeypatch):
    """A normal window. The person hid one email (Omna for Chrome wrote its
    stand-in) and chose "Send as-is" for another. The curl command must not
    mask anything again, must not write a second record, and the message
    count stays one."""
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    assert (await _extension_says("sent")).status_code == 200      # "I let a message go on perplexity.ai"
    f = _ask(f"write to {STAND_IN} and copy {OTHER_EMAIL}")
    before = f.request.get_content()
    await door.request(f)
    assert f.request.get_content() == before, "the curl command masked a message Omna for Chrome had already checked"
    _answer(door, f)
    assert _door_records() == [], "a second record was written for one message"
    assert [r.get("kind") for r in receipts.tail(0)] == ["sent"]   # only Omna for Chrome's own
    assert cli.today_counts()[0] == 1


async def test_the_extensions_word_may_arrive_just_after_the_message(tmp_path, monkeypatch):
    # The page's request can reach the curl command a moment before the
    # extension's word does: the curl command waits for it before it hides anything.
    monkeypatch.setattr(onemasker, "VOUCH_WAIT_SECONDS", 3.0, raising=False)
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    f = _ask(f"copy {OTHER_EMAIL}")                        # sent as-is by the person's choice
    before = f.request.get_content()
    going = asyncio.create_task(door.request(f))
    await asyncio.sleep(0.15)
    assert (await _extension_says("sent")).status_code == 200
    await asyncio.wait_for(going, 3)
    assert f.request.get_content() == before
    _answer(door, f)
    assert _door_records() == []


async def test_a_file_the_extension_handled_is_left_alone(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    assert (await _extension_says("not_read", not_read="pdf")).status_code == 200   # it handled a file here
    f = _upload(f"contact: {EMAIL}\n".encode())
    before = f.request.get_content()
    await door.request(f)
    assert f.request.get_content() == before
    _answer(door, f)
    assert _door_records() == []


async def test_a_websocket_message_the_extension_checked_is_left_alone(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    f = _copilot_socket()
    await door.request(f)
    assert (await _extension_says("sent", site="copilot.microsoft.com")).status_code == 200
    frame = _copilot_message(f"copy {OTHER_EMAIL}")
    _frame(f, frame)
    await door.websocket_message(f)
    assert f.websocket.messages[-1].content.decode() == frame
    door.websocket_end(f)
    assert _door_records() == []


async def test_a_clean_message_the_extension_checked_gets_no_second_record_even_when_its_word_is_slow(tmp_path, monkeypatch):
    # Nothing to hide, so the message goes on at once. The extension's word
    # comes two seconds later (its background page had to wake up); the reply
    # ends after that, and only then is it settled whose record it is.
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    f = _ask("what is the capital of Peru")
    await door.request(f)
    f.metadata["omna_arrived"] = f.metadata.get("omna_arrived", time.monotonic()) - 2.0   # it came in two seconds ago
    assert (await _extension_says("sent")).status_code == 200
    _answer(door, f)
    assert _door_records() == [] and cli.today_counts()[0] == 1


async def test_a_while_you_type_socket_opens_but_nothing_typed_goes_into_it(tmp_path, monkeypatch):
    """Perplexity's suggestions socket. In a window with the extension the page
    keeps it open and the extension stops what would go into it; in a window
    without the extension the curl command drops it. Either way the page's
    socket opens as before, and no half-typed text leaves."""
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    f = _copilot_socket()
    f.request.host = f.request.headers["host"] = "suggest.perplexity.ai"
    f.request.path = "/"
    await door.request(f)
    assert f.response is None, "the socket itself must open, as it does today in a window with the extension"
    _frame(f, json.dumps({"q": "keanu.hallo"}))            # typed so far, in a window without the extension
    await door.websocket_message(f)
    assert f.websocket.messages[-1].dropped


# ------------------------------------------- what counts as the word

async def test_the_word_covers_only_its_own_site(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    assert (await _extension_says("sent", site="claude.ai")).status_code == 200
    f = _ask(f"write to {EMAIL}")                          # perplexity.ai, in another window
    await door.request(f)
    assert EMAIL not in f.request.get_content().decode()


async def test_the_word_covers_only_the_seconds_around_the_message(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    assert (await _extension_says("sent")).status_code == 200
    clock = time.monotonic                                 # a minute later, a window without the extension
    monkeypatch.setattr(onemasker.time, "monotonic", lambda: clock() + 60)
    f = _ask(f"write to {EMAIL}")
    await door.request(f)
    assert EMAIL not in f.request.get_content().decode()


async def test_a_hide_click_is_not_a_message_let_go(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    assert (await _extension_says("typed")).status_code == 200     # a Hide click while writing
    f = _ask(f"write to {EMAIL}")
    await door.request(f)
    assert EMAIL not in f.request.get_content().decode()


async def test_only_the_extensions_signed_word_counts(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    assert (await _extension_says("sent", auth=None)).status_code == 403   # any program on this Mac can try
    f = _ask(f"write to {EMAIL}")
    await door.request(f)
    assert EMAIL not in f.request.get_content().decode()


async def test_a_browser_that_never_checked_in_is_masked_whatever_was_said(tmp_path, monkeypatch):
    onemasker.saw(CHROME)
    assert (await _extension_says("sent")).status_code == 200      # Chrome's extension, same site, same second
    safari = _door(tmp_path, monkeypatch, app="Safari")
    f = _ask(f"write to {EMAIL}")
    await safari.request(f)
    assert EMAIL not in f.request.get_content().decode()


# ------------------------------------------- putting real values back

async def test_real_values_come_back_only_in_the_reply_to_a_message_the_curl_command_masked(tmp_path, monkeypatch):
    """Both maskers number their stand-ins on their own, so the curl command's
    first email stand-in and the extension's can be different people. In the
    extension's browser the curl command puts a value back only in the reply
    to a message it masked itself (Restore on reply is on in this test)."""
    onemasker.saw(CHROME)
    door = _door(tmp_path, monkeypatch)
    private = _ask(f"write to {EMAIL}")                    # a window without the extension
    await door.request(private)
    assert EMAIL in _answer(door, private, f"I wrote to {STAND_IN}")
    assert (await _extension_says("sent")).status_code == 200
    normal = _ask(f"write to {STAND_IN}")                  # the extension's own stand-in: someone else
    await door.request(normal)
    assert EMAIL not in _answer(door, normal, f"I wrote to {STAND_IN}")
    page = _ask("")                                        # a page of the site loading an old chat
    page.request.method, page.request.path = "GET", "/rest/thread/list"
    page.request.set_content(b"")
    await door.request(page)
    assert EMAIL not in _answer(door, page, f"I wrote to {STAND_IN}")


# ---------------------------------------------------------------- shapes

def _upload(file_body):
    """Perplexity's file upload to its own storage (a signed web form)."""
    b = "omnaS3boundary"
    parts = [
        b'Content-Disposition: form-data; name="key"\r\n\r\nuploads/abc/notes.txt',
        b'Content-Disposition: form-data; name="file"; filename="notes.txt"\r\nContent-Type: text/plain\r\n\r\n' + file_body,
    ]
    body = b"".join(b"--" + b.encode() + b"\r\n" + p + b"\r\n" for p in parts) + b"--" + b.encode() + b"--\r\n"
    f = tflow.tflow()
    host = "ppl-ai-file-upload.s3.amazonaws.com"
    f.request.host, f.request.port, f.request.scheme = host, 443, "https"
    f.request.headers["host"] = host
    f.request.path, f.request.method = "/", "POST"
    f.request.headers["content-type"] = f"multipart/form-data; boundary={b}"
    f.request.headers["origin"] = "https://www.perplexity.ai"
    f.request.set_content(body)
    return f


def _copilot_socket():
    """Copilot's chat socket, as recorded 2026-12-05."""
    f = tflow.tflow()
    host = "substrate.office.com"
    f.request.host, f.request.port, f.request.scheme = host, 443, "https"
    f.request.headers["host"] = host
    f.request.path, f.request.method = "/m365Copilot/Chathub/3a7b892e@84df", "GET"
    f.request.headers["upgrade"] = "websocket"
    f.request.headers["origin"] = "https://copilot.microsoft.com"
    f.request.set_content(b"")
    f.websocket = WebSocketData()
    return f


def _copilot_message(text):
    rec = {"arguments": [{"source": "officeweb", "message": {"author": "user", "text": text, "locale": "en-us"}}],
           "invocationId": "0", "target": "chat", "type": 4}
    return json.dumps(rec) + "\x1e"


def _frame(f, text):
    f.websocket.messages.append(WebSocketMessage(Opcode.TEXT, True, text.encode()))
