"""Rebuild 2026-12-07 (owner decision 18): with both products on, ONE masker per
message. A browser with Omna's extension is masked by the extension only; the
curl command lets that browser's website traffic pass untouched. Any browser."""
import asyncio
import json

from mitmproxy.test import tflow

from omna_plugin import onemasker, receipts
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from omna_plugin.system_door import EXT_HEADER, OmnaAddon

EMAIL = "keanu.halloran" + "@" + "driftwoodlabs.io"


def _send(addon, tag=False):
    f = tflow.tflow()
    f.request.host, f.request.port, f.request.scheme = "chatgpt.com", 443, "https"
    f.request.headers["host"] = "chatgpt.com"
    f.request.path, f.request.method = "/backend-api/f/conversation", "POST"
    f.request.headers["content-type"] = "application/json"
    if tag:
        f.request.headers[EXT_HEADER] = "1"
    f.request.set_content(json.dumps({"action": "next", "messages": [{"content": {"parts": [f"to {EMAIL}"]}}]}).encode())
    asyncio.run(addon.request(f))
    return f


def _addon(tmp_path, monkeypatch, app):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, app))


def test_a_browser_with_the_extension_is_left_to_the_extension(tmp_path, monkeypatch):
    brave = _addon(tmp_path, monkeypatch, "Brave Browser")
    onemasker.saw("Brave Browser")                       # its extension checked in
    f = _send(brave)
    assert EMAIL.encode() in f.request.get_content()     # the curl command did not mask it again
    assert receipts.tail(0) == []                        # and did not count it (decision 19)


def test_an_unsigned_tag_never_switches_masking_off_for_a_browser(tmp_path, monkeypatch):
    # Security review 2026-12-08: a web page can add the x-omna-extension
    # header to a request an AI API allows from any origin. Only the
    # extension's signed check-in may mark a browser.
    safari = _addon(tmp_path, monkeypatch, "Safari")
    f = _send(safari, tag=True)
    assert EXT_HEADER not in f.request.headers           # never reaches the AI company
    assert not onemasker.has_extension("Safari")
    assert EMAIL.encode() not in _send(safari).request.get_content()   # still masked


def test_a_browser_without_the_extension_is_still_masked(tmp_path, monkeypatch):
    onemasker.saw("Google Chrome")
    safari = _addon(tmp_path, monkeypatch, "Safari")
    assert EMAIL.encode() not in _send(safari).request.get_content()


def test_when_the_extension_stops_checking_in_the_curl_command_masks_again(tmp_path, monkeypatch):
    chrome = _addon(tmp_path, monkeypatch, "Google Chrome")
    onemasker.saw("Google Chrome", now=0.0)
    monkeypatch.setattr(onemasker.time, "monotonic", lambda: onemasker.FRESH_SECONDS + 1.0)
    assert EMAIL.encode() not in _send(chrome).request.get_content()
