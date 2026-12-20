"""Rebuild 2026-12-07 (owner decision 18): with both products on, ONE masker per
message. A message Omna's extension checked is masked by the extension only; the
curl command lets it pass untouched. Any browser. Since Omna 1.20 (bug 7) it is
told message by message — see test_window_without_extension.py."""
import asyncio

import pytest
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
    onemasker.vouch("ChatGPT")                           # and says it let this message go (bug 7)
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


# Fresh review 2026-12-08: only on the sites the extension runs on, and only
# while it says it is switched on.

def _site_send(addon, host, path, body):
    f = tflow.tflow()
    f.request.host, f.request.port, f.request.scheme = host, 443, "https"
    f.request.headers["host"] = host
    f.request.path, f.request.method = path, "POST"
    f.request.headers["content-type"] = "application/json"
    f.request.set_content(json.dumps(body).encode())
    asyncio.run(addon.request(f))
    return f.request.get_content()


def test_a_site_the_extension_does_not_run_on_is_still_masked_in_its_browser(tmp_path, monkeypatch):
    chrome = _addon(tmp_path, monkeypatch, "Google Chrome")
    onemasker.saw("Google Chrome")
    sent = _site_send(chrome, "chat.mistral.ai", "/api/chat", {"content": [{"type": "text", "text": f"to {EMAIL}"}]})
    assert EMAIL.encode() not in sent                     # Le Chat: Omna for Chrome is not there
    sent = _site_send(chrome, "poe.com", "/api/gql_POST", {"queryName": "sendMessageMutation", "variables": {"query": f"to {EMAIL}"}})
    assert EMAIL.encode() not in sent


def test_the_site_list_matches_the_extensions_manifest():
    import pathlib
    import re

    from omna_plugin import sites
    man = pathlib.Path(__file__).parents[2] / "omna-workspace" / "extension" / "manifest.json"
    if not man.exists():
        import pytest
        pytest.skip("omna-workspace is not next to this repo")
    m = json.loads(man.read_text())
    hosts = {re.sub(r"^https://(?:www\.)?([^/]+)/.*$", r"\1", u) for cs in m["content_scripts"] for u in cs["matches"]}
    hosts.discard("x.com")                                # Grok-on-X: the extension does nothing there
    assert {sites.site_of(h) for h in hosts} == set(sites.EXTENSION_SITES)


@pytest.mark.anyio
async def test_the_signed_check_in_marks_the_browser_only_while_the_extension_is_on(tmp_path, monkeypatch):
    import httpx

    from omna_plugin import extension_auth, proxy
    from omna_plugin.proxy import create_app
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    proxy._RESOLVER[:] = [type("R", (), {"resolve": staticmethod(lambda peer: (1, "Google Chrome"))})()]
    app = create_app(MaskingSession(), client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))))
    extension_auth.ensure_token()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788") as c:
        async def checkin(body):
            raw = json.dumps(body).encode()
            hdr = {"x-omna-extension": "1", "content-type": "application/json",
                   **extension_auth.sign("POST", "/omna/extension-checkin", raw)}
            assert (await c.post("/omna/extension-checkin", content=raw, headers=hdr)).status_code == 200
        await checkin({"version": "1.8"})                  # an older extension: does not say → both mask
        assert not onemasker.has_extension("Google Chrome")
        await checkin({"version": "1.9", "enabled": True})
        assert onemasker.has_extension("Google Chrome")
        await checkin({"version": "1.9", "enabled": False})
        assert not onemasker.has_extension("Google Chrome")
