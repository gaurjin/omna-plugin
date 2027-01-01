"""Checks for the owner's 2026-12-08 list (MASTER §7b rows 7-24), curl side.
Each test failed before its fix (output pasted in the release notes)."""

import json

import pytest

from omna_plugin import menupanel, receipts, shared, totals
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from omna_plugin.policy import Policy
from tests.test_pipeline import _B, _KEY, EMAIL, _multipart


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


# ---- issue 8: Clear empties Recent, and a chat resending old history does not refill it
def test_clear_stays_clear_when_a_chat_resends_its_history(home):
    old = {"door": "api", "app": "claude", "ts": "2026-12-08T10:00:00", "masked": {"PERSON": 1},
           "finds": [{"entity": "PERSON", "n": 1, "fp": ["aaaaaaaaaaaaaaaa"]}]}
    totals.add(old)
    assert len(totals.read()["recent"]) == 1
    menupanel.clear_recent()
    assert totals.read()["recent"] == []
    totals.add(old)                                    # the next turn resends the same name
    assert totals.read()["recent"] == []
    totals.add({**old, "masked": {"EMAIL": 1}, "finds": [{"entity": "EMAIL", "n": 1, "fp": ["bbbbbbbbbbbbbbbb"]}]})
    assert [r["what"] for r in totals.read()["recent"]] == ["Email hidden"]


# ---- issue 9: the same three words as Omna for Chrome
def test_the_panel_uses_the_chrome_words(home):
    assert menupanel.COUNT_LABELS == ("Fields masked", "Uploads protected", "Sent as-is")
    assert tuple(shared.COUNT_WORDS) == menupanel.COUNT_LABELS


# ---- issue 12: Feedback opens omna.dev
def test_feedback_opens_omna_dev():
    assert menupanel.FEEDBACK_URL == "https://omna.dev/feedback"


# ---- issue 13: File uploads is a working switch, on by default
def _upload():
    return _multipart((b'Content-Disposition: form-data; name="file"; filename="notes.txt"\r\n'
                       b"Content-Type: text/plain", f"Contact: {EMAIL}\nAWS_ACCESS_KEY_ID={_KEY}\n".encode()))


def test_file_uploads_on_by_default_masks_the_file(home):
    assert Policy.load().file_uploads is True
    out = Pipeline(MaskingSession()).mask_bytes(_upload(), "multipart/form-data; boundary=" + _B.decode())
    assert EMAIL.encode() not in out.body and out.stats.files == 1


def test_file_uploads_off_sends_the_file_as_is_and_says_so(home):
    p = Policy.load(); p.file_uploads = False; p.save()
    out = Pipeline(MaskingSession()).mask_bytes(_upload(), "multipart/form-data; boundary=" + _B.decode())
    assert EMAIL.encode() in out.body                  # went as it is
    assert out.stats.files_unread == 1 and out.stats.files == 0
    assert "uploads-off" in out.stats.not_masked
    assert receipts.NOT_MASKED_WORDS["uploads-off"]


def test_the_panel_switch_changes_file_uploads(home):
    assert menupanel.state(True, login=lambda: False)["settings"]["uploads"] is True
    menupanel.set_uploads(False)
    s = menupanel.state(True, login=lambda: False)["settings"]
    assert s["uploads"] is False and not s.get("uploads_locked")
    assert Policy.load().file_uploads is False


# ---- issue 16: a Send as-is click in Chrome counts
def test_a_chrome_send_as_is_click_counts(home):
    totals.add({"product": "chrome", "door": "chrome", "kind": "sent_as_is", "host": "chatgpt.com", "finds": []})
    t = totals.read()
    assert t["sent_as_is"] == 1 and t["fields_masked"] == 0
    assert t["recent"][0]["what"].startswith("Sent as-is")


# ---- issue 21: one shared list
def test_shared_lists_match_the_code():
    from omna_plugin import proxy, sites
    assert set(sites.EXTENSION_SITES) == set(shared.EXTENSION_SITES)
    assert proxy.CHROME_RECORD_KINDS == shared.CHROME_RECORD_KINDS
    assert set(receipts.NOT_MASKED_WORDS) == set(shared.NOT_READ_REASONS)
    for name, hosts in shared.EXTENSION_SITES.items():
        for h in hosts:
            assert sites.site_of(h) == name, h
    assert json.loads(json.dumps(shared.DATA))["settings_defaults"] == {"file_uploads": True, "restore_on_reply": False}


# ---- issue 19: `omna help` works; the install prints a short plain welcome
def test_omna_help_works(capsys):
    from omna_plugin import cli
    assert cli.main(["help"]) == 0
    out = capsys.readouterr().out
    assert "omna status" in out and "unknown command" not in out
    # Fresh review 2026-12-09: plain `omna start` holds the Terminal window; the
    # help must name the command that turns Omna back on in the background.
    assert "omna start -d" in out


def test_the_install_screen_has_no_technical_lines(tmp_path):
    # The screen itself: tests/test_welcome_screen.py (the owner's approved welcome, 2026-12-25).
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    bin_dir = tmp_path / "bin"; bin_dir.mkdir()
    for name in ("uv", "omna"):
        p = bin_dir / name
        p.write_text("#!/bin/sh\n" + (f'if [ "$1" = welcome ]; then exec "{sys.executable}" -m omna_plugin "$@"; fi\n' if name == "omna" else "")
                     + "".join(f'echo "{name} technical line {i}"\n' for i in range(20)))
        p.chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)}
    r = subprocess.run(["sh", str(root / "install.sh")], env=env, capture_output=True, text=True, check=True)
    assert "technical line" not in r.stdout
    assert "Welcome to Omna." in r.stdout and "omna help" in r.stdout and "omna smart on" in r.stdout
    assert "technical line" in (tmp_path / ".omna" / "install.log").read_text()


def test_report_numbers_add_up_and_use_plain_words(home):
    from omna_plugin import report
    fp = lambda c: c * 16  # noqa: E731
    receipts.append({"door": "api", "app": "claude", "host": "api.anthropic.com", "status": 200, "masked": {"EMAIL": 1},
                     "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": [fp("a")]}]})
    receipts.append({"door": "api", "app": "claude", "host": "api.anthropic.com", "status": 200, "masked": {"EMAIL": 1},
                     "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": [fp("a")]}]})       # resent history
    receipts.append({"door": "system", "app": "Google Chrome", "host": "chatgpt.com", "status": 200,
                     "masked": {"EMAIL": 1, "AWS_KEY": 1},
                     "finds": [{"entity": "EMAIL", "layer": "L3", "n": 1, "fp": [fp("a")]},
                               {"entity": "AWS_KEY", "layer": "L2", "n": 1, "fp": [fp("b")]}]})
    receipts.append({"door": "system", "app": "Google Chrome", "host": "claude.ai", "status": 0, "note": "tls-refused"})
    d = report.build(days=1)
    p = d["plain"]
    assert p["messages_checked"] == 3                       # the refused connection is not a message
    assert p["fields_masked"] == 2 and p["secrets"] == 1 and p["personal_details"] == 1
    assert sum(t["fields_masked"] for t in p["tools"]) == sum(k["fields_masked"] for k in p["kinds"]) == 2
    page = report.render_html(d)
    assert "Claude in Chrome" not in page                   # (f) no "Chrome refused Omna" row
    assert page.count("Nothing. Every message and file was read.") == 1   # (g) said once
    for word in ("UNLOCK", "door", "fingerprint", "L1", "L3", "provider", str(home)):
        assert word not in page, word


# ---- issue 15: Omna for Chrome asks the curl command to black out a PDF; it stays a PDF
async def _pdf_call(home, payload, signed=True):
    import base64  # noqa: F401
    import httpx

    from omna_plugin import extension_auth
    from omna_plugin.proxy import create_app
    app = create_app(MaskingSession(), client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))))
    extension_auth.ensure_token()
    raw = json.dumps(payload).encode()
    hdr = {"content-type": "application/json"}
    if signed:
        hdr.update({"x-omna-extension": "1", **extension_auth.sign("POST", "/omna/pdf", raw)})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788") as c:
        return await c.post("/omna/pdf", content=raw, headers=hdr)


@pytest.mark.skipif(not __import__("omna_plugin.pdf").pdf.available(), reason="needs macOS PDFKit")
async def test_chrome_pdf_comes_back_a_pdf_with_the_values_blacked_out(home):
    import base64
    from pathlib import Path

    from omna_plugin import pdf
    fix = Path(__file__).parent / "fixtures"
    r = await _pdf_call(home, {"content_b64": base64.b64encode((fix / "fake-review.pdf").read_bytes()).decode()})
    j = r.json()
    assert r.status_code == 200 and j["available"] and j["changed"]
    out = base64.b64decode(j["content_b64"])
    assert out.startswith(b"%PDF")
    assert "maria.gonzalez@acmecorp-test.com" not in " ".join(pdf.page_texts(out))
    assert receipts.valid_finds(j["finds"]), "finds must be accepted by /omna/record as they are"
    clean = await _pdf_call(home, {"content_b64": base64.b64encode((fix / "fake-clean.pdf").read_bytes()).decode()})
    assert clean.json() == {"available": True, "changed": False, "finds": [], "not_read": []}


async def test_only_the_extension_may_ask(home):
    assert (await _pdf_call(home, {"content_b64": "JVBERi0="}, signed=False)).status_code == 403


@pytest.mark.skipif(not __import__("omna_plugin.pdf").pdf.available(), reason="needs macOS PDFKit (without it the route answers 'not available' before it reads the input)")
async def test_bad_pdf_input_is_refused(home):
    import base64
    assert (await _pdf_call(home, {"content_b64": "not base64!!"})).status_code == 400
    assert (await _pdf_call(home, {"content_b64": base64.b64encode(b"hello").decode()})).status_code == 400


# ---- issue 20: an app is looked up once per connection, not once per request
async def test_app_lookup_runs_once_per_connection(home):
    from mitmproxy.test import tflow

    from omna_plugin.system_door import OmnaAddon
    calls = []
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system",
                      resolver=lambda peer: calls.append(peer) or (1, "Google Chrome"))
    f = tflow.tflow()
    for _ in range(5):
        assert await addon._app_of(f.client_conn) == "Google Chrome"
    assert len(calls) == 1
    addon.client_disconnected(f.client_conn)
    await addon._app_of(f.client_conn)
    assert len(calls) == 2


# ---- issue 23 (Gemini claim, real): ChatGPT refused every blacked-out PDF that grew
@pytest.mark.skipif(not __import__("omna_plugin.pdf").pdf.available(), reason="needs macOS PDFKit")
def test_chatgpt_pdf_that_grows_is_blocked_only_for_a_secret(home):
    from pathlib import Path

    from omna_plugin.adapters.base import RequestView
    from omna_plugin.adapters.uploads import ChatGptStorageAdapter
    fix = Path(__file__).parent / "fixtures"
    p = Pipeline(MaskingSession())
    put = lambda data: RequestView(host="files.oaiusercontent.com", method="PUT", path="/file-1/raw",  # noqa: E731
                                   content_type="application/pdf", body=data, headers={})
    with_secret = ChatGptStorageAdapter().mask(p, put((fix / "fake-review.pdf").read_bytes()))
    from omna_plugin import pdf as _pdf0
    assert with_secret.refused is None and with_secret.body is not None      # rebuilt as text: the key is hidden, the size holds
    assert len(with_secret.body) == len((fix / "fake-review.pdf").read_bytes())
    assert "AKIA" not in " ".join(_pdf0.page_texts(with_secret.body))
    body_text = f"Contact {EMAIL} about the invoice. " + " ".join(f"note{i * 7919 % 10007}" for i in range(900))      # a real page, not a three-word file
    pii_only = ChatGptStorageAdapter().mask(p, put(_pdf_with(body_text)))
    assert pii_only.refused is None
    # a one-line PDF is rebuilt as small text, so ChatGPT's exact size still holds and the email is hidden
    assert pii_only.body is not None and len(pii_only.body) == len(put(_pdf_with(body_text)).body)
    assert EMAIL.encode() not in pii_only.body
    from omna_plugin import pdf as _pdf
    seen = _pdf.page_texts(pii_only.body)[0]
    assert EMAIL not in seen and "[EMAIL_" in seen          # the AI can read the page, and the email is gone
    assert pii_only.stats.pii == 1


def _pdf_with(text: str) -> bytes:
    from AppKit import NSFont, NSFontAttributeName, NSMakeRect, NSTextView  # type: ignore[import-not-found]
    v = NSTextView.alloc().initWithFrame_(NSMakeRect(0, 0, 612, 792))
    v.setString_(text)
    v.setFont_(NSFont.systemFontOfSize_(14))
    return bytes(v.dataWithPDFInsideRect_(NSMakeRect(0, 0, 612, 792)))


# ---- fresh review 2026-12-09: a PDF Omna could not fully read is never "checked"
@pytest.mark.skipif(not __import__("omna_plugin.pdf").pdf.available(), reason="needs macOS PDFKit")
async def test_chrome_scanned_pdf_says_what_was_not_read(home):
    import base64
    import io

    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (300, 300), "white").save(buf, "PDF")      # a scan: no text layer
    j = (await _pdf_call(home, {"content_b64": base64.b64encode(buf.getvalue()).decode()})).json()
    assert j["available"] and not j["changed"]
    assert j.get("not_read") == ["pdf-scanned-pages"]


# ---- fresh review 2026-12-09: the report said "0 blocked" even when Omna refused a send
def test_report_counts_what_omna_refused(home):
    from omna_plugin import report
    receipts.append({"door": "system", "app": "ChatGPT", "host": "chatgpt.com", "status": 403,
                     "note": "unmaskable-size"})
    receipts.append({"door": "api", "app": "claude", "host": "api.anthropic.com", "status": 200})
    d = report.build(days=1)
    assert d["plain"]["blocked"] == 1
    page = report.render_html(d)
    assert "0 blocked" not in page and "none was blocked" not in page
    assert "1 blocked" in page


# ---- owner 2026-12-09 (real menu bar): File uploads / Restore switches squeezed by their long text
def test_menu_bar_switches_never_shrink():
    import re
    from pathlib import Path
    html = (Path(__file__).resolve().parent.parent / "src/omna_plugin/assets/menubar/panel.html").read_text()
    rule = re.search(r"\.sw\{([^}]*)\}", html).group(1)
    assert "flex:none" in rule.replace(" ", "") or "flex-shrink:0" in rule.replace(" ", ""), rule


# ---- owner 2026-12-09 (real menu bar): Clear resets the three numbers too; the report keeps everything
def test_clear_resets_the_three_numbers_but_not_the_report(home):
    from omna_plugin import totals
    rec = lambda fp, **kw: {"door": "chrome", "product": "chrome", "kind": "file", "host": "chatgpt.com",  # noqa: E731
                            "finds": [{"entity": "EMAIL", "layer": "L1", "n": 1, "fp": [fp * 16]}], **kw}
    receipts.append(rec("a"))
    receipts.append({"door": "chrome", "product": "chrome", "kind": "sent_as_is", "host": "chatgpt.com"})
    assert totals.read()["fields_masked"] == 1
    totals.clear_recent()
    t = totals.read()
    assert (t["fields_masked"], t["uploads_protected"], t["sent_as_is"], t["recent"]) == (0, 0, 0, [])
    receipts.append(rec("a"))                    # the same detail again (a resent chat): not new
    assert totals.read()["fields_masked"] == 0
    receipts.append(rec("b"))                    # a new detail: counts again
    assert totals.read()["fields_masked"] == 1
    assert len(receipts.tail(0)) == 4            # the records (and the proof report) keep everything


# ---- 2026-12-12 live: rebuilding a PDF as text used a widget that crashes off the main thread (took the proxy down) ----
@pytest.mark.skipif(not __import__("omna_plugin.pdf").pdf.available(), reason="needs macOS PDFKit")
def test_rebuilding_a_pdf_as_text_works_off_the_main_thread():
    import threading

    from omna_plugin import pdf
    result = {}

    def work():
        result["pdf"] = pdf.from_texts(["My ssn is [SECRET_GENERIC_SECRET_107] and my email is [EMAIL_1]", "second page"])
    t = threading.Thread(target=work)
    t.start()
    t.join(20)
    assert result.get("pdf") and result["pdf"].startswith(b"%PDF")
    assert pdf.page_texts(result["pdf"])[0].replace("\n", "").startswith("My ssn is")
    assert len(pdf.page_texts(result["pdf"])) == 2


@pytest.mark.skipif(not __import__("omna_plugin.pdf").pdf.available(), reason="needs macOS PDFKit")
async def test_a_pdf_with_a_secret_that_could_not_be_finished_is_not_let_go(home, monkeypatch):
    import base64

    from omna_plugin import filecheck, pdf

    def redact(data, detect, keep, values):
        detect("ghp_" + "fgYFNmLOZlhOWtmhi0EwWcTCEsLvKQdOrH3k")
        raise filecheck.TooSlow
    monkeypatch.setattr(pdf, "redact", redact)
    r = await _pdf_call(home, {"content_b64": base64.b64encode(b"%PDF-1.4").decode()})
    assert (r.status_code, r.json()["secret"]) == (500, True)
