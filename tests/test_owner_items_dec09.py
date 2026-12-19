"""The owner's list of 2026-12-09 (items 38-53, numbers are the owner's).

Each test here failed on the code before the fix (release-1.10, 120be71)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest

from omna_plugin import cli, config, engine, menupanel, receipts, report, ruleset
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from test_engine import _catches  # noqa: F401

from tests.ext_helpers import EXT

needs_names_list = pytest.mark.skipif(
    not __import__("os").path.exists("/usr/share/dict/propernames"),
    reason="needs macOS's first-names list: without it a link with a path is kept masked on purpose (engine._first_names)")

SRC = Path(__file__).resolve().parents[1] / "src" / "omna_plugin"
EMAIL_FIND = [{"entity": "EMAIL", "layer": "L1", "risk": "direct_identifier", "action": "tokenized",
               "n": 1, "fp": ["aaaaaaaaaaaaaaaa"]}]


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / "omna"))
    monkeypatch.setattr(menupanel, "_omna", lambda *a: None)
    return tmp_path / "omna"


def _chat(**kw):
    rec = {"door": "system", "app": "Google Chrome", "host": "chatgpt.com", "route": "/backend-api/f/conversation",
           "status": 200, "finds": EMAIL_FIND, **receipts.totals_of(EMAIL_FIND)}
    rec.update(kw)
    return receipts.append(rec)


# --- 38. "Today" = since local midnight --------------------------------------
def test_38_today_means_since_local_midnight():
    now = datetime.now().astimezone()
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    _chat(ts=(midnight - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S%z"))   # yesterday evening
    _chat()                                                                        # today
    d = report.build(1)
    assert d["plain"]["messages_checked"] == 1
    assert d["since"] == midnight.strftime("%Y-%m-%d")
    page = report.render_html(d)
    assert (midnight - timedelta(days=1)).strftime("%Y-%m-%d") not in page   # one date under Today


# --- 39. never a raw web address as a tool name ------------------------------
def test_39_chatgpt_file_storage_is_called_chatgpt():
    _chat(host="sdmntprcentralus.oaiusercontent.com", upstream="sdmntprcentralus.oaiusercontent.com",
          app="Google Chrome for Testing", route="/files/x/raw", files=1)
    _chat(host="api.some-new-ai.example", upstream="api.some-new-ai.example", app="Google Chrome")
    d = report.build(7)
    names = [t["tool"] for t in d["plain"]["tools"]]
    assert "ChatGPT in Chrome" in names, names
    for out in (report.render_html(d), report.to_csv(d), report.to_export_json(d)):
        assert "oaiusercontent" not in out and "some-new-ai" not in out


# --- 40. every tool row has a status -----------------------------------------
def test_40_a_chrome_row_with_uploads_and_sent_as_is_has_a_status():
    receipts.append({"v": 1, "product": "chrome", "door": "chrome", "kind": "file", "host": "chatgpt.com",
                     "upstream": "chatgpt.com", "route": "file", "status": 200, "finds": []})
    receipts.append({"v": 1, "product": "chrome", "door": "chrome", "kind": "sent_as_is", "host": "chatgpt.com",
                     "upstream": "chatgpt.com", "route": "sent_as_is", "status": 200, "finds": []})
    d = report.build(7)
    rows = d["plain"]["tools"]
    assert rows and all(t.get("status") for t in rows), rows
    page = report.render_html(d)
    row = re.search(r"<tr><td class=toolname>ChatGPT in Chrome</td>.*?</tr>", page).group(0)
    assert "class='pill" in row
    assert "Tool,Checked by,Messages,Fields masked,Uploads protected,Sent as-is,Status" in report.to_csv(d)


# --- 41. normal web links are never masked -----------------------------------
NORMAL_LINKS = [
    "https://github.com/gaurjin/omna-plugin",
    "https://code.claude.com/docs/en/best-practices",
    "https://docs.python.org/3/library/re.html",
    "https://pypi.org/project/omna-plugin/",
    "https://stackoverflow.com/questions/123456/how-to-x",
    "https://docs.pytest.org/en/stable/how-to/capture-warnings.html",
    "https://acme.com/reset?u=jdoe",
]


@needs_names_list
@pytest.mark.parametrize("url", NORMAL_LINKS)
def test_41_a_normal_link_is_left_alone(monkeypatch, url):
    text = f"Please read {url} and tell me what it says."
    assert _catches(monkeypatch, text, [(url, "PERSONAL_URL")]) == text


PROFILE_LINKS = [
    "https://www.linkedin.com/in/maria-lopez",
    "https://github.com/mlopez",
    "https://x.com/jdoe",
    "https://medium.com/@jdoe/my-post",
    "https://acme.com/team/maria",
    "https://janedoe.wordpress.com/about",
]


@pytest.mark.parametrize("url", PROFILE_LINKS)
def test_41_a_profile_link_stays_masked(monkeypatch, url):
    text = f"Please read {url} and tell me what it says."
    assert url not in _catches(monkeypatch, text, [(url, "PERSONAL_URL")])


# --- 53. the two lists in the reports ----------------------------------------
def test_53_reports_show_never_hide_and_always_mask_counts_never_the_words():
    s = MaskingSession()
    s.allow("Acme Corp")
    s.allow("Globex")
    s.mask_always("Zephyr Labs")
    p = Pipeline(s)
    body = {"model": "m", "messages": [{"role": "user", "content":
            "Acme Corp and Acme Corp met Zephyr Labs, Zephyr Labs and zephyr labs."}]}
    _, st = p.mask_json(body)
    p.receipt(door="api", route="/v1/messages", host="api.anthropic.com", status=200, stats=st, nbytes=10, ms=1,
              stream=False, app=None, note=None, session_id=None)
    d = report.build(1)
    want = ["Never hide: 2 words, left visible 2 times.", "Always mask: 1 word, hidden 3 times."]
    outs = {"pdf": report.render_html(d), "csv": report.to_csv(d), "json": report.to_export_json(d)}
    for fmt, out in outs.items():
        for line in want:
            assert line in out, (fmt, line)
        assert "exceptions" not in out.lower(), fmt
        for word in ("Acme", "Globex", "Zephyr", "zephyr"):
            assert word not in out, (fmt, word)


def test_53_built_in_entries_are_not_the_persons_words():
    MaskingSession()._ensure_default_ruleset()
    _chat()
    d = report.build(1)
    assert "Never hide: 0 words, left visible 0 times." in report.render_html(d)


# --- 50. "Never hide" and "Always mask", the same words everywhere ----------
def test_50_menu_bar_has_never_hide_and_always_mask_screens():
    page = (SRC / "assets" / "menubar" / "panel.html").read_text()
    text = re.sub(r"<[^>]+>", " ", page.split("<script>")[0])
    assert "Never hide" in text and "Always mask" in text
    assert "Exceptions" not in text and "EXCEPTIONS" not in text
    assert 'id="always-add"' in page and 'id="always-list"' in page and 'send(k + "_add"' in page
    assert '"always_add"' in (SRC / "menubar_mac.py").read_text()


def test_50_always_mask_add_and_remove_like_never_hide():
    assert menupanel.add_always_mask("Zephyr Labs") is None
    st = menupanel.state(running=True, login=lambda: False)
    assert st["always_mask"] == ["Zephyr Labs"] and st["never_hide"] == []
    assert "Zephyr" not in MaskingSession().mask_text("meet Zephyr Labs today").masked
    assert menupanel.add_always_mask("x") and menupanel.add_always_mask("a\nb") and menupanel.add_always_mask("y" * 201)
    menupanel.remove_always_mask("Zephyr Labs")
    assert menupanel.state(running=True, login=lambda: False)["always_mask"] == []
    assert menupanel.add_never_hide("Acme Corp") is None
    assert menupanel.state(running=True, login=lambda: False)["never_hide"] == ["Acme Corp"]
    menupanel.remove_never_hide("Acme Corp")
    assert menupanel.state(running=True, login=lambda: False)["never_hide"] == []


def test_50_help_and_readme_use_the_new_words(capsys):
    assert cli.main(["help"]) == 0
    out = capsys.readouterr()[0]
    assert "Never hide" in out and "Always mask" in out
    readme = (SRC.parents[1] / "README.md").read_text()
    assert "Never hide" in readme and "Always mask" in readme
    assert "Exceptions)" not in readme


# --- 47. Omna for Chrome uses the same two lists ----------------------------
@pytest.fixture
def client():
    from omna_plugin.proxy import create_app
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(MaskingSession())),
                             base_url="http://127.0.0.1:7788")


@pytest.mark.anyio
async def test_47_checkin_reply_carries_the_ruleset_and_both_lists(client):
    s = MaskingSession()
    s._ensure_default_ruleset()
    s.allow("Acme Corp")
    s.mask_always("Zephyr Labs")
    r = await client.post("/omna/extension-checkin", auth=EXT, json={"enabled": True})
    j = r.json()
    assert j["ok"] is True
    assert j["lists"] == {"never_hide": ["Acme Corp"], "always_mask": ["Zephyr Labs"]}
    assert j["ruleset"] == config.ruleset_path().read_text()
    assert json.loads(j["ruleset"])["allowlist"][0] == r"127\.0\.0\.1"


@pytest.mark.anyio
async def test_47_lists_route_adds_and_removes(client):
    r = await client.post("/omna/lists", auth=EXT, json={"list": "always_mask", "op": "add", "value": "Zephyr Labs"})
    j = r.json()
    assert j["ok"] is True and j["lists"]["always_mask"] == ["Zephyr Labs"]
    assert json.loads(j["ruleset"])["custom_rules"][0]["pattern"] == r"(?i)\bZephyr\ Labs\b"
    r = await client.post("/omna/lists", auth=EXT, json={"list": "never_hide", "op": "add", "value": "Acme Corp"})
    assert r.json()["lists"] == {"never_hide": ["Acme Corp"], "always_mask": ["Zephyr Labs"]}
    r = await client.post("/omna/lists", auth=EXT, json={"list": "always_mask", "op": "remove", "value": "Zephyr Labs"})
    assert r.json()["lists"] == {"never_hide": ["Acme Corp"], "always_mask": []}
    r = await client.post("/omna/lists", auth=EXT, json={"list": "never_hide", "op": "add", "value": "x"})
    assert r.json()["ok"] is False and r.json()["error"].endswith(".")
    r = await client.post("/omna/lists", auth=EXT, json={"list": "other", "op": "add", "value": "Acme"})
    assert r.json()["ok"] is False


@pytest.mark.anyio
async def test_47_lists_route_refuses_unsigned_requests(client):
    r = await client.post("/omna/lists", json={"list": "never_hide", "op": "add", "value": "Acme Corp"})
    assert r.status_code == 403
    r = await client.post("/omna/lists", headers={"x-omna-extension": "1", "x-omna-ts": "1", "x-omna-sig": "00"},
                          json={"list": "never_hide", "op": "add", "value": "Acme Corp"})
    assert r.status_code == 403
    assert ruleset.lists()["never_hide"] == []


# --- 43. .xlsb is not "a zip file" -------------------------------------------
def test_43_an_xlsb_file_is_named_as_an_excel_file_omna_cannot_read():
    import io
    import zipfile
    from omna_plugin import office
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/workbook.bin", b"\x83\x01\x00")
    assert office.unmaskable_kind(buf.getvalue()) == "old-office"
    assert ".xlsb" in receipts.NOT_MASKED_WORDS["old-office"] and ".xls" in receipts.NOT_MASKED_WORDS["old-office"]


# --- 48. one folder: the models live in ~/.omna -----------------------------
def test_48_models_live_in_omna_home_and_move_once(home, tmp_path, monkeypatch):
    from omna_plugin import smart
    monkeypatch.delenv("OMNA_MODEL_DIR", raising=False)
    monkeypatch.delenv("OMNA_KIJI_MODEL_DIR", raising=False)
    old = Path.home() / "Library" / "Caches" / "omna"
    for name in ("kiji-pii", "privacy-filter"):
        (old / name).mkdir(parents=True)
        (old / name / "model.onnx").write_bytes(b"weights-" + name.encode())
    smart.use_omna_folder()
    import os
    assert os.environ["OMNA_KIJI_MODEL_DIR"] == str(home / "models" / "kiji-pii")
    assert os.environ["OMNA_MODEL_DIR"] == str(home / "models" / "privacy-filter")
    assert (home / "models" / "kiji-pii" / "model.onnx").read_bytes() == b"weights-kiji-pii"
    assert (home / "models" / "privacy-filter" / "model.onnx").read_bytes() == b"weights-privacy-filter"
    assert not (old / "kiji-pii").exists() and not (old / "privacy-filter").exists()


def test_48_uninstall_leaves_no_omna_path_in_a_fake_home(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("OMNA_HOME", raising=False)          # ~/.omna inside the fake HOME
    monkeypatch.setattr("sys.platform", "linux")
    h = Path.home()
    made = [h / ".omna" / "models" / "kiji-pii" / "model.onnx", h / ".omna" / "receipts.jsonl",
            h / "Library" / "Caches" / "omna" / "privacy-filter" / "model.onnx",
            h / "Library" / "Application Support" / "Omna" / "models" / "search.onnx",
            h / "Library" / "Caches" / "dev.omna.plugin.app" / "Cache.db",
            # The menu bar panel's web storage (owner's AppCleaner, 2026-12-12).
            h / "Library" / "WebKit" / "dev.omna.plugin.app" / "WebsiteData" / "x"]
    for p in made:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"x")
    keep = h / "Documents" / "Omna Proof Report 2026-12-09 (today).pdf"   # a report the person saved
    keep.parent.mkdir(parents=True)
    keep.write_bytes(b"%PDF")
    assert cli.main(["uninstall"]) == 0
    out = capsys.readouterr()[0]
    left = [str(p.relative_to(h)) for p in h.rglob("*") if re.search(r"(?i)omna", str(p.relative_to(h)))
            and p != keep and p != keep.parent]
    assert left == [], left
    assert keep.exists()
    assert "Deleted" in out and "smart masking models" in out and "Keychain" in out


# --- 49. --help shows the 9 everyday commands --------------------------------
EVERYDAY = ["status", "report", "log", "allow", "mask-always", "smart", "stop", "start", "uninstall"]


def _listed(help_text: str) -> list[str]:
    return re.findall(r"^    ([a-z][a-z-]+)\s", help_text, re.M)


def test_49_help_shows_only_the_nine_everyday_commands(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr()[0]
    assert sorted(_listed(out)) == sorted(EVERYDAY), _listed(out)
    assert "--help --all" in out


def test_49_help_all_shows_every_command_and_hidden_ones_still_work(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help", "--all"])
    out = capsys.readouterr()[0]
    assert len(_listed(out)) == 33, _listed(out)
    assert cli.main(["help", "--all"]) == 0
    assert len(_listed(capsys.readouterr()[0])) == 33
    assert cli.main(["version"]) == 0                     # hidden, still works


def test_49_short_help_lists_the_same_nine(capsys):
    assert cli.main(["help"]) == 0
    out = capsys.readouterr()[0]
    shown = re.findall(r"^  omna ([a-z-]+)", out, re.M)
    assert sorted(set(shown)) == sorted(EVERYDAY), shown


# --- 51. stale help text -----------------------------------------------------
def test_51_menubar_and_uninstall_help_say_what_is_true(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help", "--all"])
    out = capsys.readouterr()[0]
    menubar = re.search(r"^    menubar\s+(.*)$", out, re.M).group(1)
    assert "Uninstall" not in menubar
    with pytest.raises(SystemExit):
        cli.main(["uninstall", "--help"])
    u = capsys.readouterr()[0]
    assert "undo init" not in u and "deletes" in u and "Keychain" in u


# ============================================================================
# Second round (coordinator, 2026-12-09, from the real report of the installed
# build). Fixtures are shaped like the real records on the owner's Mac.
def _sys(app, host, route="/backend-api/f/conversation", **kw):
    rec = {"v": 1, "product": "curl", "door": "system", "app": app, "host": host, "upstream": host,
           "route": route, "status": 200, "bytes_in": 900, "finds": [], "masked": {}, "secrets": 0, "pii": 0}
    rec.update(kw)
    return receipts.append(rec)


def _chrome(kind, site, finds=(), **kw):
    rec = {"v": 1, "product": "chrome", "door": "chrome", "kind": kind, "host": site, "upstream": site,
           "route": kind, "status": 200, "engine": "", "finds": list(finds), **receipts.totals_of(list(finds))}
    rec.update(kw)
    return receipts.append(rec)


def _all_formats(d):
    return {"pdf": report.render_html(d), "csv": report.to_csv(d), "json": report.to_export_json(d)}


# --- 55. a macOS process name is never the app -------------------------------
def test_55_webkit_network_process_is_safari_and_no_bundle_id_is_shown():
    _sys("com.apple.WebKit.Networking", "geminiweb-pa.clients6.google.com", route="/v1/processSession")
    _sys("com.apple.WebKit.Networking", "chatgpt.com")
    _sys("com.example.SomeHelper", "claude.ai", route="/api/organizations/4f0c2a1e-9b7d-4c3a-8e21-6d5f0a9b3c7e/chat_conversations/b81d3e5f-2a4c-4f6e-9d07-1c8e5a3b2f90/completion")
    d = report.build(1)
    names = [t["tool"] for t in d["plain"]["tools"]]
    assert "Gemini in Safari" in names and "ChatGPT in Safari" in names, names
    assert "Claude in an app on this Mac" in names, names
    for fmt, out in _all_formats(d).items():
        assert "com.apple" not in out and "com.example" not in out, fmt


# --- 56. one row for Claude Code ---------------------------------------------
def test_56_claude_code_through_the_local_door_is_one_claude_code_row():
    _sys("claude", "127.0.0.1", route="/v1/messages")           # Claude Code → the API door, seen by the Mac-wide door
    _sys("claude", "api.anthropic.com", route="/v1/messages")
    receipts.append({"v": 1, "door": "api", "host": "api.anthropic.com", "upstream": "api.anthropic.com",
                     "route": "/v1/messages", "status": 200, "bytes_in": 900, "finds": []})
    d = report.build(1)
    rows = [(t["tool"], t["checked_by"], t["messages"]) for t in d["plain"]["tools"]]
    assert rows == [("Claude Code", "Omna on this Mac", 3)], rows


# --- 57. the status follows what happened -----------------------------------
@pytest.mark.parametrize("row,want", [
    ({"messages": 3, "fields_masked": 0, "uploads_protected": 2, "sent_as_is": 3}, "Masked"),
    ({"messages": 2, "fields_masked": 0, "uploads_protected": 0, "sent_as_is": 2}, "Sent as-is"),
    ({"messages": 0, "fields_masked": 0, "uploads_protected": 0, "sent_as_is": 1}, "Sent as-is"),
    ({"messages": 4, "fields_masked": 0, "uploads_protected": 0, "sent_as_is": 0}, "Checked · nothing found"),
    ({"messages": 4, "fields_masked": 2, "uploads_protected": 0, "sent_as_is": 1}, "Masked"),
])
def test_57_row_status(row, want):
    assert report._row_status(row) == want


# --- 58. Chrome's records count as messages; the top number is the sum -------
def test_58_chrome_sends_and_uploads_count_as_messages():
    nine = [{"entity": "PERSON", "layer": "L3", "risk": "direct_identifier", "action": "tokenized",
             "n": 9, "fp": [f"{i:016x}" for i in range(9)]}]
    _chrome("file", "gemini.google.com", nine)
    # Omna for Chrome's order: the file and choice records, then "sent".
    _chrome("file", "chatgpt.com", EMAIL_FIND)
    _chrome("not_read", "chatgpt.com", note="file-not-masked:pdf", not_read="pdf")
    _chrome("sent_as_is", "chatgpt.com")
    _chrome("sent", "chatgpt.com")
    _sys("Google Chrome", "gemini.google.com", route="/_/BardChatUi/data/batchexecute")
    d = report.build(1)
    p = d["plain"]
    rows = {t["tool"] + " / " + t["checked_by"]: t for t in p["tools"]}
    # One send = one message: the ChatGPT records made within
    # seconds of each other are one send; Gemini's background call is none.
    assert rows["Gemini in Chrome / Omna for Chrome"]["messages"] == 1
    assert rows["ChatGPT in Chrome / Omna for Chrome"]["messages"] == 1
    assert p["messages_checked"] == sum(t["messages"] for t in p["tools"]) == 2


# --- 59. the header and plural words -----------------------------------------
def test_59_today_header_shows_the_date_once_and_counts_read_right():
    _chat()
    receipts.append({"note": "protection-resumed", "door": "control", "off_seconds": 40, "host": ""})
    receipts.append({"note": "protection-paused", "door": "control", "host": ""})
    d = report.build(1)
    page = report.render_html(d)
    today = datetime.now().strftime("%Y-%m-%d")
    assert re.search(rf"Today · {today}, until \d\d:\d\d", page), re.search(r"Today ·[^<]*", page).group(0)
    assert "from" in report.render_html(report.build(7)).split("class=scope")[1][:200]
    for fmt, out in _all_formats(d).items():
        assert "under a minute in total" in out, fmt     # 40 seconds off: never rounded up to "about 1 minute" (B29)
        assert not re.search(r"\b1 (minutes|messages|times|connections|records|secrets|words)\b", out), fmt


# --- 60. badges and headers stay on one line ---------------------------------
def test_60_badges_and_headers_never_wrap():
    css = report._REPORT_CSS
    assert re.search(r"\.pill\{[^}]*white-space:nowrap", css)
    assert re.search(r"\bth\{[^}]*white-space:nowrap", css)


# --- the report page has the SAME five numbered headings as omna.dev/sample-report (owner 2026-12-12) ---
def test_report_has_the_sample_reports_five_headings():
    _chat()
    page = report.render_html(report.build(7))
    heads = ["1 · SCAN — WHAT WE SEE", "2 · PROTECT — SAVES, NOT CITATIONS", "3 · PROVE — THE AUDIT TRAIL",
             "4 · TRUST — WHAT LEAVES THE DEVICE", "5 · SAVE — COMING LATER"]
    pos = [page.find(h) for h in heads]
    assert all(p > 0 for p in pos), pos
    assert pos == sorted(pos)
    for old in ("1 · WHAT WAS USED", "2 · WHAT WAS HIDDEN", "3 · THE PROOF"):
        assert old not in page


# --- owner 2026-12-12: each pause is listed with when it began, when it ended and how long ------------------
def test_report_lists_each_pause_with_start_end_and_length():
    now = datetime.now().astimezone()
    fmt = "%Y-%m-%dT%H:%M:%S%z"
    start = now - timedelta(hours=3)
    end = start + timedelta(hours=2)
    receipts.append({"note": "protection-paused", "door": "control", "host": "", "ts": start.strftime(fmt)})
    receipts.append({"note": "protection-resumed", "door": "control", "host": "", "off_seconds": 7200,
                     "ts": end.strftime(fmt)})
    still = now - timedelta(minutes=10)
    receipts.append({"note": "protection-stopped", "door": "control", "host": "", "ts": still.strftime(fmt)})
    d = report.build(1) if start.date() == now.date() else report.build(7)
    ps = d["pauses"]
    assert [p["how"] for p in ps] == ["Paused", "Stopped"]
    assert ps[0]["seconds"] == 7200 and ps[0]["end"] is not None
    assert ps[1]["end"] is None                                   # still off: no "back on" time
    page = report.render_html(d)
    assert "Protection was off" in page
    assert start.strftime("%H:%M") in page and end.strftime("%H:%M") in page
    assert "2 hours" in page and "not back on" in page.lower()
