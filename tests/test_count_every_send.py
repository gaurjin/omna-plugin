"""Item 50 (owner 2026-12-21): Fields masked = every copy the person sends.
The same email 5 times in one message = 5, sent 20 times in a day = 20. What
Claude re-sends (the chat's history, a retry, its own title request, the
summary after a compact) and a helper agent Claude started = 0. The shapes were
recorded from Claude Code 2.1.354."""

import copy
import json

import pytest

from omna_plugin import cli, dashboard, installping, receipts, report, sites, totals
from omna_plugin.body import mask_body
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

EMAIL = "ana.silva" + "@" + "shop-example.com"
OTHER = "kim.lee" + "@" + "shop-example.com"
SESSION = "1b922a93-fabc-4d80-b50c-4acdf5333d7d"


@pytest.fixture
def pipe(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    monkeypatch.setenv("OMNA_REGISTRY_ENCRYPTION", "off")
    totals._CACHE.update(stamp=None, data=None)
    return Pipeline(MaskingSession())


def user(*texts):
    return {"role": "user", "content": [{"type": "text", "text": t} for t in texts]}


def said(text="ok"):
    return {"role": "assistant", "content": [{"type": "text", "text": text}]}


def claude_code(*messages, session=SESSION, helper=False, **more):
    line = "x-anthropic-billing-header: cc_version=2.1.354.2e2; cc_entrypoint=cli;" + (" cc_is_subagent=true;" if helper else "")
    return {"model": "claude-opus-5-6", "stream": True, "system": [{"type": "text", "text": line}],
            "messages": list(messages), "tools": [{"name": "Read", "input_schema": {"type": "object"}}],
            "metadata": {"user_id": json.dumps({"device_id": "a" * 64, "account_uuid": "", "session_id": session,
                                                "cc_entrypoint": "cli"})}, **more}


def send(pipe, body, status=200, route="/v1/messages", host="api.anthropic.com", door="api"):
    before = copy.deepcopy(body)
    masked, stats = pipe.mask_json(body)
    assert body == before
    assert EMAIL not in json.dumps(masked) and OTHER not in json.dumps(masked), "still hidden, counted or not"
    pipe.receipt(door=door, route=route, host=host, status=status, stats=stats, nbytes=100, ms=1, stream=True,
                 app=None, note=None, session_id=None)


def everywhere():
    """The number on every screen; they must all agree."""
    recs = receipts.tail(0)
    day = recs[-1]["ts"][:10]
    seen = {
        "menu bar": totals.read()["fields_masked"],
        "status": cli.today_counts()[2],
        "report": report.plain(recs, (True, 0))["fields_masked"],
        "report by kind": sum(receipts.details_once(recs).values()),
        "report by layer": sum(receipts.details_once(recs, by="layer").values()),
        "omna.dev": sum(installping.daily_usage({day})[day].values()),
    }
    assert len(set(seen.values())) == 1, seen
    return seen["report"]


def test_same_email_in_20_messages_of_one_chat_is_20(pipe):
    chat = []
    for i in range(20):
        chat.append(user(f"message {i}: write to {EMAIL}"))
        send(pipe, claude_code(*chat))
        chat.append(said(f"I wrote to {EMAIL}"))
    assert everywhere() == 20


def test_same_email_5_times_in_one_message_is_5(pipe):
    send(pipe, claude_code(user(" and ".join([EMAIL] * 5))))
    assert everywhere() == 5


def test_two_equal_paragraphs_in_one_message_both_count(pipe):
    send(pipe, claude_code(user(f"to {EMAIL}", f"to {EMAIL}")))
    assert everywhere() == 2


def test_a_retry_adds_nothing(pipe):
    body = claude_code(user(f"write to {EMAIL}"))
    send(pipe, body, status=529)
    body["messages"][0]["content"][0]["cache_control"] = {"type": "ephemeral"}
    send(pipe, body)
    assert everywhere() == 1


def test_a_message_stopped_and_followed_by_another_counts_once_each(pipe):
    """Escape before any answer: Claude Code sends both messages next time."""
    send(pipe, claude_code(user(f"write to {EMAIL}")))
    send(pipe, claude_code(user(f"write to {EMAIL}", f"no, to {OTHER}")))
    assert everywhere() == 2


def test_a_helper_agent_adds_nothing(pipe):
    send(pipe, claude_code(user(f"write to {EMAIL}")))
    send(pipe, claude_code(user(f"find the invoice of {OTHER}"), helper=True))
    assert everywhere() == 1


def test_what_the_agent_reads_counts_once(pipe):
    chat = [user("read the file"), {"role": "assistant", "content": [
        {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "/x"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": f"{EMAIL}\n{EMAIL}"}]}]
    send(pipe, claude_code(*chat))
    send(pipe, claude_code(*chat, said(), user("thanks")))
    assert everywhere() == 2


def test_claude_codes_own_title_request_adds_nothing(pipe):
    title = claude_code(user(f"<session>\nwrite to {EMAIL}\n</session>\n\nWrite the title"), tools=[], output_config={
        "format": {"type": "json_schema", "schema": {"type": "object", "properties": {"title": {"type": "string"}}}}})
    send(pipe, title)
    send(pipe, claude_code(user(f"write to {EMAIL}")))
    assert everywhere() == 1


def test_the_summary_after_a_compact_adds_nothing(pipe):
    send(pipe, claude_code(user(
        f"This session is being continued from a previous conversation that ran out of context. They wrote to {EMAIL}.",
        f"now write to {OTHER}")))
    assert everywhere() == 1


def test_a_new_chat_with_the_same_words_counts_again(pipe):
    for s in (SESSION, SESSION.replace("1b", "2c")):
        send(pipe, claude_code(user(f"write to {EMAIL}"), session=s))
    assert everywhere() == 2


def test_a_program_of_the_person_sending_the_same_request_20_times_is_20(pipe):
    for _ in range(20):
        send(pipe, {"model": "m", "messages": [{"role": "user", "content": f"write to {EMAIL}"}]})
    assert everywhere() == 20


@pytest.mark.parametrize("old, new", [
    ([{"role": "user", "content": "a " + EMAIL}, {"role": "assistant", "content": EMAIL}], {"role": "user", "content": "b " + EMAIL}),
    ([{"type": "message", "role": "user", "content": [{"type": "input_text", "text": EMAIL}]},
      {"type": "function_call", "name": "x", "arguments": json.dumps({"to": EMAIL}), "call_id": "c"}],
     {"type": "function_call_output", "call_id": "c", "output": EMAIL}),
])
def test_other_tools_history_adds_nothing(pipe, old, new):
    key = "input" if "type" in new else "messages"
    send(pipe, {"model": "m", key: [*old, new]}, route="/v1/responses", host="api.openai.com")
    assert everywhere() == 1


def test_geminis_history_adds_nothing(pipe):
    turn = [{"role": "user", "parts": [{"text": EMAIL}]}, {"role": "model", "parts": [{"text": EMAIL}]},
            {"role": "user", "parts": [{"text": "again " + EMAIL}]}]
    send(pipe, {"contents": turn}, route="/v1beta/x", host="generativelanguage.googleapis.com")
    send(pipe, {"project": "p", "model": "m", "request": {"contents": turn}}, route="/v1/x", host="cloudcode-pa.googleapis.com")
    assert everywhere() == 2


def test_a_websites_own_side_request_adds_nothing(pipe):
    """claude.ai asks for a chat title with the typed words in a second request."""
    _, stats = pipe.mask_text(f"write to {EMAIL}")
    for route in ("/api/organizations/1/chat_conversations/2/title", "/api/organizations/1/chat_conversations/2/completion"):
        pipe.receipt(door="system", route=route, host="claude.ai", status=200, stats=stats, nbytes=9, ms=1, stream=False,
                     app="Safari", note=None, session_id=None)
    assert everywhere() == 1


def test_records_made_before_1_21_are_counted_as_before(pipe):
    f = {"entity": "EMAIL", "layer": "L1", "risk": "high", "action": "tokenized", "n": 1, "fp": ["ab" * 8]}
    for _ in range(3):
        receipts.append({"product": "curl", "door": "api", "route": "/v1/messages", "finds": [f], **receipts.totals_of([f])})
    assert everywhere() == 1


def test_the_live_page_agrees(pipe):
    send(pipe, claude_code(user(f"{EMAIL} {EMAIL}")))
    send(pipe, claude_code(user(f"{EMAIL} {EMAIL}"), said(), user(EMAIL)))
    assert sum(dashboard.snapshot()["by_kind"].values()) == everywhere() == 3


# ---- found by the fresh review, 2026-12-22

def test_a_website_that_carries_the_message_twice_counts_it_once(pipe):
    """Perplexity: query_str + dsl_query; Poe: query + fullChatInput (recorded 2026-12-05)."""
    for host, route, body in (
        ("www.perplexity.ai", "/rest/sse/perplexity_ask", {"params": {"dsl_query": f"to {EMAIL} {EMAIL}"}, "query_str": f"to {EMAIL} {EMAIL}"}),
        ("poe.com", "/api/gql_POST", {"variables": {"query": f"to {EMAIL} {EMAIL}", "fullChatInput": f"to {EMAIL} {EMAIL}"}}),
    ):
        with pipe.session.sending_to(sites.site_of(host)):
            send(pipe, body, route=route, host=host, door="system")
    assert everywhere() == 4


def test_the_dashboard_cards_and_the_text_report_use_the_same_rule(pipe):
    card = "4111 1111 " + "1111 1111"
    chat = []
    for i in range(5):
        chat += [user(f"message {i} to {EMAIL}" + (f" card {card}" if i == 0 else "")), said()]
        send(pipe, claude_code(*chat[:-1]))
    assert everywhere() == 6
    d, r = dashboard.snapshot(), report.build()
    html = dashboard.render(d)
    assert '<b class="ok">6</b><span>personal values masked' in html
    assert d["validated"] == r["validated"] == 1, "the card was sent once"
    assert r["pii_caught"] == 6 and sum(r["by_kind"].values()) == 6 and sum(r["by_layer"].values()) == 6
    assert "6 personal values masked" in report.render_text(r) and "occurrences" not in report.render_text(r)
    assert report.merge([report.share(r)])["company"]["pii_caught"] == 6


def test_a_program_that_starts_the_ais_answer_still_counts(pipe):
    send(pipe, {"model": "m", "messages": [{"role": "user", "content": EMAIL}, {"role": "assistant", "content": "{"}]})
    assert everywhere() == 1


def test_an_uploaded_chat_export_counts_every_copy(pipe):
    data = json.dumps({"model": "m", "messages": [{"role": "user", "content": EMAIL}, {"role": "assistant", "content": OTHER}]}).encode()
    out, stats = pipe.mask_file(data, "application/json")
    assert EMAIL.encode() not in out
    pipe.receipt(door="system", route="/upload", host="chatgpt.com", status=200, stats=stats, nbytes=9, ms=1, stream=False,
                 app="Safari", note=None, session_id=None)
    assert everywhere() == 2


def test_a_helper_agents_report_adds_nothing(pipe):
    call = {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Agent", "input": {"prompt": "look"}}]}
    chat = [user("look"), call, {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": f"found {EMAIL}"}]}]
    send(pipe, claude_code(*chat))
    send(pipe, claude_code(*chat, said(), user(
        f"<system-reminder>\n[SYSTEM NOTIFICATION - NOT USER INPUT]\n<task-notification>found {OTHER}</task-notification>\n</system-reminder>",
        f"write to {OTHER}")))
    assert everywhere() == 1


def test_the_same_message_as_plain_text_is_the_same_message(pipe):
    send(pipe, claude_code(user(f"to {EMAIL}")))
    send(pipe, claude_code({"role": "user", "content": f"to {EMAIL}"}))
    assert everywhere() == 1


@pytest.mark.parametrize("odd", [["x"], {"a": 1}, 7, None])
@pytest.mark.parametrize("field", ["id", "name", "tool_use_id", "type", "role"])
def test_counting_never_stops_the_hiding(pipe, field, odd):
    """A malformed tool id made the count crash, and the request went out
    unhidden (fresh review 2026-12-22)."""
    call = {"type": "tool_use", "id": "t1", "name": "Agent", "input": {}}
    result = {"type": "tool_result", "tool_use_id": "t1", "content": f"mail {EMAIL}"}
    turns = [user("go"), {"role": "assistant", "content": [call]}, {"role": "user", "content": [result]}]
    (call if field in ("id", "name") else turns[2] if field == "role" else result)[field] = odd
    out = pipe.mask_bytes(json.dumps(claude_code(*turns)).encode(), "application/json")
    assert out.refused is None and EMAIL.encode() not in out.body


def test_the_same_word_file_sent_three_times_counts_three_times(pipe):
    """Code review of 1.21: from the second time the file came from a memory that held no finds."""
    import base64

    import test_office

    data = base64.b64encode(test_office.docx()).decode()
    got = []
    for _ in range(3):
        _, stats = pipe.mask_json({"model": "m", "messages": [{"role": "user", "content": [
            {"type": "file", "file": {"filename": "a.docx", "file_data": "data:application/octet-stream;base64," + data}}]}]})
        got.append(len(receipts.sent_of(stats.finds if stats.sent is None else stats.sent)))
    assert got[0] > 0 and got == [got[0]] * 3


@pytest.mark.parametrize("host,route", [
    ("chatgpt.com", "/backend-api/codex/responses"), ("api.anthropic.com", "/v1/complete"),
    ("api.anthropic.com", "/v1/chat/completions"), ("api.anthropic.com", "/v1/sessions/s_1/events")])
def test_a_send_through_the_mac_wide_door_counts(pipe, host, route):
    """Code review of 1.21: hidden, but Fields masked stayed 0."""
    send(pipe, {"model": "m", "messages": [{"role": "user", "content": f"write to {EMAIL}"}]},
         host=host, route=route, door="system")
    assert receipts.tail(0)[-1]["sent"], route


def test_a_word_file_in_the_chats_history_is_not_read_again(pipe, monkeypatch):
    """Fresh review of 1.21: a big file made every later turn seconds slower."""
    import base64

    import test_office

    file = {"role": "user", "content": [{"type": "document", "source": {
        "type": "base64", "media_type": "application/octet-stream", "data": base64.b64encode(test_office.docx()).decode()}}]}
    first = pipe.mask_json(claude_code(file))[1]
    assert first.sent
    seen = []
    real = pipe.session.mask_text
    monkeypatch.setattr(pipe.session, "mask_text", lambda t, **k: (seen.append(t), real(t, **k))[1])
    later = pipe.mask_json(claude_code(file, said(), user("thanks")))[1]
    assert not later.sent and "thanks" in seen
    assert not [t for t in seen if t not in ("thanks", "ok")], seen
