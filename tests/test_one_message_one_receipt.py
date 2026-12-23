"""1 message you send = 1 receipt line (owner 2026-12-22, open item 53). What an
agent and its helpers read for a message belongs to that message; a web page
counts 0; the old chat sent again counts 0 and is written down as duplicates.
The shapes were recorded from Claude Code 2.1.355 (which sends only the new part
of a chat: "thread": continue) and Codex 0.179 on 2026-12-22."""

import json

import pytest

from omna_plugin import receipts, turns  # noqa: E402
from test_count_every_send import EMAIL, OTHER, claude_code, everywhere, pipe, said, send, user  # noqa: F401

THIRD = "raj.patel" + "@" + "shop-example.com"
MID = "The user sent a new message while you were working:\n"


def cc(pipe, *messages, prompt="p1", agent=None, parent=None, origin="sdk", prev="msg_0", tools=(), chat="1b922a93-fabc-4d80-b50c-4acdf5333d7d"):
    """One request of Claude Code 2.1.355, then the tools the AI's answer calls."""
    body = claude_code(*messages, session=chat, thread={"type": "continue", "previous_message_id": prev})
    body["system"][0]["text"] = (
        "x-anthropic-billing-header: cc_version=2.1.355.4ab; cc_entrypoint=cli;" + (" cc_is_subagent=true;" if agent else "")
        + f" cc_prompt_id={prompt};" + ("" if agent else f" cc_turn_origin={origin};"))
    head = {"x-claude-code-session-id": chat, "x-claude-code-prompt-id": prompt}
    if agent:
        head["x-claude-code-agent-id"] = agent
    if parent:
        head["x-claude-code-parent-agent-id"] = parent
    with turns.headers(head):
        masked, stats = pipe.mask_json(body)
    for v in (EMAIL, OTHER, THIRD):
        assert v not in json.dumps(masked), "always hidden, counted or not"
    watch = pipe.reply_watcher(stats)
    for id_, name in tools:
        start = json.dumps({"type": "content_block_start", "index": 1, "content_block": {
            "type": "tool_use", "id": id_, "name": name, "input": {}}})
        raw = f"event: content_block_start\ndata: {start}\n\n".encode()
        watch(raw[:40]), watch(raw[40:])          # a reply arrives in pieces
    pipe.receipt(door="api", route="/v1/messages", host="api.anthropic.com", status=200, stats=stats, nbytes=9, ms=1,
                 stream=True, app=None, note=None, session_id=chat)
    return masked


def result(id_, text, **more):
    return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": id_, "content": text, **more}]}


def lines():
    """{message: {where it came from: how many}}, in the order they were sent."""
    out = {}
    for r in receipts.tail(0):
        if r.get("msg"):
            out.setdefault(r["msg"], {})
        for f in r["sent"]:
            line = out.setdefault(f.get("msg") or r["msg"], {})
            line[f["from"]] = line.get(f["from"], 0) + f["n"]
    return list(out.values())


def again():
    return sum(n for r in receipts.tail(0) for n in (r.get("again") or {}).values())


# ---- the owner's table, in the numbers flowchart

def test_row_1_typed_5_times_is_one_receipt_with_5(pipe):
    cc(pipe, user(" ".join([EMAIL] * 5)))
    assert lines() == [{"typed": 5}] and everywhere() == 5


def test_row_2_a_file_the_agent_reads_is_on_the_same_receipt(pipe):
    cc(pipe, user(f"write to {EMAIL}"), tools=[("t1", "Read")])
    cc(pipe, result("t1", OTHER), prev="msg_1")
    assert lines() == [{"typed": 1, "file": 1}] and everywhere() == 2


def test_row_3_a_file_a_helper_reads_counts_on_the_same_receipt(pipe):
    cc(pipe, user("look"), tools=[("t1", "Agent")])
    cc(pipe, user(f"find {EMAIL}"), agent="a1", tools=[("h1", "Read")])           # the AI wrote this, not the person
    cc(pipe, result("h1", f"{EMAIL} {OTHER} {THIRD}"), agent="a1", prev="msg_h1")
    cc(pipe, result("t1", [{"type": "text", "text": f"found {EMAIL}"}]), prev="msg_1")
    assert lines() == [{"helper": 3}] and everywhere() == 3
    assert again() == 2, "the helper's order and its report repeat what is already counted or the AI wrote"


def test_row_4_the_old_chat_again_is_duplicates_only(pipe):
    chat = [user(" ".join([EMAIL] * 5))]
    cc(pipe, *chat)
    cc(pipe, *chat, said(), user("thanks"), prompt="p2")
    assert lines() == [{"typed": 5}, {}] and everywhere() == 5 and again() == 5
    assert receipts.tail(0)[-1]["again"] == {"EMAIL": 5}


@pytest.mark.parametrize("tool", ["WebFetch", "WebSearch", "mcp__claude-in-chrome__get_page_text", "mcp__playwright__browser_snapshot"])
@pytest.mark.parametrize("agent", [None, "a1"])
def test_row_5_a_web_page_is_nothing(pipe, tool, agent):
    cc(pipe, user("look"), agent=agent, tools=[("t1", tool)])
    cc(pipe, result("t1", f"contact {EMAIL}"), agent=agent, prev="msg_1")
    cc(pipe, user("look"), said(), result("t1", f"contact {EMAIL}"), said(), user("ok"), agent=agent, prompt="p1")
    assert everywhere() == 0 and again() == 0


def test_row_5_claude_codes_own_reading_of_the_page_is_nothing(pipe):
    """WebFetch hands the page to a small model in a request of its own."""
    cc(pipe, user(f"\nWeb page content:\n---\ncontact {EMAIL}"))
    assert everywhere() == 0 and again() == 0


def test_row_6_gmail_names_the_app(pipe):
    cc(pipe, user("read my mail"), tools=[("t1", "mcp__claude_ai_Gmail__get_thread"), ("t2", "mcp__acme-crm__find")])
    cc(pipe, result("t1", EMAIL), result("t2", OTHER), prev="msg_1")
    assert lines() == [{"Gmail": 1, "app": 1}] and everywhere() == 2


# ---- which message (the 9 live recordings)

def test_a_helper_still_working_when_the_next_message_is_sent(pipe):
    cc(pipe, user(f"one {EMAIL}"), tools=[("t1", "Agent")])
    cc(pipe, user("go"), agent="a1", tools=[("h1", "Read")])
    cc(pipe, user(f"two {OTHER}"), prompt="p2", prev="msg_2")
    cc(pipe, result("h1", f"{THIRD} {THIRD}"), agent="a1", prev="msg_h1")
    assert lines() == [{"typed": 1, "helper": 2}, {"typed": 1}]


def test_a_helpers_own_helper(pipe):
    cc(pipe, user("one"), tools=[("t1", "Agent")])
    cc(pipe, user("go"), agent="a1", tools=[("h1", "Agent")])
    cc(pipe, user("go"), agent="a2", parent="a1", tools=[("h2", "Read")])
    cc(pipe, user("two"), prompt="p2", prev="msg_2")
    cc(pipe, result("h2", EMAIL), agent="a2", parent="a1", prev="msg_h2")
    assert lines() == [{"helper": 1}, {}]


def test_a_message_typed_while_the_agent_works_is_its_own_line(pipe):
    """Claude Code sends it with the first message's id, next to a tool's result."""
    cc(pipe, user("one"), tools=[("t1", "Read"), ("t2", "Agent")])
    both = result("t1", EMAIL)
    both["content"].append({"type": "text", "text": MID + f"also {OTHER}"})
    cc(pipe, both, prev="msg_1", tools=[("t3", "Read"), ("t4", "Agent")])
    cc(pipe, user("go"), agent="a1", tools=[("h1", "Read")])        # started for message one, first heard of now
    cc(pipe, user("go"), agent="a2", tools=[("h2", "Read")])
    cc(pipe, result("t3", THIRD), prev="msg_2")
    cc(pipe, result("h1", EMAIL), agent="a1", prev="msg_h1")
    cc(pipe, result("h2", f"{OTHER} {OTHER}"), agent="a2", prev="msg_h2")
    assert lines() == [{"file": 1, "helper": 1}, {"typed": 1, "file": 1, "helper": 2}]


def test_the_notice_that_a_helper_finished_is_not_a_message(pipe):
    note = "<system-reminder>\n[SYSTEM NOTIFICATION - NOT USER INPUT]\n" + f"found {EMAIL}</system-reminder>"
    cc(pipe, user("one"))
    cc(pipe, user(note), prompt="p9", origin="task_notification", prev="msg_1", tools=[("t1", "Read")])
    cc(pipe, result("t1", OTHER), prompt="p9", origin="task_notification", prev="msg_2")
    assert lines() == [{"file": 1}] and again() == 1


def test_the_same_words_sent_20_times_are_20_messages(pipe):
    """Only the new part is sent, so every message stands at the same place."""
    for i in range(20):
        cc(pipe, user(f"write to {EMAIL}"), prompt=f"p{i}", prev=f"msg_{i}")
    assert lines() == [{"typed": 1}] * 20 and everywhere() == 20


def test_a_retry_of_a_message_is_the_same_message(pipe):
    for _ in range(2):
        cc(pipe, user(f"write to {EMAIL}"))
    cc(pipe, user("before"), said(), user(f"write to {EMAIL}"))       # the thread was lost: the whole chat again
    assert lines() == [{"typed": 1}]


def test_two_chats_at_once_do_not_mix(pipe):
    other = "2c922a93-fabc-4d80-b50c-4acdf5333d7d"
    cc(pipe, user("one"), tools=[("t1", "Read")])
    cc(pipe, user("two"), chat=other, prompt="p2", tools=[("t2", "Read")])
    cc(pipe, result("t1", EMAIL), prev="msg_1")
    cc(pipe, result("t2", f"{OTHER} {OTHER}"), chat=other, prompt="p2", prev="msg_2")
    assert lines() == [{"file": 1}, {"file": 2}]


# ---- Codex

def codex(pipe, *items, turn="r1", thread="th0", parent=None, prev=None, calls=()):
    meta = {"session_id": "s1", "thread_id": thread, "turn_id": turn if not parent else "x" + thread, "root_turn_id": turn}
    if parent:
        meta |= {"parent_turn_id": turn, "x-codex-parent-thread-id": parent, "x-openai-subagent": "collab_spawn"}
    body = {"type": "response.create", "model": "gpt-5.6-terra", "input": list(items), "client_metadata": meta}
    if prev:
        body["previous_response_id"] = prev
    masked, stats = pipe.mask_ws_message(json.dumps(body), agent=True)
    assert not [v for v in (EMAIL, OTHER, THIRD) if v in masked]
    watch = pipe.reply_watcher(stats)
    for id_, name in calls:
        watch(json.dumps({"type": "response.output_item.done", "item": {"type": "function_call", "call_id": id_, "name": name, "arguments": "{}"}}).encode())
    pipe.receipt(door="api", route="/v1/responses", host="chatgpt.com", status=101, stats=stats, nbytes=0, ms=1, stream=True,
                 app=None, note="websocket", session_id=None)


def says(text):
    return {"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}


def output(id_, text):
    return {"type": "function_call_output", "call_id": id_, "output": text}


def test_codex_a_helper_belongs_to_the_message_that_started_it(pipe):
    codex(pipe, says("<environment_context>\n  <cwd>/x</cwd>\n</environment_context>"), says(f"one {EMAIL}"), calls=[("c1", "spawn_agent")])
    codex(pipe, {"type": "agent_message", "content": [{"type": "input_text", "text": f"NEW_TASK {EMAIL}"}]}, thread="th1", parent="th0")
    codex(pipe, says("two"), turn="r2", prev="resp_1")
    codex(pipe, output("h1", [{"type": "input_text", "text": f"{OTHER} {THIRD}"}]), thread="th1", parent="th0", prev="resp_h1")
    codex(pipe, output("c2", OTHER), turn="r2", prev="resp_2")
    assert lines() == [{"typed": 1, "helper": 2}, {"file": 1}] and everywhere() == 4


def test_codex_a_message_typed_while_it_works(pipe):
    codex(pipe, says("one"), calls=[("c1", "exec")])
    codex(pipe, output("c1", EMAIL), says(f"also {OTHER}"), prev="resp_1")
    codex(pipe, output("c2", f"{THIRD} {THIRD}"), prev="resp_2")
    assert lines() == [{"file": 1}, {"typed": 1, "file": 2}]


# ---- tools that say nothing about who is asking

def test_another_agents_file_is_on_the_line_of_the_message_before_it(pipe):
    first = [{"role": "user", "content": f"one {EMAIL}"}]
    call = {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]}
    web = {"role": "assistant", "tool_calls": [{"id": "c2", "type": "function", "function": {"name": "web_search", "arguments": "{}"}}]}
    chat = [*first]
    for more in ([], [call, {"role": "tool", "tool_call_id": "c1", "content": OTHER}],
                 [web, {"role": "tool", "tool_call_id": "c2", "content": THIRD}], [said(), {"role": "user", "content": f"two {EMAIL}"}]):
        chat += more
        send(pipe, {"model": "m", "messages": list(chat)}, route="/v1/chat/completions", host="api.openai.com")
    assert lines() == [{"typed": 1, "file": 1}, {"typed": 1}] and everywhere() == 3


@pytest.mark.parametrize("head", [{}, {"x-claude-code-prompt-id": "\x00" * 9}, {"x-codex-turn-metadata": "{not json"}, {"x-codex-turn-metadata": "[1]"}])
def test_odd_ids_never_stop_the_hiding(pipe, head):
    with turns.headers(head):
        out = pipe.mask_bytes(json.dumps({"model": "m", "input": [says(EMAIL)], "client_metadata": [1], "metadata": 7}).encode(), "application/json")
    assert out.refused is None and EMAIL.encode() not in out.body


def test_receipts_say_nothing_about_the_chat_itself(pipe):
    """The ids of the chat, the message and the helper stay out of the record."""
    cc(pipe, user(EMAIL), prompt="prompt-id-1", agent="agent-id-1")
    raw = json.dumps(receipts.tail(0)[-1])
    assert "prompt-id-1" not in raw and "agent-id-1" not in raw and EMAIL not in raw


# ---- the Mac-wide door (how Claude Code and Codex really go out)

def door_flow(pipe, path, host="api.anthropic.com", body=None, **head):
    from mitmproxy.test import tflow, tutils

    from omna_plugin.policy import Policy
    from omna_plugin.system_door import OmnaAddon

    flow = tflow.tflow(req=tutils.treq(host=host, method=b"POST", path=path, content=json.dumps(body or {}).encode()),
                       resp=tutils.tresp())
    flow.request.headers.update({"content-type": "application/json", "accept-encoding": "gzip, br", **head})
    return OmnaAddon(pipe, Policy.load(), door="system", resolver=lambda _c: "claude"), flow


@pytest.mark.parametrize("restore", [False, True])
async def test_the_mac_wide_door_learns_a_web_pages_tool(pipe, monkeypatch, restore):
    """Found live: with Restore on reply off the answer came compressed, the
    tool's name could not be read, and the page counted."""
    from omna_plugin.system_door import OmnaAddon

    monkeypatch.setattr(OmnaAddon, "_restore_switch", lambda self: restore)
    addon, flow = door_flow(pipe, b"/v1/messages", body=claude_code(user("look")))
    answer, flow.response = flow.response, None
    addon.requestheaders(flow)
    await addon.request(flow)
    flow.response = answer
    assert flow.request.headers["accept-encoding"] == "identity"
    flow.response.headers["content-type"] = "text/event-stream"
    addon.responseheaders(flow)
    call = {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t1", "name": "WebFetch", "input": {}}}
    raw = b"event: content_block_start\ndata: " + json.dumps(call).encode() + b"\n\n"
    out = flow.response.stream(raw)
    assert json.loads((out if isinstance(out, bytes) else b"".join(out)).split(b"data: ")[1]) == call, "the reply goes on as it came"
    assert pipe.session.turns.came_from("t1") == "web"


async def test_codex_on_one_open_line_gets_a_receipt_per_request(pipe):
    from mitmproxy.test import tflow

    addon, flow = door_flow(pipe, b"/backend-api/codex/responses", host="chatgpt.com")
    flow.websocket = tflow.twebsocketflow().websocket
    flow.websocket.messages.clear()

    async def client(turn, *items):
        from mitmproxy.websocket import WebSocketMessage
        meta = {"session_id": "s1", "thread_id": "s1", "root_turn_id": turn}
        text = json.dumps({"type": "response.create", "model": "m", "input": list(items), "client_metadata": meta})
        flow.websocket.messages.append(WebSocketMessage(1, True, text.encode()))
        await addon.websocket_message(flow)
        assert EMAIL not in flow.websocket.messages[-1].text

    await client("r1", says(f"one {EMAIL}"))
    assert lines() == [{"typed": 1}], "written while the line is still open"
    await client("r2", says("two"))
    addon.websocket_end(flow)
    assert lines() == [{"typed": 1}, {}] and len(receipts.tail(0)) == 2 and everywhere() == 1


# ---- found by the fresh reviewer, 2026-12-22

@pytest.mark.parametrize("tool", ["fetch", "mcp__fetch__fetch", "web_run", "read_url_content", "fetch_url", "mcp__firecrawl__scrape"])
def test_row_5_other_agents_web_tools(tool):
    assert turns.Turns().came_from("t1", tool) == "web"


@pytest.mark.parametrize("tool", ["Read", "Bash", "read_file", "curl_notes", "mcp__crm__fetch_customer"])
def test_tools_that_read_your_own_things_still_count(tool):
    assert turns.Turns().came_from("t1", tool) in ("file", "app")


def test_an_odd_reply_never_breaks_the_reply():
    feed = turns.reply_watcher(turns.Turns(), turns.Ids(), "")
    deep = b'{"type":"tool_use","content":' + b"[" * 200_000 + b"]" * 200_000 + b"}"
    feed(b"data: " + deep + b"\n")
    feed(b'data: {"item":{"type":"function_call","name":[1],"call_id":{}}}\n')
    assert turns._dict("[" * 200_000) == {}


def test_ai_messages_checked_counts_the_messages_you_send(pipe):
    """The numbers flowchart: 1 message you send = 1, on every screen, however
    often the agent and its helpers go to the AI for it."""
    from omna_plugin import cli, dashboard, report

    def everywhere_messages():
        live = dashboard.live(days=7)["plain"]["tools"]
        return {cli.today_counts()[0], report.build(1)["plain"]["messages_checked"], sum(t["messages"] for t in live)}

    cc(pipe, user(f"one {EMAIL}"), tools=[("t1", "Read"), ("t2", "Agent")])
    cc(pipe, result("t1", OTHER), prev="msg_1")
    cc(pipe, user("go"), agent="a1", tools=[("h1", "Read")])
    cc(pipe, result("h1", THIRD), agent="a1", prev="msg_h1")
    assert everywhere_messages() == {1}
    cc(pipe, user("two"), prompt="p2", prev="msg_2")
    assert everywhere_messages() == {2}
    # Receipts from before 1.21 do not say which message they belong to: counted as before.
    for _ in range(2):
        old = {k: v for k, v in receipts.tail(0)[0].items() if k not in ("msg", "sent", "prev", "hash", "ts")}
        receipts.append(old)
    assert everywhere_messages() == {4}


@pytest.mark.parametrize("tool,name", [("mcp__gmail__read", "Gmail"), ("gmail_search", "Gmail"), ("mcp__slack__history", "Slack"), ("mcp__acme-crm__find", "app"), ("read_file", "file")])
def test_row_6_apps_people_know_are_named(tool, name):
    assert turns.Turns().came_from("t1", tool) == name


# ---- found by the security review, 2026-12-22

@pytest.mark.parametrize("start", ["Web page content:\n", "This session is being continued from a previous conversation"])
def test_a_file_cannot_talk_its_way_out_of_the_count(pipe, start):
    cc(pipe, user("look"), tools=[("t1", "Read")])
    cc(pipe, result("t1", f"{start} {EMAIL}"), prev="msg_1")
    assert lines() == [{"file": 1}] and everywhere() == 1


def test_the_receipt_does_not_hold_the_chats_own_id(pipe):
    cc(pipe, user(EMAIL), chat="my-chat-id-0001")
    cc(pipe, user("two"), chat="my-chat-id-0001", prompt="p2")
    a, b = receipts.tail(0)
    assert "my-chat-id-0001" not in json.dumps([a, b]) and a["session"] == b["session"]


def test_a_reply_with_no_line_end_costs_little():
    import time
    feed, t = turns.reply_watcher(turns.Turns(), turns.Ids(), ""), time.perf_counter()
    for _ in range(20_000):
        feed(b"x" * 100)
    assert time.perf_counter() - t < 1


# ---- found by /code-review, 2026-12-22

def messages():
    from omna_plugin import cli, receipts_page, report
    receipts_page._state.update(home=None, views={})
    page = receipts_page.snapshot(1)
    shown = {cli.today_counts()[0], report.build(1)["plain"]["messages_checked"], page["total"]["messages"]}
    assert len(shown) == 1, shown
    assert sum(len(h.get("lines", [])) for d in page["groups"] for h in d.get("groups", [])) == shown.copy().pop(), "a line for each, no more"
    return shown.pop()


def openai(pipe, *messages_):
    send(pipe, {"model": "m", "messages": list(messages_)}, route="/v1/chat/completions", host="api.openai.com")


def test_claude_codes_title_request_is_not_a_message(pipe):
    send(pipe, claude_code(user(f"<session>\nwrite to {EMAIL}\n</session>\n\nWrite the title"), tools=[]))
    cc(pipe, user(f"write to {EMAIL}"))
    assert messages() == 1 and everywhere() == 1


def test_a_moved_cache_mark_does_not_split_a_message(pipe):
    def body(first, *more):
        return {"model": "claude-x", "max_tokens": 9, "messages": [{"role": "user", "content": first}, *more]}
    mark = {"type": "text", "text": "read it", "cache_control": {"type": "ephemeral"}}
    call = {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "read_file", "input": {}}]}
    send(pipe, body([mark]))
    send(pipe, body([{"type": "text", "text": "read it"}], call, result("t1", EMAIL)))
    send(pipe, body("read it", call, result("t1", EMAIL), {**call, "content": [{**call["content"][0], "id": "t2"}]}, result("t2", OTHER)))
    assert messages() == 1 and lines() == [{"file": 2}]


def test_a_message_that_starts_with_a_tag_or_is_only_a_picture_is_a_message(pipe):
    chat = [{"role": "user", "content": f"one {EMAIL}"}]
    openai(pipe, *chat)
    chat += [{"role": "assistant", "content": "ok"}, {"role": "user", "content": f"<div>{OTHER}</div> why is this not centred?"}]
    openai(pipe, *chat)
    assert messages() == 2 and lines() == [{"typed": 1}, {"typed": 1}]
    chat += [{"role": "assistant", "content": "ok"}, {"role": "user", "content": [{"type": "file", "file": {"file_id": "f1"}}]}]
    openai(pipe, *chat)
    assert messages() == 3
    chat += [{"role": "assistant", "content": "ok"}, {"role": "user", "content": "<environment_context>\n  <cwd>/x</cwd>\n</environment_context>"}]
    openai(pipe, *chat)
    assert messages() == 3, "an app's own note is not a message"


def test_an_old_tool_call_is_not_typed_again(pipe):
    call = {"role": "assistant", "content": [{"type": "text", "text": "ok"}], "tool_calls": [
        {"id": "c1", "type": "function", "function": {"name": "send", "arguments": json.dumps({"to": EMAIL})}}]}
    for n in range(3):
        openai(pipe, {"role": "user", "content": "go"}, call, {"role": "tool", "tool_call_id": "c1", "content": "done"},
               *[x for i in range(n) for x in ({"role": "assistant", "content": "ok"}, {"role": "user", "content": f"more {i}"})])
    assert everywhere() == 0


@pytest.mark.parametrize("tool,source", [("mcp__claude_ai_Firecrawl__scrape", "web"), ("mcp__claude_ai_Google_Drive__fetch", "Google Drive"),
                                         ("mcp__claude_ai_Gmail__get_thread", "Gmail"), ("mcp__gmail__fetch", "Gmail")])
def test_a_web_page_through_a_connector_is_a_web_page(tool, source):
    assert turns.Turns().came_from("t1", tool) == source


# ---- recorded from Claude Code 2.1.357, 2026-12-22: two typed messages showed as 6

@pytest.mark.parametrize("words", [
    "Current state: working (for 0m)\nTool calls so far: none\nUser's most recent message: write to {}",
    "[SUGGESTION MODE: Suggest what the user might naturally type next into Claude Code.] {}"])
def test_claude_codes_own_requests_are_not_messages(pipe, words):
    cc(pipe, user(f"write to {EMAIL}"))
    with turns.headers({"x-claude-code-request-class": "auxiliary"}):
        send(pipe, claude_code(user(words.format(EMAIL))))
    assert messages() == 1 and everywhere() == 1


def test_claude_codes_own_reading_of_a_page_stays_a_web_page(pipe):
    cc(pipe, user("open it"))
    with turns.headers({"x-claude-code-request-class": "auxiliary"}):
        send(pipe, claude_code(user(f"Web page content:\n---\n{EMAIL}"), tools=[]))
    assert messages() == 1 and everywhere() == 0 and again() == 0


@pytest.mark.parametrize("origin,words", [
    ("peer", "Another Claude session sent a message:\n<agent-message from=\"a47\">found {}</agent-message>"),
    ("task-notification", "[SYSTEM NOTIFICATION - NOT USER INPUT]\nfound {}")])
def test_a_helpers_report_is_not_a_message(pipe, origin, words):
    cc(pipe, user("one"))
    cc(pipe, user(words.format(EMAIL)), prompt="p9", origin=origin, prev="msg_1")
    assert messages() == 1 and everywhere() == 0


# ---- found by the fresh reviewer, 2026-12-22: words the person really typed

@pytest.mark.parametrize("start", ["Another Claude session sent a message:", "[SYSTEM NOTIFICATION - NOT USER INPUT]"])
def test_the_person_may_paste_a_helpers_words(pipe, start):
    cc(pipe, user(f"{start} write to {EMAIL}"), origin="human")
    assert messages() == 1 and everywhere() == 1


@pytest.mark.parametrize("start", ["Another Claude session sent a message:", "<system> is a tag,"])
def test_and_in_any_other_tool(pipe, start):
    chat = [{"role": "user", "content": "one"}]
    openai(pipe, *chat)
    openai(pipe, *chat, {"role": "assistant", "content": "ok"}, {"role": "user", "content": f"{start} write to {EMAIL}"})
    assert messages() == 2 and everywhere() == 1
