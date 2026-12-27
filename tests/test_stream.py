import json

import pytest

from omna_plugin.engine import MaskingSession, TOKEN_RE
from omna_plugin.stream import StreamRestorer
from omna_plugin.style import REALISTIC

EMAIL = "john.smith@acme.com"


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    s = MaskingSession()
    return s


def token_for(session, value):
    return TOKEN_RE.search(session.mask_text(f"x {value} x").masked).group(0)


def a_delta(text, index=0):
    evt = {"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": text}}
    return f"event: content_block_delta\ndata: {json.dumps(evt)}\n\n".encode()


def a_json_delta(pj, index=0):
    evt = {"type": "content_block_delta", "index": index, "delta": {"type": "input_json_delta", "partial_json": pj}}
    return f"event: content_block_delta\ndata: {json.dumps(evt)}\n\n".encode()


def texts(out: bytes):
    """Collect text_delta texts from a stream of frames."""
    res = []
    for frame in out.split(b"\n\n"):
        for line in frame.split(b"\n"):
            if line.startswith(b"data:"):
                evt = json.loads(line[5:])
                d = evt.get("delta") or {}
                if "text" in d:
                    res.append(d["text"])
                if "partial_json" in d:
                    res.append(d["partial_json"])
    return res


def test_token_split_across_chunks_is_restored(session):
    tok = token_for(session, EMAIL)  # e.g. [EMAIL_1]
    r = StreamRestorer(session)
    out = r.feed(a_delta("Hi " + tok[:4])) + r.feed(a_delta(tok[4:] + "!"))
    out += r.feed(b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
    out += r.flush()
    assert "".join(texts(out)) == f"Hi {EMAIL}!"


def test_lone_bracket_is_released_at_block_end(session):
    r = StreamRestorer(session)
    out = r.feed(a_delta("array[")) + r.feed(a_delta("0] done"))
    out += r.feed(b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
    out += r.flush()
    assert "".join(texts(out)) == "array[0] done"


def test_input_json_delta_restores_with_json_escaping(session):
    name = 'O"Brien Ltd'
    tok = token_for(session, "quote@example.com")
    session._token_to_value[tok] = name  # force a value that needs escaping
    r = StreamRestorer(session)
    out = r.feed(a_json_delta('{"content": "to ' + tok[:3])) + r.feed(a_json_delta(tok[3:] + '"}'))
    out += r.flush()
    joined = "".join(texts(out))
    assert json.loads(joined) == {"content": f"to {name}"}


def test_ping_and_unknown_frames_pass_through_byte_identical(session):
    r = StreamRestorer(session)
    ping = b"event: ping\ndata: {\"type\": \"ping\"}\n\n"
    start = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\"}}\n\n"
    comment = b": keep-alive\n\n"
    assert r.feed(ping) == ping
    assert r.feed(start) == start
    assert r.feed(comment) == comment


def test_partial_frame_waits_for_completion(session):
    tok = token_for(session, EMAIL)
    r = StreamRestorer(session)
    frame = a_delta("mail " + tok)
    assert r.feed(frame[:10]) == b""
    out = r.feed(frame[10:]) + r.flush()
    assert texts(out) == [f"mail {EMAIL}"]


def test_openai_chat_delta_restored(session):
    tok = token_for(session, EMAIL)
    r = StreamRestorer(session)
    e1 = {"choices": [{"index": 0, "delta": {"content": "See " + tok[:5]}}]}
    e2 = {"choices": [{"index": 0, "delta": {"content": tok[5:] + "."}, "finish_reason": "stop"}]}
    out = r.feed(f"data: {json.dumps(e1)}\n\n".encode()) + r.feed(f"data: {json.dumps(e2)}\n\n".encode())
    out += r.feed(b"data: [DONE]\n\n") + r.flush()
    contents = []
    for frame in out.split(b"\n\n"):
        if frame.startswith(b"data: {"):
            contents.append(json.loads(frame[6:])["choices"][0]["delta"].get("content", ""))
    assert "".join(contents) == f"See {EMAIL}."
    assert out.endswith(b"data: [DONE]\n\n")


def test_responses_api_delta_restored(session):
    tok = token_for(session, EMAIL)
    r = StreamRestorer(session)
    e = {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "to " + tok}
    out = r.feed(f"event: response.output_text.delta\ndata: {json.dumps(e)}\n\n".encode()) + r.flush()
    assert json.loads(out.split(b"data: ")[1])["delta"] == f"to {EMAIL}"


# ---------------------------------------------------------------- realistic style

def fake_for_value(session, value):
    """Mask `value` in the realistic style and return the fake that replaced it."""
    return session.mask_text(f"x {value} x", style=REALISTIC).masked[2:-2]


def test_a_fake_value_split_across_chunks_is_restored(session):
    """A fake value has no brackets, so a stream can split it anywhere. The
    hold-back has to work from the registry, not from a '[' it will never see."""
    fake = fake_for_value(session, EMAIL)
    r = StreamRestorer(session)
    out = b""
    for piece in ("Hi " + fake[:3], fake[3:7], fake[7:] + "!"):
        out += r.feed(a_delta(piece))
    out += r.feed(b'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n')
    out += r.flush()
    joined = "".join(texts(out))
    assert joined == f"Hi {EMAIL}!"
    assert fake not in joined


def test_a_fake_value_broken_one_character_at_a_time_is_restored(session):
    fake = fake_for_value(session, EMAIL)
    r = StreamRestorer(session)
    out = b"".join(r.feed(a_delta(ch)) for ch in fake)
    out += r.flush()
    assert "".join(texts(out)) == EMAIL


def test_a_fake_value_in_tool_call_arguments_is_restored_and_json_escaped(session):
    fake = fake_for_value(session, EMAIL)
    session._fake_to_value[fake] = 'O"Brien Ltd'      # a value that needs escaping
    r = StreamRestorer(session)
    out = r.feed(a_json_delta('{"to": "' + fake[:4])) + r.feed(a_json_delta(fake[4:] + '"}'))
    out += r.flush()
    assert '{"to": "O\\"Brien Ltd"}' == "".join(texts(out))


def test_text_with_no_fakes_and_no_tokens_passes_through(session):
    fake_for_value(session, EMAIL)        # the registry is not empty
    r = StreamRestorer(session)
    out = r.feed(a_delta("nothing to see here")) + r.flush()
    assert "".join(texts(out)) == "nothing to see here"


# Architecture review 2026-10-25 (MASTER #177).
def test_responses_api_finished_tool_call_and_completed_response_are_restored(session):
    # Codex takes the tool call from output_item.done: a token left there is
    # written into the person's files.
    tok = token_for(session, EMAIL)
    r = StreamRestorer(session)
    args = json.dumps({"path": "a.txt", "text": f"mail {tok}"})
    item = {"type": "function_call", "name": "write_file", "call_id": "c1", "arguments": args}
    frames = [
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": {"id": "r1", "output": [item]}},
    ]
    out = b"".join(r.feed(f"event: {f['type']}\ndata: {json.dumps(f)}\n\n".encode()) for f in frames) + r.flush()
    assert tok not in out.decode() and out.decode().count(EMAIL) == 2
    done = json.loads(out.split(b"data: ")[1].split(b"\n")[0])
    assert json.loads(done["item"]["arguments"])["text"] == f"mail {EMAIL}"
    assert done["item"]["name"] == "write_file"


def test_a_stream_framed_with_crlf_is_restored(session):
    tok = token_for(session, EMAIL)
    r = StreamRestorer(session)
    out = r.feed(a_delta("hi " + tok).replace(b"\n", b"\r\n")) + r.flush()
    assert texts(out) == [f"hi {EMAIL}"]


# -------------------------------------------- OpenAI chat o:args flush fixes

def _sse_events(raw: bytes) -> list[dict]:
    evts = []
    for frame in raw.split(b"\n\n"):
        for line in frame.split(b"\n"):
            if line.startswith(b"data:") and line[5:].strip() != b"[DONE]":
                evts.append(json.loads(line[5:]))
    return evts


def _chat_args(raw: bytes, choice_index: int = 0) -> dict[int, str]:
    out: dict[int, str] = {}
    for evt in _sse_events(raw):
        for ch in evt.get("choices") or []:
            if ch.get("index", 0) != choice_index:
                continue
            d = ch.get("delta") or {}
            for tc in d.get("tool_calls") or []:
                idx = tc.get("index", 0)
                fn = tc.get("function") or {}
                out[idx] = out.get(idx, "") + (fn.get("arguments") or "")
    return out


def _chat_text(raw: bytes, choice_index: int = 0) -> str:
    parts = []
    for evt in _sse_events(raw):
        for ch in evt.get("choices") or []:
            if ch.get("index", 0) != choice_index:
                continue
            d = ch.get("delta") or {}
            if d.get("content"):
                parts.append(d["content"])
    return "".join(parts)


def _o_frame(evt: dict) -> bytes:
    return f"data: {json.dumps(evt)}\n\n".encode()


def test_u1_openai_chat_finish_reason_null_delta_flushes_o_args_once(session):
    meta = {"id": "chatcmpl-u1", "object": "chat.completion.chunk", "created": 1700000001, "model": "gpt-fake"}
    r = StreamRestorer(session)
    c1 = {**meta, "choices": [{"index": 0, "delta": {
        "role": "assistant", "content": None,
        "tool_calls": [{"index": 0, "id": "call_u1", "type": "function", "function": {"name": "shell", "arguments": ""}}],
    }, "finish_reason": None}]}
    c2 = {**meta, "choices": [{"index": 0, "delta": {
        "tool_calls": [{"index": 0, "function": {"arguments": '{"mail": "[EMA'}}],
    }, "finish_reason": None}]}
    c3 = {**meta, "choices": [{"index": 0, "delta": {"content": None, "tool_calls": None}, "finish_reason": "length"}]}
    c4 = {**meta, "choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}}

    out = r.feed(_o_frame(c1)) + r.feed(_o_frame(c2))
    out3 = r.feed(_o_frame(c3))
    out4 = r.feed(_o_frame(c4))
    out_done = r.feed(b"data: [DONE]\n\n")
    tail = r.flush()

    ev3 = _sse_events(out3)[0]
    flushed_tcs = ev3["choices"][0]["delta"]["tool_calls"]
    assert len(flushed_tcs) == 1
    assert flushed_tcs[0] == {"index": 0, "function": {"arguments": "[EMA"}}
    assert type(flushed_tcs[0]["index"]) is int
    assert "id" not in flushed_tcs[0] and "type" not in flushed_tcs[0] and "name" not in flushed_tcs[0]["function"]
    assert _chat_args(out + out3 + out4 + out_done + tail)[0] == '{"mail": "[EMA'
    assert _sse_events(out4)[0]["usage"]["total_tokens"] == 8
    assert out_done == b"data: [DONE]\n\n"
    assert tail == b""


def test_u2_openai_chat_same_frame_args_and_finish_reason_preserves_order(session):
    r = StreamRestorer(session)
    frame = {"choices": [{"index": 0, "delta": {
        "tool_calls": [{"index": 0, "function": {"arguments": "head_text[EMA"}}],
    }, "finish_reason": "length"}]}
    out = r.feed(_o_frame(frame))
    tail = r.flush()
    assert _chat_args(out + tail)[0] == "head_text[EMA"
    tcs = _sse_events(out)[0]["choices"][0]["delta"]["tool_calls"]
    assert tcs == [{"index": 0, "function": {"arguments": "head_text[EMA"}}]
    assert tail == b""


@pytest.mark.parametrize("finish_choice", [
    {"index": 0, "delta": None, "finish_reason": "length"},
    {"index": 0, "finish_reason": "length"},
])
def test_u3_openai_chat_none_or_missing_delta_flushes_on_finish_frame(session, finish_choice):
    r = StreamRestorer(session)
    c1 = {"choices": [{"index": 0, "delta": {
        "tool_calls": [{"index": 0, "function": {"arguments": '{"a": "[EMA'}}],
    }}]}
    c2 = {"choices": [finish_choice]}
    out1 = r.feed(_o_frame(c1))
    out2 = r.feed(_o_frame(c2))
    # Model a client that breaks immediately upon seeing finish_reason.
    finish_evt = _sse_events(out2)[0]
    assert finish_evt["choices"][0]["finish_reason"] == "length"
    assert finish_evt["choices"][0]["delta"]["tool_calls"] == [{"index": 0, "function": {"arguments": "[EMA"}}]
    assert _chat_args(out1 + out2)[0] == '{"a": "[EMA'
    assert r.flush() == b""


def test_u4_openai_chat_premature_eof_flush_preserves_envelope_metadata(session):
    meta = {"id": "chatcmpl-eof", "object": "chat.completion.chunk", "created": 1700000042, "model": "gpt-fake-eof"}
    r = StreamRestorer(session)
    c1 = {**meta, "choices": [{"index": 0, "delta": {
        "tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "run", "arguments": '{"k": "[EMA'}}],
    }}]}
    out1 = r.feed(_o_frame(c1))
    tail = r.flush()
    assert tail != b""
    evt = _sse_events(tail)[0]
    for k, v in meta.items():
        assert evt[k] == v
    assert evt["choices"] == [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "[EMA"}}]}, "finish_reason": None}]
    assert _chat_args(out1 + tail)[0] == '{"k": "[EMA'


@pytest.mark.parametrize("done_frame", [b"data: [DONE]\n\n", b"data:[DONE]\n\n"])
def test_u5_openai_chat_done_without_finish_reason_flushes_before_done(session, done_frame):
    meta = {"id": "chatcmpl-u5", "object": "chat.completion.chunk", "created": 1700000005, "model": "gpt-fake"}
    r = StreamRestorer(session)
    c1 = {**meta, "choices": [{"index": 0, "delta": {
        "content": "hi [EMA",
        "tool_calls": [{"index": 0, "function": {"arguments": '{"k": "[EMA'}}],
    }}]}
    out1 = r.feed(_o_frame(c1))
    out_done = r.feed(done_frame)
    tail = r.flush()

    assert out_done.endswith(done_frame)
    before_done = out_done[: -len(done_frame)]
    assert before_done != b""
    assert _chat_text(out1 + before_done) == "hi [EMA"
    assert _chat_args(out1 + before_done)[0] == '{"k": "[EMA'
    assert tail == b""


def test_u6_openai_chat_parallel_tool_calls_flushed_in_numeric_order(session):
    r = StreamRestorer(session)
    frames = [
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 2, "function": {"arguments": '{"p": "[TWO'}}]}}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": '{"p": "[ZERO'}}]}}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 1, "function": {"arguments": '{"p": "[ONE'}}]}}]},
    ]
    out = b"".join(r.feed(_o_frame(f)) for f in frames)
    out_fin = r.feed(_o_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "length"}]}))
    tail = r.flush()

    flushed_tcs = _sse_events(out_fin)[0]["choices"][0]["delta"]["tool_calls"]
    assert [tc["index"] for tc in flushed_tcs] == [0, 1, 2]
    assert _chat_args(out + out_fin + tail) == {
        0: '{"p": "[ZERO',
        1: '{"p": "[ONE',
        2: '{"p": "[TWO',
    }
    assert tail == b""


def test_u7_openai_chat_multi_choice_index_1_does_not_flush_index_10(session):
    tok = token_for(session, "alice@example.com")  # e.g. [EMAIL_1]
    r = StreamRestorer(session)
    out = r.feed(_o_frame({"choices": [{"index": 1, "delta": {"content": "c1 " + tok[:4]}}]}))
    out += r.feed(_o_frame({"choices": [{"index": 10, "delta": {"content": "c10 " + tok[:7]}}]}))
    out += r.feed(_o_frame({"choices": [{"index": 1, "delta": {}, "finish_reason": "stop"}]}))
    assert "o:text:10" in r._text
    out += r.feed(_o_frame({"choices": [{"index": 10, "delta": {"content": tok[7:]}}]}))
    out += r.feed(_o_frame({"choices": [{"index": 10, "delta": {}, "finish_reason": "stop"}]}))
    out += r.flush()

    assert _chat_text(out, choice_index=1) == "c1 " + tok[:4]
    assert _chat_text(out, choice_index=10) == "c10 alice@example.com"


def test_u8_openai_chat_prefix_ambiguous_realistic_fakes_not_dropped(session):
    short_fake = "james.shaw@example.org"
    long_fake = "james.shaw@example.org.uk"
    session._remember_fake(short_fake, "alice@example.com", "EMAIL")
    session._remember_fake(long_fake, "bob@example.com", "EMAIL")

    # Case A: ambiguous prefix held at finish_reason="length" is flushed, not dropped.
    r1 = StreamRestorer(session)
    out1 = r1.feed(_o_frame({"choices": [{"index": 0, "delta": {
        "tool_calls": [{"index": 0, "function": {"arguments": '{"to": "james.shaw@example'}}],
    }}]}))
    out1 += r1.feed(_o_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "length"}]}))
    out1 += r1.flush()
    assert _chat_args(out1)[0] == '{"to": "james.shaw@example'

    # Case B: split across chunks completing the shorter fake, then finish_reason="length".
    r2 = StreamRestorer(session)
    out2 = r2.feed(_o_frame({"choices": [{"index": 0, "delta": {
        "tool_calls": [{"index": 0, "function": {"arguments": '{"to": "james.shaw@example'}}],
    }}]}))
    out2 += r2.feed(_o_frame({"choices": [{"index": 0, "delta": {
        "tool_calls": [{"index": 0, "function": {"arguments": ".org"}}],
    }}]}))
    out2 += r2.feed(_o_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "length"}]}))
    out2 += r2.flush()
    assert _chat_args(out2)[0] == '{"to": "alice@example.com'


@pytest.mark.parametrize("secrets_allowed", [False, True])
def test_u9_openai_chat_json_escape_torture_and_tool_view_secret_rule(session, secrets_allowed):
    from omna_plugin.engine import ToolRule, ToolView

    tricky_val = 'bob"o\\brien\n\t@example.com'
    em_tok = token_for(session, "bob@example.com")
    session._token_to_value[em_tok] = tricky_val

    pem = (
        "-----BEGIN " + "PRIVATE KEY-----\n"
        'MIIEfakekeyline1\nline2\t"quoted"\\end\n'
        "-----END " + "PRIVATE KEY-----"
    )
    sec_tok = "[SECRET_PRIVATE_KEY_1]"
    session._token_to_value[sec_tok] = pem
    session._secret_token_to_value[sec_tok] = pem

    tools = ToolView(session, session, ToolRule(secrets=secrets_allowed, personal=True))
    r = StreamRestorer(session, tools=tools)

    prefix = '{"path": "C:\\\\Users\\\\\\"quoted\\"\\\\", "user": "'
    c1 = prefix + em_tok[:4]
    c2 = em_tok[4:] + '", "key": "' + sec_tok[:8]
    c3 = sec_tok[8:] + '"}'

    out = r.feed(_o_frame({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": c1}}]}}]}))
    out += r.feed(_o_frame({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": c2}}]}}]}))
    out += r.feed(_o_frame({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": c3}}]}}]}))
    out += r.feed(_o_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}))
    out += r.flush()

    parsed = json.loads(_chat_args(out)[0])
    assert parsed["path"] == 'C:\\Users\\"quoted"\\'
    assert parsed["user"] == tricky_val
    assert parsed["key"] == (pem if secrets_allowed else sec_tok)


def test_u10_openai_chat_same_choice_prose_and_tool_call_keeps_secret_masked(session):
    from omna_plugin.engine import ToolRule, ToolView

    gh = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    gh_tok = token_for(session, gh)
    tools = ToolView(session, session, ToolRule(secrets=False, personal=True))
    r = StreamRestorer(session, tools=tools)

    c1 = {"choices": [{"index": 0, "delta": {
        "content": f"see {gh_tok[:6]}",
        "tool_calls": [{"index": 0, "function": {"arguments": '{"cmd": "curl ' + gh_tok[:6]}}],
    }}]}
    c2 = {"choices": [{"index": 0, "delta": {
        "content": f"{gh_tok[6:]} [SEC",
        "tool_calls": [{"index": 0, "function": {"arguments": gh_tok[6:] + " [SEC"}}],
    }}]}
    c3 = {"choices": [{"index": 0, "delta": {"content": None, "tool_calls": None}, "finish_reason": "length"}]}

    out = r.feed(_o_frame(c1)) + r.feed(_o_frame(c2)) + r.feed(_o_frame(c3)) + r.flush()
    prose = _chat_text(out)
    tool_args = _chat_args(out)[0]
    assert prose == f"see {gh} [SEC"
    assert tool_args == f'{{"cmd": "curl {gh_tok} [SEC'
    assert gh not in tool_args
    assert gh_tok in tool_args


# -------------------------------------------- OpenAI Responses API flush fixes

def _r_frame(evt: dict) -> bytes:
    return f"event: {evt['type']}\ndata: {json.dumps(evt)}\n\n".encode()


def test_responses_output_text_done_flushes_with_routing_metadata(session):
    r = StreamRestorer(session)
    out = r.feed(_r_frame({
        "type": "response.output_text.delta",
        "item_id": "msg_01",
        "output_index": 1,
        "content_index": 0,
        "delta": "items[0",
    }))
    out += r.feed(_r_frame({
        "type": "response.output_text.done",
        "item_id": "msg_01",
        "output_index": 1,
        "content_index": 0,
        "text": "items[0",
    }))
    evts = _sse_events(out)
    assert [e["type"] for e in evts] == [
        "response.output_text.delta",
        "response.output_text.delta",
        "response.output_text.done",
    ]
    assert evts[0]["delta"] == "items"
    flushed = evts[1]
    assert flushed == {
        "type": "response.output_text.delta",
        "item_id": "msg_01",
        "output_index": 1,
        "content_index": 0,
        "delta": "[0",
    }
    assert "summary_index" not in flushed
    assert r.flush() == b""
    assert r._r_meta == {}


def test_responses_function_call_args_done_preserves_metadata_without_content_index(session):
    r = StreamRestorer(session)
    out = r.feed(_r_frame({
        "type": "response.function_call_arguments.delta",
        "item_id": "fc_02",
        "output_index": 2,
        "delta": '{"path": "a[0',
    }))
    out += r.feed(_r_frame({
        "type": "response.function_call_arguments.done",
        "item_id": "fc_02",
        "output_index": 2,
        "arguments": '{"path": "a[0',
    }))
    evts = _sse_events(out)
    assert [e["type"] for e in evts] == [
        "response.function_call_arguments.delta",
        "response.function_call_arguments.delta",
        "response.function_call_arguments.done",
    ]
    flushed = evts[1]
    assert flushed == {
        "type": "response.function_call_arguments.delta",
        "item_id": "fc_02",
        "output_index": 2,
        "delta": "[0",
    }
    assert "content_index" not in flushed
    assert "summary_index" not in flushed
    assert r.flush() == b""
    assert r._r_meta == {}


@pytest.mark.parametrize("terminal_type", ["response.incomplete", "response.failed", "response.completed"])
def test_responses_terminal_events_flush_before_frame(session, terminal_type):
    r = StreamRestorer(session)
    out = r.feed(_r_frame({
        "type": "response.output_text.delta",
        "item_id": "msg_t",
        "output_index": 0,
        "content_index": 0,
        "delta": "cut off [EMA",
    }))
    out += r.feed(_r_frame({
        "type": terminal_type,
        "response": {"id": "resp_t", "output": []},
    }))
    evts = _sse_events(out)
    assert [e["type"] for e in evts] == [
        "response.output_text.delta",
        "response.output_text.delta",
        terminal_type,
    ]
    assert evts[1] == {
        "type": "response.output_text.delta",
        "item_id": "msg_t",
        "output_index": 0,
        "content_index": 0,
        "delta": "[EMA",
    }
    assert r.flush() == b""
    assert r._r_meta == {}


def test_responses_output_item_done_flushes_exact_output_index_without_prefix_collision(session):
    tok = token_for(session, "alice@example.com")  # e.g. [EMAIL_1]
    r = StreamRestorer(session)
    out = r.feed(_r_frame({
        "type": "response.function_call_arguments.delta",
        "item_id": "fc_1",
        "output_index": 1,
        "delta": '{"a": "[ONE',
    }))
    out += r.feed(_r_frame({
        "type": "response.output_text.delta",
        "item_id": "msg_10",
        "output_index": 10,
        "content_index": 0,
        "delta": "ten " + tok[:4],
    }))
    out_item1 = r.feed(_r_frame({
        "type": "response.output_item.done",
        "output_index": 1,
        "item": {"type": "function_call", "name": "run", "call_id": "c1", "arguments": '{"a": "[ONE'},
    }))
    ev1 = _sse_events(out_item1)
    assert [e["type"] for e in ev1] == [
        "response.function_call_arguments.delta",
        "response.output_item.done",
    ]
    assert ev1[0] == {
        "type": "response.function_call_arguments.delta",
        "item_id": "fc_1",
        "output_index": 1,
        "delta": "[ONE",
    }
    # output_index 10 must still be buffered waiting for the rest of its token.
    assert any(k.startswith("r:response.output_text.delta:10:") for k in r._text)

    out_rest = r.feed(_r_frame({
        "type": "response.output_text.delta",
        "item_id": "msg_10",
        "output_index": 10,
        "content_index": 0,
        "delta": tok[4:],
    }))
    out_rest += r.feed(_r_frame({
        "type": "response.output_item.done",
        "output_index": 10,
        "item": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": f"ten {tok}"}]},
    }))
    out_rest += r.flush()
    ten_text = "".join(
        e["delta"]
        for e in _sse_events(out + out_item1 + out_rest)
        if e["type"] == "response.output_text.delta" and e.get("output_index") == 10
    )
    assert ten_text == "ten alice@example.com"


def test_responses_content_part_done_flushes_without_duplicating_after_text_done(session):
    # Case A: content_part.done flushes when output_text.done was omitted.
    r1 = StreamRestorer(session)
    out1 = r1.feed(_r_frame({
        "type": "response.output_text.delta",
        "item_id": "msg_p",
        "output_index": 0,
        "content_index": 1,
        "delta": "tail [0",
    }))
    out1 += r1.feed(_r_frame({
        "type": "response.content_part.done",
        "item_id": "msg_p",
        "output_index": 0,
        "content_index": 1,
        "part": {"type": "output_text", "text": "tail [0"},
    }))
    ev1 = _sse_events(out1)
    assert [e["type"] for e in ev1] == [
        "response.output_text.delta",
        "response.output_text.delta",
        "response.content_part.done",
    ]
    assert ev1[1] == {
        "type": "response.output_text.delta",
        "item_id": "msg_p",
        "output_index": 0,
        "content_index": 1,
        "delta": "[0",
    }
    assert r1.flush() == b""

    # Case B: full sequence emits the tail exactly once.
    r2 = StreamRestorer(session)
    out2 = r2.feed(_r_frame({
        "type": "response.output_text.delta",
        "item_id": "msg_p",
        "output_index": 0,
        "content_index": 1,
        "delta": "tail [0",
    }))
    out2 += r2.feed(_r_frame({
        "type": "response.output_text.done",
        "item_id": "msg_p",
        "output_index": 0,
        "content_index": 1,
        "text": "tail [0",
    }))
    out2 += r2.feed(_r_frame({
        "type": "response.content_part.done",
        "item_id": "msg_p",
        "output_index": 0,
        "content_index": 1,
        "part": {"type": "output_text", "text": "tail [0"},
    }))
    out2 += r2.feed(_r_frame({
        "type": "response.output_item.done",
        "output_index": 0,
        "item": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "tail [0"}]},
    }))
    out2 += r2.feed(_r_frame({
        "type": "response.completed",
        "response": {"id": "resp_p", "output": []},
    }))
    out2 += r2.flush()
    joined = "".join(e["delta"] for e in _sse_events(out2) if e["type"] == "response.output_text.delta")
    assert joined == "tail [0"


def test_responses_reasoning_summary_index_isolated_and_preserved(session):
    r = StreamRestorer(session)
    out = r.feed(_r_frame({
        "type": "response.reasoning_summary_text.delta",
        "item_id": "rs_01",
        "output_index": 0,
        "summary_index": 0,
        "delta": "step 0 [A",
    }))
    out += r.feed(_r_frame({
        "type": "response.reasoning_summary_text.delta",
        "item_id": "rs_01",
        "output_index": 0,
        "summary_index": 1,
        "delta": "step 1",
    }))
    out += r.flush()
    evts = _sse_events(out)
    part0 = "".join(e["delta"] for e in evts if e.get("summary_index") == 0)
    part1 = "".join(e["delta"] for e in evts if e.get("summary_index") == 1)
    assert part0 == "step 0 [A"
    assert part1 == "step 1"
    flushed = evts[-1]
    assert flushed == {
        "type": "response.reasoning_summary_text.delta",
        "item_id": "rs_01",
        "output_index": 0,
        "summary_index": 0,
        "delta": "[A",
    }
    assert "content_index" not in flushed
    assert r._r_meta == {}


def test_responses_premature_eof_flushes_in_numeric_order_and_keeps_minimal_minimal(session):
    # Case A: numeric order [0, 2, 10] with metadata preserved.
    r1 = StreamRestorer(session)
    for idx in (2, 0, 10):
        r1.feed(_r_frame({
            "type": "response.output_text.delta",
            "item_id": f"msg_{idx}",
            "output_index": idx,
            "content_index": 0,
            "delta": f"p{idx}[{idx}",
        }))
    tail1 = _sse_events(r1.flush())
    assert [e["output_index"] for e in tail1] == [0, 2, 10]
    assert [e["item_id"] for e in tail1] == ["msg_0", "msg_2", "msg_10"]
    assert [e["delta"] for e in tail1] == ["[0", "[2", "[10"]
    assert r1._r_meta == {}

    # Case B: minimal delta stays minimal without fabricating optional fields.
    r2 = StreamRestorer(session)
    out2 = r2.feed(_r_frame({"type": "response.output_text.delta", "delta": "hi [0"}))
    out2 += r2.flush()
    ev2 = _sse_events(out2)
    assert ev2[1] == {"type": "response.output_text.delta", "delta": "[0"}
    assert r2._r_meta == {}


def test_responses_flushed_tool_call_delta_keeps_secret_masked(session):
    from omna_plugin.engine import ToolRule, ToolView

    gh = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    em = "alice@example.com"
    gh_tok = token_for(session, gh)
    em_tok = token_for(session, em)
    tools = ToolView(session, session, ToolRule(secrets=False, personal=True))
    r = StreamRestorer(session, tools=tools)

    out = r.feed(_r_frame({
        "type": "response.function_call_arguments.delta",
        "item_id": "fc_sec",
        "output_index": 1,
        "delta": '{"cmd": "curl ' + gh_tok[:6],
    }))
    out += r.feed(_r_frame({
        "type": "response.function_call_arguments.delta",
        "item_id": "fc_sec",
        "output_index": 1,
        "delta": f'{gh_tok[6:]}&e={em_tok}", "tail": "[SEC',
    }))
    out += r.feed(_r_frame({
        "type": "response.incomplete",
        "response": {"id": "resp_sec", "status": "incomplete", "output": []},
    }))
    evts = _sse_events(out)
    assert evts[-1]["type"] == "response.incomplete"
    flushed = evts[-2]
    assert flushed == {
        "type": "response.function_call_arguments.delta",
        "item_id": "fc_sec",
        "output_index": 1,
        "delta": "[SEC",
    }
    tool_args = "".join(e["delta"] for e in evts if e["type"] == "response.function_call_arguments.delta")
    assert tool_args == f'{{"cmd": "curl {gh_tok}&e={em}", "tail": "[SEC'
    assert gh not in tool_args
    assert gh_tok in tool_args
    assert r.flush() == b""


def test_responses_delta_without_content_index_matches_done_with_zero_index(session):
    r = StreamRestorer(session)
    out = r.feed(_r_frame({
        "type": "response.output_text.delta",
        "output_index": 0,
        "delta": "y[0",
    }))
    out += r.feed(_r_frame({
        "type": "response.output_text.done",
        "output_index": 0,
        "content_index": 0,
        "text": "y[0",
    }))
    evts = _sse_events(out)
    assert [e["type"] for e in evts] == [
        "response.output_text.delta",
        "response.output_text.delta",
        "response.output_text.done",
    ]
    assert evts[1] == {
        "type": "response.output_text.delta",
        "output_index": 0,
        "delta": "[0",
    }
    assert "content_index" not in evts[1]
    assert r.flush() == b""
    assert r._r_meta == {}
