"""Restore masked values inside a server-sent-events (SSE) stream.

The hard part: a masked value can arrive split across two chunks — a token
(``"Hi [PER"`` then ``"SON_1]!"``), or, in the realistic style, a fake value
that has no brackets at all and can therefore split anywhere. We hold back any
trailing text that could still be the start of one, and release it as soon as
it either completes or can no longer be one. ``MaskingSession.hold_from`` owns
that judgement, because only the registry knows what the fake values are.
Everything else (pings, message_start, unknown event types, comments) passes
through byte-identical, because Claude Code counts every byte it receives and
aborts a stream that goes silent.

Supported delta shapes:
- Anthropic: ``content_block_delta`` with ``delta.text`` (text_delta) or
  ``delta.partial_json`` (input_json_delta, JSON-escaped on restore)
- OpenAI chat: ``choices[].delta.content`` and
  ``choices[].delta.tool_calls[].function.arguments`` (JSON-escaped)
- OpenAI Responses API: any event whose ``type`` ends in ``.delta`` with a
  string ``delta`` field (JSON-escaped when the type mentions arguments)
"""

from __future__ import annotations

import json

from .body import restore_body
from .engine import MaskingSession

# Responses API events that carry finished content but do not end in ".done".
_RESPONSES_FINAL = frozenset({"response.completed", "response.incomplete", "response.output_item.added"})
_RESPONSES_TERMINAL = frozenset({"response.completed", "response.incomplete", "response.failed"})
_RESPONSES_META_KEYS = ("item_id", "output_index", "content_index", "summary_index")


class TextRestorer:
    """Restore over any text stream, holding back a value that is still arriving.

    The session owns both halves of that job — what a partial value looks like
    and what a complete one means — because a realistic fake value has no
    brackets to recognise it by, only the registry.
    """

    def __init__(self, session: MaskingSession, json_escape: bool = False):
        self.session = session
        self.json_escape = json_escape
        self.pending = ""

    def _restore(self, text: str) -> str:
        return self.session.restore_text(text, json_escape=self.json_escape)

    def feed(self, text: str) -> str:
        buf = self.pending + text
        cut = self.session.hold_from(buf)
        out, self.pending = buf[:cut], buf[cut:]
        return self._restore(out) if out else ""

    def flush(self) -> str:
        out, self.pending = self.pending, ""
        return self._restore(out) if out else ""


# Backwards-compat alias: this class used to be private.
_HoldBack = TextRestorer


class StreamRestorer:
    """Feed raw SSE bytes in, get restored SSE bytes out.

    ``tools``: the restorer for tool-call arguments (``engine.ToolView``) —
    a secret stays a stand-in in anything the agent will run or write
    (finding 2). None restores them like text."""

    def __init__(self, session: MaskingSession, tools=None):
        self.session = session
        self.tools = tools or session
        self._buf = b""
        self._text: dict[str, TextRestorer] = {}  # key -> holdback (per content block / choice)
        self._gemini_wrap = False   # Code Assist's events carry Gemini's under "response"
        self._o_meta: dict = {}     # cached OpenAI Chat envelope metadata (id, object, created, model)
        self._r_meta: dict[str, dict] = {}  # cached Responses API routing metadata per buffer key

    def _hb(self, key: str, json_escape: bool, tool: bool = False) -> TextRestorer:
        hb = self._text.get(key)
        if hb is None:
            hb = self._text[key] = TextRestorer(self.tools if tool else self.session, json_escape)
        return hb

    def feed(self, chunk: bytes) -> bytes:
        # SSE allows CRLF line breaks; a stream framed with "\r\n\r\n" never
        # split into events, so it was held to the end and sent unrestored
        # (architecture review, MASTER #177). Plain "\n" is valid SSE too.
        self._buf = (self._buf + chunk).replace(b"\r\n", b"\n")
        out = []
        while True:
            idx = self._buf.find(b"\n\n")
            if idx < 0:
                break
            frame, self._buf = self._buf[: idx + 2], self._buf[idx + 2:]
            out.append(self._frame(frame))
        return b"".join(out)

    def flush(self) -> bytes:
        """End of stream: release anything held back and any partial frame."""
        out = []
        o_tail = self._flush_openai_pending()
        if o_tail:
            out.append(o_tail)
        r_tail = self._flush_responses_pending()
        if r_tail:
            out.append(r_tail)
        for key, hb in self._text.items():
            rest = hb.flush()
            if rest:
                out.append(self._synth(key, rest))
        self._text.clear()
        self._r_meta.clear()
        if self._buf:
            out.append(self._buf)
            self._buf = b""
        return b"".join(out)

    @staticmethod
    def _parse_idx(raw: str) -> int | str:
        return int(raw) if raw.isdigit() else raw

    @classmethod
    def _idx_sort_key(cls, raw: str) -> tuple[int, int | str]:
        idx = cls._parse_idx(raw)
        return (0, idx) if isinstance(idx, int) else (1, idx)

    def _flush_openai_pending(self) -> bytes:
        """Release held-back OpenAI Chat text and tool-call buffers deterministically."""
        keys = [k for k in self._text if k.startswith(("o:text:", "o:args:"))]
        if not keys:
            return b""

        def _order(k: str):
            if k.startswith("o:text:"):
                return (self._idx_sort_key(k[len("o:text:"):]), 0, (0, 0))
            _, _, ci_raw, tc_raw = k.split(":", 3)
            return (self._idx_sort_key(ci_raw), 1, self._idx_sort_key(tc_raw))

        out = []
        for key in sorted(keys, key=_order):
            rest = self._text.pop(key).flush()
            if rest:
                out.append(self._synth(key, rest))
        return b"".join(out)

    @staticmethod
    def _r_key(evt_type: str, evt: dict) -> str:
        oi = evt.get("output_index", 0)
        ci = evt.get("content_index", 0)
        si = evt.get("summary_index", 0)
        return f"r:{evt_type}:{oi}:{ci}:{si}"

    def _flush_r_key(self, key: str) -> bytes:
        hb = self._text.pop(key, None)
        meta = self._r_meta.pop(key, {})
        if not hb:
            return b""
        rest = hb.flush()
        if not rest:
            return b""
        return self._synth(key, rest, meta=meta)

    def _flush_responses_pending(self, output_index=None, content_index=None) -> bytes:
        """Release held-back OpenAI Responses API buffers in deterministic index order."""
        keys = [k for k in self._text if k.startswith("r:")]
        if not keys:
            return b""

        matched = []
        for k in keys:
            _, evt_type, oi_raw, ci_raw, si_raw = k.split(":", 4)
            if output_index is not None and oi_raw != str(output_index):
                continue
            if content_index is not None and ci_raw != str(content_index):
                continue
            matched.append((k, evt_type, oi_raw, ci_raw, si_raw))

        def _order(item):
            _, evt_type, oi_raw, ci_raw, si_raw = item
            return (
                self._idx_sort_key(oi_raw),
                self._idx_sort_key(ci_raw),
                self._idx_sort_key(si_raw),
                evt_type,
            )

        out = []
        for key, *_ in sorted(matched, key=_order):
            chunk = self._flush_r_key(key)
            if chunk:
                out.append(chunk)
        return b"".join(out)

    # ------------------------------------------------------------------ frames
    def _frame(self, frame: bytes) -> bytes:
        # Only frames with a JSON data line can carry text; everything else is
        # forwarded untouched (pings, comments, keep-alives).
        lines = frame[:-2].split(b"\n")
        data_idx = [i for i, l in enumerate(lines) if l.startswith(b"data:")]
        if not data_idx:
            return frame
        raw = b"\n".join(lines[i][5:].strip() for i in data_idx)
        if raw == b"[DONE]":
            return self._flush_openai_pending() + frame
        try:
            evt = json.loads(raw)
        except ValueError:
            return frame
        if not isinstance(evt, dict):
            return frame
        changed = self._restore_event(evt)
        prefix = evt.pop("__omna_prefix__", b"")
        if not changed:
            return prefix + frame
        new_data = b"data: " + json.dumps(evt, ensure_ascii=False).encode("utf-8")
        rebuilt = []
        for i, l in enumerate(lines):
            if i == data_idx[0]:
                rebuilt.append(new_data)
            elif i in data_idx:
                continue
            else:
                rebuilt.append(l)
        return prefix + b"\n".join(rebuilt) + b"\n\n"

    def _restore_event(self, evt: dict) -> bool:
        t = evt.get("type", "")
        # ---- Anthropic
        if t == "content_block_delta":
            d = evt.get("delta") or {}
            idx = str(evt.get("index", 0))
            if d.get("type") == "text_delta" and isinstance(d.get("text"), str):
                d["text"] = self._hb("a:text:" + idx, False).feed(d["text"])
                return True
            if d.get("type") == "input_json_delta" and isinstance(d.get("partial_json"), str):
                d["partial_json"] = self._hb("a:json:" + idx, True, tool=True).feed(d["partial_json"])
                return True
            return False
        if t == "content_block_stop":
            idx = str(evt.get("index", 0))
            # the block ended: anything still held back is plain text; release
            # it as a synthetic delta emitted just before this stop frame.
            return self._flush_block(evt, idx)
        # ---- Gemini (streamGenerateContent?alt=sse); Google's Code Assist
        # (Antigravity CLI, live 2026-11-16) wraps each event under "response".
        g = evt.get("response") if isinstance(evt.get("response"), dict) else evt
        if isinstance(g.get("candidates"), list):
            if g is not evt:
                self._gemini_wrap = True
            return self._restore_gemini(g)
        # ---- OpenAI chat completions
        if "choices" in evt and isinstance(evt["choices"], list):
            for mk in ("id", "object", "created", "model"):
                if evt.get(mk) is not None:
                    self._o_meta[mk] = evt[mk]
            changed = False
            for ch in evt["choices"]:
                if not isinstance(ch, dict):
                    continue
                d = ch.get("delta")
                ci = str(ch.get("index", 0))
                if isinstance(d, dict):
                    if isinstance(d.get("content"), str):
                        d["content"] = self._hb("o:text:" + ci, False).feed(d["content"])
                        changed = True
                    for tc in d.get("tool_calls") or []:
                        fn = tc.get("function") if isinstance(tc, dict) else None
                        if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                            fn["arguments"] = self._hb(f"o:args:{ci}:{tc.get('index', 0)}", True, tool=True).feed(fn["arguments"])
                            changed = True
                if ch.get("finish_reason"):
                    text_key = f"o:text:{ci}"
                    hb = self._text.pop(text_key, None)
                    if hb:
                        rest = hb.flush()
                        if rest:
                            if not isinstance(d, dict):
                                d = ch["delta"] = {}
                            d["content"] = (d.get("content") or "") + rest
                            changed = True
                    arg_prefix = f"o:args:{ci}:"
                    arg_keys = sorted(
                        (k for k in self._text if k.startswith(arg_prefix)),
                        key=lambda k: self._idx_sort_key(k[len(arg_prefix):]),
                    )
                    for key in arg_keys:
                        rest = self._text.pop(key).flush()
                        if not rest:
                            continue
                        tc_idx_raw = key[len(arg_prefix):]
                        tc_idx = self._parse_idx(tc_idx_raw)
                        if not isinstance(d, dict):
                            d = ch["delta"] = {}
                        tcs = d.get("tool_calls")
                        if not isinstance(tcs, list):
                            tcs = d["tool_calls"] = []
                        target = next(
                            (tc for tc in tcs if isinstance(tc, dict) and str(tc.get("index", 0)) == tc_idx_raw),
                            None,
                        )
                        if target is None:
                            tcs.append({"index": tc_idx, "function": {"arguments": rest}})
                        else:
                            fn = target.get("function")
                            if not isinstance(fn, dict):
                                fn = target["function"] = {}
                            fn["arguments"] = (fn.get("arguments") or "") + rest
                        changed = True
            return changed
        # ---- OpenAI Responses API
        if isinstance(t, str) and t.endswith(".delta") and isinstance(evt.get("delta"), str):
            esc = "arguments" in t
            # A tool call's arguments or input (function_call_arguments,
            # custom_tool_call_input, mcp_call_arguments, code to run …).
            tool = esc or "_call" in t or "tool" in t
            key = self._r_key(t, evt)
            meta = self._r_meta.setdefault(key, {})
            for mk in _RESPONSES_META_KEYS:
                if evt.get(mk) is not None:
                    meta[mk] = evt[mk]
            evt["delta"] = self._hb(key, esc, tool=tool).feed(evt["delta"])
            return True
        if isinstance(t, str) and t == "response.content_part.done":
            prefix = self._flush_responses_pending(
                output_index=evt.get("output_index", 0),
                content_index=evt.get("content_index", 0),
            )
            if prefix:
                evt["__omna_prefix__"] = prefix
        elif isinstance(t, str) and t == "response.output_item.done":
            prefix = self._flush_responses_pending(output_index=evt.get("output_index", 0))
            if prefix:
                evt["__omna_prefix__"] = prefix
        elif isinstance(t, str) and t.endswith(".done"):
            base = t[: -len(".done")] + ".delta"
            prefix = self._flush_r_key(self._r_key(base, evt))
            if prefix:
                # Held-back tail of the deltas: emit it before this frame,
                # or a client that joins the deltas loses the end.
                evt["__omna_prefix__"] = prefix
        elif isinstance(t, str) and t in _RESPONSES_TERMINAL:
            prefix = self._flush_responses_pending()
            if prefix:
                evt["__omna_prefix__"] = prefix
        if isinstance(t, str) and t.startswith("response.") and (t.endswith(".done") or t in _RESPONSES_FINAL):
            # The finishing events carry the whole text, the whole tool-call
            # arguments (`response.output_item.done` -> item.arguments) or the
            # whole response (`response.completed`). Codex takes its tool calls
            # from these, so a token left here is written into your files.
            # Restore every string in them, not just a top-level text field.
            prefix = evt.pop("__omna_prefix__", None)
            # An event ABOUT a tool call (response.function_call_arguments.done
            # carries the finished arguments at its own top level) is a tool
            # call through and through (finding 2).
            about_tool = "arguments" in t or "_call" in t or "tool" in t
            base = self.tools if about_tool else self.session
            for k in [k for k in evt if k not in ("type", "sequence_number")]:
                evt[k] = restore_body(base, evt[k], tools=self.tools)
            if prefix:
                evt["__omna_prefix__"] = prefix
            return True
        return False

    def _restore_gemini(self, g: dict) -> bool:
        """Text parts are restored with hold-back per candidate (a stand-in
        can be cut between two events); a ``functionCall`` is a tool call and
        follows the tool-call rule (finding 2). Held text is released as one
        more part of the event that finishes the candidate."""
        changed = False
        for ci, cand in enumerate(g["candidates"]):
            if not isinstance(cand, dict):
                continue
            idx = str(cand.get("index", ci))
            content = cand.get("content")
            for p in (content.get("parts") if isinstance(content, dict) else None) or []:
                if not isinstance(p, dict):
                    continue
                if isinstance(p.get("text"), str):
                    key = f"g:{'thought' if p.get('thought') else 'text'}:{idx}"
                    p["text"] = self._hb(key, False).feed(p["text"])
                    changed = True
                if isinstance(p.get("functionCall"), dict):
                    p["functionCall"] = restore_body(self.tools, p["functionCall"], tools=self.tools)
                    changed = True
            if cand.get("finishReason"):
                for kind in ("thought", "text"):
                    hb = self._text.pop(f"g:{kind}:{idx}", None)
                    rest = hb.flush() if hb else ""
                    if rest:
                        if not isinstance(content, dict):
                            content = cand["content"] = {"role": "model"}
                        content["parts"] = list(content.get("parts") or []) + [
                            {"text": rest, **({"thought": True} if kind == "thought" else {})}]
                        changed = True
        return changed

    def _flush_block(self, stop_evt: dict, idx: str) -> bool:
        """On content_block_stop, release held-back text as an extra delta."""
        extra = b""
        for kind, esc in (("a:text:", False), ("a:json:", True)):
            hb = self._text.pop(kind + idx, None)
            if hb:
                rest = hb.flush()
                if rest:
                    extra += self._synth(kind + idx, rest)
        if extra:
            # Stash the synthetic delta so _frame emits it before the stop frame.
            stop_evt["__omna_prefix__"] = extra
        return False

    def _synth(self, key: str, text: str, meta: dict | None = None) -> bytes:
        """Build a synthetic delta frame carrying released hold-back text."""
        kind, _, idx = key.partition(":")
        if key.startswith("a:text:"):
            evt = {"type": "content_block_delta", "index": int(key.rsplit(":", 1)[1]), "delta": {"type": "text_delta", "text": text}}
            return b"event: content_block_delta\ndata: " + json.dumps(evt, ensure_ascii=False).encode() + b"\n\n"
        if key.startswith("a:json:"):
            evt = {"type": "content_block_delta", "index": int(key.rsplit(":", 1)[1]), "delta": {"type": "input_json_delta", "partial_json": text}}
            return b"event: content_block_delta\ndata: " + json.dumps(evt, ensure_ascii=False).encode() + b"\n\n"
        if key.startswith("o:text:"):
            ci = self._parse_idx(key[len("o:text:"):])
            evt = {**self._o_meta, "choices": [{"index": ci, "delta": {"content": text}, "finish_reason": None}]}
            return b"data: " + json.dumps(evt, ensure_ascii=False).encode() + b"\n\n"
        if key.startswith("o:args:"):
            _, _, ci_raw, tc_raw = key.split(":", 3)
            evt = {
                **self._o_meta,
                "choices": [{
                    "index": self._parse_idx(ci_raw),
                    "delta": {"tool_calls": [{"index": self._parse_idx(tc_raw), "function": {"arguments": text}}]},
                    "finish_reason": None,
                }],
            }
            return b"data: " + json.dumps(evt, ensure_ascii=False).encode() + b"\n\n"
        if key.startswith("g:"):
            part = {"text": text, **({"thought": True} if key.startswith("g:thought:") else {})}
            g = {"candidates": [{"index": int(key.rsplit(":", 1)[1]), "content": {"role": "model", "parts": [part]}}]}
            evt = {"response": g} if self._gemini_wrap else g
            return b"data: " + json.dumps(evt, ensure_ascii=False).encode() + b"\n\n"
        if key.startswith("r:"):
            t = key.split(":", 2)[1]
            if meta is None:
                meta = self._r_meta.pop(key, {})
            evt = {"type": t, **meta, "delta": text}
            return b"event: " + t.encode() + b"\ndata: " + json.dumps(evt, ensure_ascii=False).encode() + b"\n\n"
        return b""
