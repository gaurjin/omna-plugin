"""Which message a request belongs to, and where its text came from (owner
2026-12-22, open item 53): 1 message the person sends = 1 receipt line, and what
their agent and its helpers send for it is added to that line.

Recorded live 2026-12-22. Claude Code 2.1.355 names the message in every
request, a helper's too (``x-claude-code-prompt-id``, also in its billing
line), and the helper (``x-claude-code-agent-id``, ``-parent-agent-id``). Codex
0.179 does the same (``root_turn_id``, ``thread_id``). Two things they do not say:

* a message typed while the agent works goes out under the FIRST message's id;
  the text itself shows it (``MID_TURN``), and a helper keeps the line it was
  started for;
* which tool a result came from: only the new part of a chat is sent, so the
  tool's name is only in the AI's reply (``reply_watcher``).

All of it is kept in memory only. A receipt gets a short hash, never an id.
Nothing here changes what is hidden: it decides the count, after the hiding.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import re
from contextlib import contextmanager
from dataclasses import dataclass

HELPER_TOOLS = ("Agent", "Task", "spawn_agent")
MID_TURN = "The user sent a new message while you were working:"
# shortcut: a page opened with a shell command (curl) cannot be told from a
# file and counts; read the command's own text if a client asks.
_WEB_TOOL = re.compile(r"(?i)web.?(?:fetch|search|run)|browser|chrome|playwright|puppeteer|crawl|scrape"
                       r"|(?:^|_)url(?:_|$)|(?:^|__)fetch$")
_CLAUDE_APP = re.compile(r"mcp__claude_ai_([A-Za-z_]{1,40}?)__")
# Other connected apps people know, named the way the person knows them.
_KNOWN_APP = re.compile(r"(?i)(?:^|_)(gmail|slack|notion|linear|jira|hubspot|salesforce)(?:_|$)")
_KEEP = 4096                     # how many chats, helpers and tool calls are remembered

_headers: contextvars.ContextVar[dict] = contextvars.ContextVar("omna_turn_headers", default={})


@contextmanager
def headers(h):
    """Around masking one request: its headers, where the ids travel."""
    tok = _headers.set({str(k).lower(): str(v) for k, v in dict(h).items()
                        if str(k).lower().startswith(("x-claude-code-", "x-codex-"))})
    try:
        yield
    finally:
        _headers.reset(tok)


def _hash(*parts) -> str:
    return hashlib.sha256("\0".join(map(str, parts)).encode("utf-8", "surrogatepass")).hexdigest()[:16]


@dataclass
class Ids:
    tool: str = ""               # "claude-code", "codex", or "" for a tool that says nothing
    chat: str = ""
    agent: str = ""              # the helper asking, "" for the main agent
    parent: str = ""             # the helper that started this one
    prompt: str = ""             # the message everything is done for
    notice: bool = False         # started by the app (a helper finished), not by the person
    after: str = ""              # the reply this request follows
    own: bool = False            # the app's own request (names the chat, a status line, guesses the next message)


def _dict(v) -> dict:
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except (ValueError, RecursionError):      # RecursionError: nested thousands deep
            return {}
    return v if isinstance(v, dict) else {}


def ids_of(obj: dict, billing: str) -> Ids:
    h = _headers.get()
    chat = _dict(_dict(obj.get("metadata")).get("user_id")).get("session_id")
    if chat:
        line = dict(p.strip().partition("=")[::2] for p in billing.split(":", 1)[-1].split(";"))
        agent = h.get("x-claude-code-agent-id") or ("helper" if line.get("cc_is_subagent") == "true" else "")
        return Ids("claude-code", str(chat), agent, h.get("x-claude-code-parent-agent-id", ""),
                   line.get("cc_prompt_id") or h.get("x-claude-code-prompt-id", ""),
                   line.get("cc_turn_origin", "").startswith(("task", "peer")),
                   str(_dict(obj.get("thread")).get("previous_message_id") or ""),
                   h.get("x-claude-code-request-class") == "auxiliary")
    c = {**_dict(h.get("x-codex-turn-metadata")), **_dict(obj.get("client_metadata"))}
    if c.get("session_id") and c.get("thread_id"):
        parent = c.get("x-codex-parent-thread-id") or c.get("parent_thread_id") or ""
        return Ids("codex", str(c["session_id"]), str(c["thread_id"]) if parent else "",
                   str(parent) if parent != c["session_id"] else "",
                   str(c.get("root_turn_id") or c.get("turn_id") or ""), False, str(obj.get("previous_response_id") or ""))
    return Ids()


class Turns:
    """What this run of Omna remembers about the chats going through it."""

    def __init__(self) -> None:
        self._line: dict[tuple, str] = {}                    # chat / message / helper -> its receipt line
        self._started: dict[str, list[tuple[str, str]]] = {} # chat -> helpers started and not heard of yet: (call, line)
        self._tools: dict[str, str] = {}                     # tool call -> tool name

    def _put(self, d: dict, k, v) -> None:
        d.pop(k, None)
        d[k] = v
        if len(d) > _KEEP:
            d.pop(next(iter(d)), None)

    def tool_called(self, call: str, name: str, ids: Ids | None = None, line: str = "") -> None:
        self._put(self._tools, call, name)
        if ids and ids.chat and not ids.agent and name in HELPER_TOOLS:
            waiting = self._started.pop(ids.chat, [])
            self._put(self._started, ids.chat, [*waiting, (call, line)][-64:])

    def tool_failed(self, ids: Ids, call: str) -> None:
        if ids.chat in self._started:
            self._started[ids.chat] = [s for s in self._started[ids.chat] if s[0] != call]

    def came_from(self, call: str, name: str = "") -> str:
        """A tool result's source: "web", "report" (a helper's), an app's name,
        "app" (another connected app), or "file"."""
        name = name or self._tools.get(call, "")
        if name in HELPER_TOOLS:
            return "report"
        app, known = _CLAUDE_APP.match(name), _KNOWN_APP.search(name)
        # "fetch" of Google Drive or Gmail reads the person's own things, not a web page.
        if _WEB_TOOL.search(name.removesuffix("fetch") if app or known else name):
            return "web"
        if app:
            return app[1].replace("_", " ")
        if known:
            return {"hubspot": "HubSpot"}.get(known[1].lower(), known[1].capitalize())
        return "app" if name.startswith("mcp__") else "file"

    def lines(self, ids: Ids, typed: str) -> tuple[str, str]:
        """(this request's line, the line of the tool results in it). ``typed``
        marks new words of the person, "" when there are none: then the request
        still belongs to the message before it."""
        chat, now = (ids.chat,), (ids.chat, "message", ids.prompt)
        if ids.agent:
            me = (ids.chat, "helper", ids.agent)
            line = self._line.get(me) if ids.agent != "helper" else None
            if not line:
                waiting = self._started.get(ids.chat)
                line = (self._line.get((ids.chat, "helper", ids.parent)) if ids.parent
                        else waiting.pop(0)[1] if waiting and ids.agent != "helper"
                        else self._line.get(now) or self._line.get(chat)) or _hash(ids.chat, ids.prompt)
                self._put(self._line, me, line)
            return line, line
        known = self._line.get(now) if ids.prompt else self._line.get(chat)
        if known and not typed:
            return known, known
        if ids.prompt and not known:
            line = (self._line.get(chat) if ids.notice else None) or _hash(ids.chat, ids.prompt)
        else:
            line = _hash(ids.chat, ids.prompt, typed)
        self._put(self._line, chat, line)
        self._put(self._line, now, line)
        return line, known or line


# ---- the AI's reply: the names of the tools it calls

_CALLS = re.compile(rb'"(?:tool_use|function_call|custom_tool_call|mcp_tool_use|mcp_call)"')


def _calls_in(evt) -> list[tuple[str, str]]:
    evt = evt if isinstance(evt, dict) else {}
    items = [evt.get("content_block"), evt.get("item"), *(evt.get("content") if isinstance(evt.get("content"), list) else [])]
    return [(str(i.get("call_id") or i.get("id")), str(i["name"])) for i in items
            if isinstance(i, dict) and i.get("name") and (i.get("call_id") or i.get("id"))]


def reply_watcher(turns: Turns, ids: Ids, line: str):
    """``feed(bytes)`` for a reply as it goes by: remembers which tool each call
    names. It reads only, and never holds a byte back."""
    rest: list[bytes] = []
    seen: set[str] = set()

    def feed(chunk: bytes) -> None:
        rest.append(chunk)
        if b"\n" not in chunk and not (rest[0][:1] == b"{" and chunk.rstrip()[-1:] == b"}"):
            if len(rest) > 100_000 or len(chunk) > 4_000_000:
                rest.clear()
            return
        *whole, last = b"".join(rest).split(b"\n")
        # A WebSocket message or a plain reply is one JSON text with no line end.
        if last[:1] == b"{" and last.rstrip()[-1:] == b"}":
            whole, last = [*whole, last], b""
        rest[:] = [last] if last and len(last) < 4_000_000 else []
        for ln in whole:
            if not _CALLS.search(ln):
                continue
            try:
                calls = _calls_in(json.loads(ln[5:] if ln.startswith(b"data:") else ln))
            except (ValueError, RecursionError):      # RecursionError: nested thousands deep
                continue
            for call, name in calls:
                if call not in seen:
                    seen.add(call)
                    turns.tool_called(call, name, ids, line)
    return feed
