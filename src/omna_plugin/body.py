"""Walk JSON request/response bodies, masking or restoring the human text.

Generic on purpose: Anthropic Messages, OpenAI chat completions and the OpenAI
Responses API all put text in nested dicts/lists. We mask every string value
except the ones that must stay byte-identical — signatures, thinking blocks,
base64 media, request settings, a message's or block's own identifiers, and the
names/types/schema words of a tool's definition — each skipped only at its own
place (finding 4), never by name anywhere. Anything that looks like a binary
blob is skipped too.
"""

from __future__ import annotations

import base64
import contextlib
import binascii
import contextvars
import difflib
import hashlib
import json
import os
import re

from . import filecheck, office, picture, policy, receipts, sites, turns
from .policy import live_policy
from . import ruleset as ruleset_file
from . import smart as smart_models
from .engine import TOKEN_RE, MaskingSession, MaskResult, _drop_not_values, sending_site
from .engine import learn_names as engine_learn_names
from .style import TOKENS

# WHERE a field is skipped matters (security review 2026-11-11, finding 4).
# These names used to be skipped ANYWHERE in the body, so a real email under
# "id" or a key under "type" inside a tool call's input, a token in a tool's
# description and an MCP server's access token all reached the provider. Now
# each set applies only at its own place:
#
# Request settings — skipped at the top of the request only.
TOP_KEYS = frozenset({
    "model", "stream", "stop_sequences", "tool_choice", "service_tier", "anthropic_version",
    "context_management", "container", "modalities",
    "previous_response_id", "store", "include", "truncation", "parallel_tool_calls",
    "reasoning", "background",
    # Anthropic's own safety check on what an agent may run ("dangerous_tool_use"):
    # Claude Code tells it the permission mode and folders. It is the AI
    # company's security layer, not the person's message, so it goes as it is
    # (2026-11-15: smart masking edited 57 values in it in one request).
    "safeguards",
    # NOT here: "prompt_cache_key" (often a user id or email); and the output
    # SCHEMAS — "text" (Responses), "response_format" (OpenAI chat),
    # "output_config" (Anthropic) — read like a tool definition below.
})
# Structure of a message, a content block or a reply item: identifiers and
# byte-exact fields the API matches on. Skipped on messages and blocks, never
# inside a tool call's input (that is your data) or a tool's definition.
STRUCT_KEYS = frozenset({
    "id", "model", "type", "role", "tool_use_id", "tool_call_id", "call_id", "media_type",
    "stop_reason", "stop_sequence", "file_id",
    # must be byte-identical for the API to accept the request back
    "signature", "thinking", "redacted_thinking", "cache_control",
    "thoughtSignature", "thought_signature",   # Gemini's: random bytes as base64 (row 36)
    # binary / opaque ("image_url": only its data: form is skipped — _skip_in)
    "b64_json", "encrypted_content",
})
# Inside a tool's DEFINITION (tools[], functions[], mcp_servers[]): what the
# API and the model match on stays; descriptions, defaults, examples, enum
# values, server addresses and access tokens are masked.
TOOLDEF_KEEP = frozenset({
    "name", "type", "required", "strict", "cache_control", "$schema", "$ref", "$id", "format",
    "additionalProperties", "server_label", "require_approval", "allowed_tools",
    "defer_loading", "id",
})
# A keep-word keeps a VALUE (a string, a list of names) — never an object: in
# a schema's "properties", "name" or "id" is a property whose description,
# enum and default are prose to mask (found by /security-review, 2026-11-12).
# "pattern" is not kept: a literal in it is masked like any other text.
# (``SKIP_KEYS`` — "skip these names anywhere" — is gone: security review
# 2026-11-11, delete list.)
# The STRUCT_KEYS that hold an IDENTIFIER (one word, no spaces). On an AI
# company's API that is all they ever hold. On a chat website the same names
# can hold a person's text ({"type": "my email is …"}), and it went out as it
# was. So an identifier key is skipped only while its value still looks like
# an identifier: text with a space in it, or an "@", is masked like any other.
_IDENT_KEYS = frozenset({"id", "model", "type", "role", "tool_use_id", "tool_call_id", "call_id", "media_type",
                         "stop_reason", "stop_sequence", "file_id"})


def _looks_like_text(value) -> bool:
    return isinstance(value, str) and ("@" in value or any(ch.isspace() for ch in value.strip()))

_MSG, _DATA, _TOOLDEF = "msg", "data", "tooldef"
# A field whose NAME says its value is a credential (finding 4).
_CRED_KEY = re.compile(r"(?i)(?:passw(?:or)?d|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth)")
# A field named for a phone number: "phone", "mobile_number", "tel",
# "contactPhone", "whatsapp". Not "phone_type", "phone_verified" (eval set
# 2026-12-19: {"phone": "020 7946 0958"} went out, because a value is masked
# on its own and a local number needs a phone word next to it).
# Whole word parts only (release review of 1.19): not "microphone",
# "smartphone", "cellular", "mobileVersion". "mobile" and "cell" only as the
# last part or before "number"/"no"/"phone": "user_mobile", "cellNumber".
_PHONE_WORDS = frozenset({"phone", "phones", "telephone", "tel", "fax", "cellphone", "phonenumber"})
_NOT_PHONE_WORDS = frozenset({"type", "verified", "status", "brand", "model", "count", "code", "id", "ext"})
# No dots: a version ("17.2.1.1234") or a decimal ("1.000000") is never a phone.
_PHONE_SHAPE = re.compile(r"^\+?[0-9 ()\-]{7,24}$")


def _key_words(key: str) -> list[str]:
    return [x.lower() for x in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+", key)]


def _not_phone_key(key: str) -> bool:
    # Whole word parts (code review 1.19): "accountPhone" holds "count", "contextPhone" "ext".
    return any(x in _NOT_PHONE_WORDS for x in _key_words(key))


def _phone_key(key: str) -> bool:
    w = _key_words(key)
    return "whatsapp" in key.lower() or any(
        x in _PHONE_WORDS or (x in ("mobile", "cell") and w[i + 1:i + 2] in ([], ["number"], ["no"], ["phone"]))
        for i, x in enumerate(w))


_TOOLDEF_KEYS = frozenset({"tools", "functions", "mcp_servers"})
# A request's output schema: names, types and "strict" stay, its descriptions,
# enum values, defaults and examples are masked (found by /security-review).
_SCHEMA_KEYS = frozenset({"text", "response_format", "output_config"})

# Long runs with no whitespace and only base64 characters: media, not prose.
_BLOB_RE = re.compile(r"^[A-Za-z0-9+/=_\-]{256,}$")


def _is_blob(s: str) -> bool:
    return len(s) >= 256 and _BLOB_RE.match(s) is not None


# data:<type>/<subtype>[;name=value…][;base64],  — parameter values are plain
# words only: anything with a space, an "@" or a line break in it is not a
# parameter but somebody's text, and then the string is not a data: address.
_DATA_URL_RE = re.compile(r"^data:([\w.+\-]+/[\w.+\-]+)?((?:;[\w.+\-]+=[\w.+\-%]*)*)(;base64)?,", re.I)


def _data_prefix(m: re.Match, visit) -> str:
    """The part of a data: address before its payload, shown to the engine
    WHOLE — type, parameters and all. Nothing in it is taken on trust:
    ``;name=402-99-1234.pdf`` is a file name, and ``data:a/ghp_…;base64,``
    carries a key where the type should be (/security-review rounds 2 and 3,
    2026-11-14). A real prefix (``data:image/png;base64,``) comes back as it was."""
    return visit(m[0])


def _media_word(media: str) -> str:
    """The receipt word for bytes Omna did not read (finding 7)."""
    m = media.lower()
    if m.startswith("image/"):
        return "image"
    if m == "application/pdf":
        return "pdf"
    if m.startswith("audio/"):
        return "audio"
    if m.startswith("video/"):
        return "video"
    return "encoded-data"


def _b64_bytes(data: str) -> bytes | None:
    """What strict base64 decodes to, or None when the string is not base64.
    Line breaks are allowed only the way real wrapped base64 has them (every
    line but the last at least 60 characters): "4111 1111 1111 1111" is
    base64 characters and spaces, and it is a card number."""
    lines = data.strip("\r\n").splitlines()
    if len(lines) > 1 and any(len(ln) < 60 for ln in lines[:-1]):
        return None
    packed = "".join(lines)
    if not packed or len(packed) % 4 or any(ch.isspace() for ch in packed):
        return None
    try:
        return base64.b64decode(packed, validate=True)
    except (binascii.Error, ValueError):
        return None


def _as_text(raw: bytes) -> str | None:
    """The bytes as UTF-8 text, or None when they are not text."""
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


_SHORT_PAYLOAD = 8192


def _office_file(raw: bytes, visit, detect, cache=None, style: str = ""):
    """A Word, Excel or OpenDocument file sent as base64: (the masked file,
    what was left unread) — the same masking and the same receipt words as the
    file uploaded the usual way (``Pipeline._mask_file``). None when it is not
    such a file. A file that cannot be opened (a password, damage) goes as it
    is and is named by its kind."""
    doc = office.kind(raw)
    if doc is None:
        return None
    # Claude Code resends the whole chat every turn: a file already done this
    # session is not unzipped and scanned again (fresh review). The rules are in
    # the key: after a new "Always mask" or "Never hide" word the file is read
    # again (security review 2026-12-13), the same as plain text.
    key = style + "\x00" + ruleset_file.fingerprint() + "\x00" + hashlib.sha256(raw).hexdigest()
    if cache is not None and key in cache:
        done, texts = cache[key]
        for t in () if _origin.get()[0] == "again" else texts:      # the chat's history is not read again (4 s a turn for a big file)
            visit(t)            # sent again = counted again (open item 50); the engine remembers the answers
        return done
    texts: list[str] = []

    def noted(t: str) -> str:
        texts.append(t)
        return visit(t)

    try:
        out = office.mask_office(raw, noted)
    except office.SizeChanged:
        if picture.stats_of([hit for t in texts for hit in detect(t)])["secrets"]:
            raise office.SecretNotHidden from None
        out = None
    except filecheck.TooBig:
        out, doc = None, "too-large"
    done = (raw, [doc if doc == "too-large" else office.unmaskable_kind(raw) or doc]) if out is None else (out, office.not_read(out, detect))
    if cache is not None:
        cache[key] = (done, texts)
        if len(cache) > 32:
            cache.popitem(last=False)
    return done


# The strictest service refuses a picture over 5 MB of base64 (Amazon Bedrock;
# Anthropic's own API: 10 MB, docs read 2026-12-29).
PICTURE_MAX = 5_000_000
# shortcut: a chat with more blacked-out pictures than this has the oldest read again each turn.
_PICTURES_KEPT = 100_000_000


def _picture(payload: str, raw: bytes, session, style: str, tally) -> tuple[str, str | None]:
    """A picture sent as base64 (open item 82): (the same picture with the lines
    holding a value blacked out, None), or (as it came, the receipt word) when
    that can't be done safely — the same rules as an uploaded picture
    (``Pipeline._mask_plain_file``). ``tally`` gets what was found.

    Claude Code resends the whole chat every turn: the answer is kept, so each
    picture is read once and goes out as the same bytes every turn."""
    if not policy.file_uploads_on():
        return payload, "uploads-off"
    key = style + "\x00" + ruleset_file.fingerprint() + "\x00" + hashlib.sha256(raw).hexdigest()
    cache = session.picture_cache
    known = cache.get(key)
    if known is None:
        def detect(text: str) -> list[dict]:
            found = smart_models.detect(text, session.smart, session._ruleset_arg())
            return _drop_not_values(text, {"spans": found})["spans"] if found else found
        try:
            done = picture.redact(raw, detect)
        except Exception:            # an odd picture: it goes as it is, the message is never held up
            done = None
        out, st = (None, None) if done is None else (
            None if done[0] == raw else base64.b64encode(done[0]).decode("ascii"), done[1])
        if out and len(out) > max(PICTURE_MAX, len(payload)):
            out = st = None
        known = cache[key] = (out, st)
        while len(cache) > 1 and sum(len(o or "") for o, _ in list(cache.values())) > _PICTURES_KEPT:
            cache.popitem(last=False)
    out, st = known
    if st is None:
        return payload, "image"
    if st["finds"]:
        tally(MaskResult("", counts=st["counts"], secrets=st["secrets"], pii=st["pii"],
                         by_layer=st["by_layer"], validated=st["validated"], finds=st["finds"]))
    return out or payload, None


def _packed(prefix: str, payload: str, media: str, visit, detect=None, read: list | None = None, cache=None, style: str = "",
            see=None):
    """``payload`` claims to be base64. (replacement, receipt word(s) or None):

    * not base64 at all  -> it is readable text: masked as text;
    * base64 of text     -> decoded, masked, packed again (byte-identical
                            when nothing in it needed masking);
    * base64 of a Word / Excel / OpenDocument file -> masked inside, stays that file;
    * base64 of a picture -> its private lines blacked out (``see``, ``_picture``);
    * base64 of other bytes -> left exactly as it is, and named in the receipt.

    ``read``: a file Omna opened and checked is added to it (its fingerprint), so
    the report counts it under "Uploads protected" like a file uploaded the
    usual way (the numbers flowchart)."""
    raw = _b64_bytes(payload)
    if raw is None:
        return prefix + visit(payload), None
    if detect is not None:
        office_file = _office_file(raw, visit, detect, cache, style)
        if office_file is not None:
            out, unread = office_file
            if read is not None and not set(unread) & receipts.WHOLE_UNREAD:
                read.append(hashlib.sha256(raw).hexdigest())
            if out == raw:
                return prefix + payload, unread or None
            return prefix + base64.b64encode(out).decode("ascii"), unread or None
    if see is not None and office.unmaskable_kind(raw) == "image":
        out, word = see(payload, raw)
        if word is None and read is not None:
            read.append(hashlib.sha256(raw).hexdigest())
        return prefix + out, word
    text = _as_text(raw)
    if text is None:
        if len(payload) <= _SHORT_PAYLOAD and not office.unmaskable_kind(raw):
            # Too short to be a file, and many plain values are valid base64
            # by accident (a card number, a key): let the engine look at it.
            # A real picture or PDF (its file signature) is never text: a
            # stand-in written into its base64 broke it (row 36).
            seen = visit(payload)
            if seen != payload:
                return prefix + seen, None
        return prefix + payload, _media_word(media)
    if len(payload) <= _SHORT_PAYLOAD:
        # A plain value can be valid base64 of "text" by accident: the engine
        # sees the raw characters first (hardening from /security-review).
        seen = visit(payload)
        if seen != payload:
            return prefix + seen, None
    masked = visit(text)
    if read is not None and len(payload) > _SHORT_PAYLOAD:
        read.append(hashlib.sha256(raw).hexdigest())   # a text file sent as base64, read and checked
    if masked == text:
        return prefix + payload, None
    return prefix + base64.b64encode(masked.encode("utf-8")).decode("ascii"), None


def _text_in_data_url(value: str, visit) -> str | None:
    """For a string that is NOT in a file-carrying place: if it is a
    ``data:…;base64,`` address whose payload is base64 of plain text, the same
    address with that text masked; else None (the caller masks the string as
    ordinary text, as it always did)."""
    m = _DATA_URL_RE.match(value)
    if not m or not m[3]:
        return None
    raw = _b64_bytes(value[m.end():])
    text = _as_text(raw) if raw is not None else None
    if text is None:
        return None
    if len(value) <= _SHORT_PAYLOAD and visit(value) != value:
        return None        # the engine finds a value in the raw string: mask it as plain text
    masked = visit(text)
    prefix = _data_prefix(m, visit)
    if masked == text:
        return prefix + value[m.end():]
    return prefix + base64.b64encode(masked.encode("utf-8")).decode("ascii")


def _media(parent: dict | None, key: str | None, value: str, visit, detect=None, read: list | None = None, cache=None, style: str = "",
           see=None):
    """A value in a place that carries a FILE (a picture, a PDF, a file as
    base64 or a ``data:`` address). Returns (replacement, receipt word or None).

    Only real bytes are left alone — base64 that does not decode to text. The
    label is never trusted: a ``data:`` prefix or a media type in front of
    readable text is still readable text, and it is masked (``_packed``).

    (The first version believed the prefix: any string that merely STARTED
    with ``data:a/b,`` went out unmasked, which the released version did not
    do — found by /security-review, 2026-11-14.)"""
    m = _DATA_URL_RE.match(value)
    if m:
        media, prefix, payload = (m[1] or "text/plain"), _data_prefix(m, visit), value[m.end():]
        if not m[3]:
            return prefix + visit(payload), None          # "data:text/plain,the text itself"
        return _packed(prefix, payload, media, visit, detect, read, cache, style, see)
    media = str((parent or {}).get("media_type") or (parent or {}).get("mime_type") or "")
    if not media and key in ("image_url", "b64_json"):
        media = "image/"
    return _packed("", value, media, visit, detect, read, cache, style, see)


_MEDIA_KEYS = frozenset({"data", "url", "image_url", "b64_json", "file_data"})


def _skip_in(parent: dict, key: str, value) -> bool:
    """Keys whose meaning depends on the object they sit in. They used to be
    skipped everywhere, so text under them never got masked (architecture
    review, MASTER #177): an Anthropic text document keeps its words in
    ``data``, a link carries ``?token=ghp_…`` in ``url``, OpenAI's ``user`` is
    often an email, and a chat message's ``name`` is the person speaking."""
    if key == "data":
        # Media and file bytes stay byte-identical; a text document, or an
        # object a chat site wraps its message in, is prose to be masked.
        if not isinstance(value, str) or parent.get("type") == "text":
            return False
        media = str(parent.get("media_type") or parent.get("mime_type") or "")
        return parent.get("type") in ("base64", "image", "file", "input_image") or (
            bool(media) and not media.startswith("text/"))
    if key in ("url", "image_url"):
        # Embedded picture bytes stay byte-identical; a web link is text, and
        # carries ?token=… often enough to be masked (it used to be skipped
        # whole — /security-review 2026-11-12).
        return isinstance(value, str) and value.startswith("data:")
    if key == "name":
        # A tool's or a function's name is an identifier the API matches
        # against the tool list: kept. Any other "name" is somebody's text —
        # a message's speaker, a FILE's name, a project's — and is masked. It
        # used to be kept everywhere but on a message, so "Jane Doe SSN
        # 402-99-1234.txt" went out as it was (security review, finding 12).
        return is_tool_call(parent) or any(k in parent for k in _TOOL_SHAPE_KEYS)
    return False


# What sits next to a tool's or function's "name": OpenAI's ``function``
# {"name", "arguments"}, Gemini's ``functionCall`` {"name", "args"} and
# ``functionResponse`` {"name", "response"}, a definition met outside
# ``tools`` {"name", "parameters" / "input_schema"}, a tool call {"name", "input"}.
_TOOL_SHAPE_KEYS = frozenset({"arguments", "args", "response", "parameters", "input_schema", "input", "tool_use_id"})


# A field a site names as one of its own identifiers ("requestId", "trace_id",
# "session", "hash", "version"). In data that is not a prompt, its value is
# the site's, not yours: masking it as a phone or card number broke the
# site's request (architecture review, MASTER #178). Secrets and email
# addresses are still masked there; nothing changes in a prompt.
_ID_KEY_CAMEL = re.compile(r"[a-z0-9](?:Id|Ids|ID|Uuid|Hash|Nonce|Ts|Timestamp|Time|Version)$")
_ID_KEY_PLAIN = re.compile(
    r"(?:^|[_\-.])(?:ids?|uuid|guid|nonce|hash|sha\d*|checksum|crc|etag|trace|span|session|sid|cid|rid|"
    r"ts|timestamp|time|version|build|rev|seq|index|offset)$", re.I)
ONLY_IN_IDS = frozenset({"EMAIL"})


def is_id_key(key: str | None) -> bool:
    return bool(key) and bool(_ID_KEY_CAMEL.search(key) or _ID_KEY_PLAIN.search(key))


def _skip(parent: dict, key: str, value, mode: str, depth: int) -> bool:
    if mode == _DATA:
        return False
    if mode == _TOOLDEF:
        return key in TOOLDEF_KEEP and not isinstance(value, dict)
    if depth == 0 and key in TOP_KEYS:
        # A setting holds a word ("auto", a model name, an id) or an object;
        # a sentence under a setting's name is somebody's text.
        return not _looks_like_text(value)
    if key in _IDENT_KEYS:
        return not _looks_like_text(value)
    return key in STRUCT_KEYS or _skip_in(parent, key, value)


def _child_mode(parent: dict, key: str, mode: str, depth: int = 1) -> str:
    if mode != _MSG:
        return mode
    if key in _TOOLDEF_KEYS:
        return _TOOLDEF
    if depth == 0 and key in _SCHEMA_KEYS:
        # "text" is an output schema only in its Responses shape
        # ({"format": …}); any other top-level "text" stays a message.
        v = parent.get(key)
        if key != "text" or (isinstance(v, dict) and "format" in v):
            return _TOOLDEF
    if key == "metadata" or (key == "input" and is_tool_call(parent)):
        return _DATA
    return _MSG


# Issue 16: OpenAI Responses tool calls that carry their own RESULT (what a
# connector, the code runner or a file search sent back: the person's data).
# Inside these, everything keeps full masking — not only what the agent wrote.
_CALLS_WITH_RESULTS = ("mcp_call", "code_interpreter_call", "file_search_call", "image_generation_call")   # a tuple: a malformed type (a list) must not crash the masking
_in_call_results: contextvars.ContextVar[bool] = contextvars.ContextVar("omna_in_call_results", default=False)


# Set while the walker is inside a field that holds the person's own text on
# a chat website (``sites.Site.person_text``).
# True while walking text the person put in the chat box (a user message) —
# the only text a smart-model name guess may be remembered from. Tool results,
# the AI's own calls, the system prompt and the tool list never teach Omna.
_typed: contextvars.ContextVar[bool] = contextvars.ContextVar("omna_typed", default=False)
# True inside a tool_result block: what a tool handed back to the AI.
_in_tool_result: contextvars.ContextVar[bool] = contextvars.ContextVar("omna_in_tool_result", default=False)
# True inside the AI's own earlier reply that the app sends back (Claude Code
# resends the whole chat): where Restore on reply put real values (row 35).
_in_reply: contextvars.ContextVar[bool] = contextvars.ContextVar("omna_in_reply", default=False)
# Where the part being walked came from, and its message's line (``_origins``).
_origin: contextvars.ContextVar[tuple[str, str]] = contextvars.ContextVar("omna_origin", default=("typed", ""))
_origin_ids: contextvars.ContextVar[dict[int, tuple[str, str]]] = contextvars.ContextVar("omna_origin_ids", default={})
# Claude Code's Read tool: "     1\tline" (older builds "     1\u2192line").
_READ_LINE = re.compile(r" *(\d+)(?:\t|\u2192)")


def _read_lines(s: str):
    """Bug 10 (2026-12-15): Read output's line numbers cut a value wrapped over
    two lines in half, and neither half looked like a secret. When ``s`` starts
    with numbered lines counting up by one, return (prefix of each line, the
    text without them); lines after that run keep the prefix "". Else None."""
    lines = s.split("\n")
    prefixes: list[str] = []
    last = None
    for line in lines:
        m = _READ_LINE.match(line)
        if not m or (last is not None and int(m[1]) != last + 1):
            break
        prefixes.append(m[0])
        last = int(m[1])
    if len(prefixes) < 2:
        return None
    prefixes += [""] * (len(lines) - len(prefixes))
    return prefixes, "\n".join(line[len(p):] for p, line in zip(prefixes, lines))


def _renumber(prefixes: list[str], plain: str, masked: str) -> str:
    """Put each line's number back in front of the masked text, unchanged.
    Each masked line goes to the line of the file it starts on; a line a
    stand-in swallowed keeps its number on an empty line, so every number
    still names the same line of the file."""
    old, new = plain.split("\n"), masked.split("\n")
    if len(old) == len(new):
        return "\n".join(p + line for p, line in zip(prefixes, new))
    lines: list[list[str]] = [[] for _ in old]
    # Whole lines first (fast: a security review timed a letter-by-letter
    # comparison at 16 s on a 2,000-line file). In a changed block each masked
    # line goes to the first file line that starts with the same words before
    # its first stand-in, never above the line before it.
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        at = i1
        for line in new[j1:j2]:
            if tag != "equal":
                head = line[:m.start()] if (m := TOKEN_RE.search(line)) else line
                if head:
                    at = next((q for q in range(at, i2) if old[q].startswith(head)), at)
            lines[min(at, i2 - 1) if i2 > i1 else max(i1 - 1, 0)].append(line)
            at += 1
    return "\n".join(p + "\n".join(got) for p, got in zip(prefixes, lines))


_in_person_text: contextvars.ContextVar[bool] = contextvars.ContextVar("omna_in_person_text", default=False)


def _walk(obj, visit, mode: str = _MSG, key: str | None = None, depth: int = 0, in_tool: bool = False,
          media=None, person: frozenset | None = None):
    """Visit every string that is someone's content; ``visit(s, key, in_tool)``
    returns its replacement. ``in_tool``: the string is part of a tool CALL
    (finding 2). One walker for masking and restoring, so whatever is masked
    can be put back.

    ``media(parent, key, value)`` (masking only) is handed every string that
    is BYTES, not prose — base64 media, a ``data:`` address, a long opaque
    run — and returns what to send in its place (finding 7)."""
    if isinstance(obj, str):
        if _is_blob(obj):
            # A long run of base64 characters. Skipped as it always was when
            # restoring; when masking it is opened: text inside is masked.
            return media(None, key, obj) if media is not None else obj
        if media is not None and _DATA_URL_RE.match(obj):
            if key in _MEDIA_KEYS:
                return media(None, key, obj)      # a file handed over as a data: address
            # Elsewhere a data: address is opened only when it is base64 of
            # plain text (masked inside); anything else is somebody's text
            # and goes to the engine below, whatever it starts with — exactly
            # as before this function knew about media.
            opened = _text_in_data_url(obj, lambda t: visit(t, key, in_tool))
            if opened is not None:
                return opened
        return visit(obj, key, in_tool)
    if isinstance(obj, list):
        return [_walk(item, visit, mode, key, depth + 1, in_tool, media, person) for item in obj]
    if isinstance(obj, dict):
        origins = _origin_ids.get()
        if origins and id(obj) in origins:
            tok = _origin.set(origins[id(obj)])
            ids_tok = _origin_ids.set({})
            try:
                return _walk(obj, visit, mode, key, depth, in_tool, media, person)
            finally:
                _origin_ids.reset(ids_tok)
                _origin.reset(tok)
        here = in_tool or is_tool_call(obj)
        if obj.get("type") in _CALLS_WITH_RESULTS:
            res = _in_call_results.set(True)
            try:
                return _walk({**obj, "type": None}, visit, mode, key, depth, True, media, person) | {"type": obj["type"]}
            finally:
                _in_call_results.reset(res)
        out = {}
        role = obj.get("role")
        t_tok = None
        if role == "user":
            t_tok = _typed.set(True)
        elif here or role in ("assistant", "system", "tool", "developer") or obj.get("type") == "tool_result":
            t_tok = _typed.set(False)
        r_tok = _in_tool_result.set(True) if obj.get("type") == "tool_result" else None
        a_tok = _in_reply.set(role in ("assistant", "model")) if role is not None else None
        try:
            return _walk_dict(obj, out, visit, mode, key, depth, here, media, person)
        finally:
            if a_tok is not None:
                _in_reply.reset(a_tok)
            if t_tok is not None:
                _typed.reset(t_tok)
            if r_tok is not None:
                _in_tool_result.reset(r_tok)
    return obj


def _walk_dict(obj, out, visit, mode, key, depth, here, media, person):
    if True:
        for k, v in obj.items():
            if _skip(obj, k, v, mode, depth):
                out[k] = media(obj, k, v) if media is not None and k in _MEDIA_KEYS and isinstance(v, str) and v else v
            else:
                tok = _in_person_text.set(True) if person and k in person else None
                try:
                    out[k] = _walk(v, visit, _child_mode(obj, k, mode, depth), k, depth + 1,
                                   here or k in _TOOL_KEYS, media, person)
                finally:
                    if tok is not None:
                        _in_person_text.reset(tok)
        return out


# Claude Code's billing line: a system block of its own, exactly
# "x-anthropic-billing-header: name=value; name=value;". Anthropic checks it
# and refuses the whole request if it was edited (400 "x-anthropic-billing-header
# is a reserved keyword"). Found 2026-11-15: the compact smart model read "cc_"
# and "cli" in it as names, and Claude Code stopped working through Omna. It is
# the AI company's billing check, not anything the person typed, so it goes
# byte-for-byte — only as its own system block, and only while it holds
# nothing but settings (a word, "=", a value of letters, digits, ".", "_", "-").
_BILLING_LINE = re.compile(r"x-anthropic-billing-header:(?: [a-z][a-z0-9_]*=[A-Za-z0-9._-]*;)+")


# Claude Code's identity for Anthropic: metadata.user_id is exactly
# {"device_id": 64 hex, "account_uuid": uuid, "session_id": uuid} (2026-11-15:
# smart masking read pieces of the ids as secrets). Random ids, no person's
# text; Anthropic uses them for its own limits and abuse checks. Spared only in
# exactly that shape — any other user_id (an email, a name) is masked.
_HEX = "[0-9a-f]"
_UUID = f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}"
_CLAUDE_CODE_USER_ID = re.compile(
    r'\{"device_id":"' + _HEX + r'{64}","account_uuid":"(?:' + _UUID + r')?","session_id":"' + _UUID + r'"\}')


def _claude_code_user_id(obj) -> bool:
    meta = obj.get("metadata") if isinstance(obj, dict) else None
    uid = meta.get("user_id") if isinstance(meta, dict) else None
    return isinstance(uid, str) and bool(_CLAUDE_CODE_USER_ID.fullmatch(uid))


def _billing_blocks(obj) -> list[int]:
    system = obj.get("system") if isinstance(obj, dict) else None
    if not isinstance(system, list):
        return []
    return [i for i, b in enumerate(system)
            if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
            and _BILLING_LINE.fullmatch(b["text"])]


# OWNER RULE 2026-11-15: Omna checks only the PERSON's data — what they type,
# paste, upload or attach, and what an agent reads or runs for them (tool
# results) — plus the earlier turns of the chat, which carry those values back
# (the AI's replies hold real values: Omna put them back for the person). What
# the app adds on its own is the app's, not the person's, and goes as it is:
# its instructions ("system", "instructions", "systemInstruction"), its tool
# list, its output schema, system/developer messages, and the notes Claude
# Code puts into the person's turn (verified 2026-11-15, Claude Code 2.1.325:
# the CLAUDE.md files, the account context, the commit-attribution note).
# Before this, the whole request was checked: never an owner decision; it
# made most false alarms (tool words read as names) and a ~25 s wait.
# Where the data lives in an AI API request: the conversation. Everything
# outside it (system prompt, tools, connectors, schemas, settings, ids) is
# the app's and goes as it is.
_CONVERSATION_KEYS = frozenset({"messages", "input", "contents", "prompt"})
_APP_ROLES = ("system", "developer")
_APP_NOTES = (
    "<system-reminder>\nCodebase and user instructions are shown below",
    "<system-reminder>\nAs you answer the user's questions, you can use the following context",
    "<system-reminder>\nAttribution for git commits",
    "<system-reminder>\nAuto-memory is shown below.\n\nContents of ",
)
# A sub-folder CLAUDE.md (or CLAUDE.local.md, .claude/rules/*.md), sent after
# the agent reads a file in that folder (recorded 2026-12-19, Claude Code
# 2.1.353). Owner 2026-12-14: instruction files are never masked.
_SUB_FOLDER_INSTRUCTIONS = re.compile(
    r"<system-reminder>\nContents of [^\n]*[/\\](?:CLAUDE(?:\.local)?\.md|\.claude[/\\]rules[/\\][^\n/\\]+\.md):\n\n")
_NOTE_END = "</system-reminder>"
# Codex's own note at the start of a chat (recorded live 2026-11-16, Codex
# 0.169): the work folder, the shell, today's date, the time zone — today's
# date was masked as a birth date.
_CODEX_NOTE = ("<environment_context>", "</environment_context>")
# Codex's label block on every message of its conversation (same recording):
# a turn id and what kind of text the message holds ("user.text") — never
# the text itself.
_MESSAGE_LABELS = "internal_chat_message_metadata_passthrough"


def _is_app_note(text) -> bool:
    """One of Claude Code's own notes, and nothing else. A block that merely
    STARTS with a note is not the app's: an editor selection or an @-file
    glued behind it in the same block is the person's data (found 2026-11-15).
    So the note's own closing tag must be the end of the text; anything after
    it makes the whole block data (the rule's tiebreaker) and it is checked."""
    if not isinstance(text, str):
        return False
    if text.startswith(_CODEX_NOTE[0]):
        close = _CODEX_NOTE[1]
    elif text.startswith(_APP_NOTES) or _SUB_FOLDER_INSTRUCTIONS.match(text):
        close = _NOTE_END
    else:
        return False
    end = text.find(close)
    return end >= 0 and not text[end + len(close):].strip()


# Claude Code's role "system" turns inside the chat (2.1.325) are NOT on that
# list: they mix its own notes (hook/plugin text, tool notices) with data — a
# background agent's report, the lines the person selected in their editor,
# a file that changed on disk — and Claude Code glues neighbouring notes into
# one block, so an app note can carry data behind it (security review
# 2026-11-15, two rounds). Omna cannot cut such a block apart safely, so the
# rule's tiebreaker applies: when it cannot tell data from app text, it is
# data. Those turns are checked (fast masking, see mask_body); only a pure
# tool definition is skipped.
# A tool definition handed over mid-chat is the app's, like the tool list.
_APP_BLOCK_TYPES = ("tool_addition",)


def _is_api_request(obj) -> bool:
    """An AI API request: {"model" + "messages" / "input"}. Gemini names the
    model in the address, not the body: "contents" alone. Google's Code
    Assist envelope (Antigravity CLI, recorded live 2026-11-16) wraps a
    Gemini request under "request"."""
    return isinstance(obj, dict) and not _site_chat(obj) and (
        "contents" in obj or _code_assist(obj)
        or (isinstance(obj.get("model"), str) and any(k in obj for k in ("messages", "input"))))


def _code_assist(obj) -> bool:
    """{"project", "model", "request": {"contents", …}}: every field outside
    "request" is the app's (project, request id, model, its own name)."""
    inner = obj.get("request") if isinstance(obj, dict) else None
    return isinstance(inner, dict) and "contents" in inner and "contents" not in obj


is_api_request = _is_api_request      # the system door asks this of a WebSocket message


def _site_chat(obj) -> bool:
    """chatgpt.com's own message request (recorded live 2026-11-15): it has
    "model" + "messages" like an API request, but each message names its
    sender under "author", never "role" — the website's body, not the API's.
    (Codex on the same site sends the real Responses shape.)"""
    msgs = obj.get("messages")
    return isinstance(msgs, list) and bool(msgs) and all(
        isinstance(m, dict) and isinstance(m.get("author"), dict) and "role" not in m for m in msgs)


def _site_tool_list(obj) -> bool:
    """A chat website's own tool list: every entry a tool's definition — a
    one-word name with its input schema, or with a one-word type (claude.ai's
    built-in tools: {"type": "widget", "name": "weather_fetch"}). Anything
    else under "tools" is somebody's text."""
    def word(v) -> bool:
        return isinstance(v, str) and bool(v) and not _looks_like_text(v)

    tools = obj.get("tools") if isinstance(obj, dict) else None
    return isinstance(tools, list) and bool(tools) and all(
        isinstance(t, dict) and word(t.get("name"))
        and ("input_schema" in t or "parameters" in t or (word(t.get("type")) and set(t) == {"name", "type"}))
        for t in tools)


def _app_parts(obj):
    """(view, put_back): ``view`` is the request with the app's own parts set
    to None, ``put_back(masked)`` returns them exactly as they came. Only an AI
    API request ({"model" + "messages" / "input"}, or Gemini's "contents"); a chat
    website's own body is left to the walker as before."""
    if not _is_api_request(obj):
        return obj, (lambda m, _u=None: m), {}
    if _code_assist(obj):
        # The envelope's own fields are the app's; the Gemini request inside
        # is judged by the same rule as one sent bare.
        inner_view, inner_back, unsure = _app_parts(obj["request"])
        view = {k: (inner_view if k == "request" else None) for k in obj}

        def put_back_envelope(masked, unsure_masked=None):
            return {k: (inner_back(masked[k], unsure_masked) if k == "request" else obj[k]) for k in obj}

        return view, put_back_envelope, unsure
    # The conversation is the data; every other field of the request is the
    # app's (owner 2026-11-15: "skip everything except the data").
    keys = {k for k in obj if k not in _CONVERSATION_KEYS}
    view = {k: (None if k in keys else v) for k, v in obj.items()}
    aside_msgs: dict[int, object] = {}
    aside_blocks: dict[tuple[int, int], object] = {}
    unsure: dict[int, object] = {}
    labels: dict[int, object] = {}
    mkey = next((k for k in ("messages", "input") if isinstance(obj.get(k), list)), None)
    if mkey:
        msgs = []
        for i, m in enumerate(obj[mkey]):
            if isinstance(m, dict) and _MESSAGE_LABELS in m:
                labels[i] = m[_MESSAGE_LABELS]
                m = {**m, _MESSAGE_LABELS: None}
            c = m.get("content") if isinstance(m, dict) else None
            # Anthropic's instructions live in the top-level "system" key, so
            # there a system turn inside the chat is judged by what it holds;
            # in OpenAI's shapes a system/developer message IS the instructions.
            app_role = isinstance(m, dict) and m.get("role") in _APP_ROLES and "system" not in obj
            if app_role or _is_app_note(c):
                aside_msgs[i] = m
                msgs.append(None)
                continue
            if isinstance(c, list):
                blocks = list(c)
                for j, b in enumerate(c):
                    t = b.get("text") if isinstance(b, dict) and b.get("type") in ("text", "input_text") else None
                    if _is_app_note(t) or (
                            m.get("role") == "system" and isinstance(b, dict) and b.get("type") in _APP_BLOCK_TYPES):
                        aside_blocks[(i, j)] = b
                        blocks[j] = None
                if blocks != c:
                    m = {**m, "content": blocks}
            if isinstance(m, dict) and m.get("role") == "system" and "system" in obj:
                unsure[i] = m        # masked apart, with fast masking (mask_body)
                msgs.append(None)
                continue
            msgs.append(m)
        view[mkey] = msgs

    def put_back(masked, unsure_masked=None):
        out = {k: (obj[k] if k in keys and k in obj else masked[k]) for k in obj}
        if mkey and (aside_msgs or aside_blocks or unsure_masked or labels):
            msgs = list(out[mkey])
            for i, m in aside_msgs.items():
                msgs[i] = m
            for i, m in (unsure_masked or {}).items():
                msgs[i] = m
            for (i, j), b in aside_blocks.items():
                content = list(msgs[i]["content"])
                content[j] = b
                msgs[i] = {**msgs[i], "content": content}
            for i, v in labels.items():       # last: a message set aside above was stored without them
                if isinstance(msgs[i], dict):
                    msgs[i] = {**msgs[i], _MESSAGE_LABELS: v}
            out[mkey] = msgs
        return out

    return view, put_back, unsure


# Where each part of an agent's request came from (owner 2026-12-22, open items
# 50 and 53): what counts under "Fields masked", and for which message. All of it
# is hidden, counted or not. Recorded from Claude Code 2.1.355 and Codex 0.179.
_NOT_THE_PERSON = ("This session is being continued from a previous conversation",       # the summary after /compact
                   "<system-reminder>\n[SYSTEM NOTIFICATION - NOT USER INPUT]")            # a helper agent's report
# Only in a request Claude Code itself marks as a helper's report: a person may paste these.
_A_REPORT = ("[SYSTEM NOTIFICATION - NOT USER INPUT]", "Another Claude session sent a message:")
_FILE_PARTS = ("document", "image", "file", "input_file", "input_image")


def _ai_wrote(m) -> bool:
    """A turn of the AI: everything up to it was sent before."""
    return isinstance(m, dict) and (m.get("role") in ("assistant", "model") or m.get("type") == "reasoning"
                                    or ("role" not in m and is_tool_call(m)))


def _parts_of(m) -> list[dict]:
    """A turn's blocks, or the turn itself when its text is not in blocks."""
    c = (m.get("content") or m.get("parts")) if isinstance(m, dict) else None
    whole = not isinstance(c, list) or m.get("role") == "tool"
    return ([m] if isinstance(m, dict) else []) if whole else [b for b in c if isinstance(b, dict)]


def _text_of(part: dict) -> str:
    t = part.get("text", part.get("content"))
    return t if isinstance(t, str) else ""


def _result(part: dict) -> tuple[str, str] | None:
    """(call id, tool name) when this part is what a tool handed back."""
    if isinstance(part.get("functionResponse"), dict):
        return "", str(part["functionResponse"].get("name") or "")
    kind = str(part.get("type") or "")
    if kind == "tool_result" or kind.endswith("_output") or part.get("role") == "tool":
        return str(part.get("tool_use_id") or part.get("call_id") or part.get("tool_call_id") or ""), ""
    return None


def _same(part: dict) -> str:
    """A block as text to compare: the same words as plain text or as a block,
    with or without a cache mark, are the same."""
    return (_text_of(part) if part.get("type", "text") == "text" else "") or json.dumps(
        {k: v for k, v in part.items() if k != "cache_control"}, sort_keys=True)


# What an app puts in the person's turn by itself. Any other "<" is the person's.
_APP_NOTE = re.compile(r"<(?:environment|system[-_]|user_instructions|permissions|skill|subagent|turn_aborted|collaboration"
                       r"|apps?_|plugins?_|personality|model_switch|local-command|command-)")


def _origins(obj, msgs: list, session) -> tuple[dict[int, tuple[str, str]], "turns.Ids", str]:
    """({id of a turn or block: (where it came from, its message's line)}, whose
    request this is, the line of the request). Where: "again" (sent before, or
    the AI's own words: +0), "web" (a page the agent opened: +0), "typed",
    "file", "helper" (a file a helper read) or a connected app's name."""
    billing = next((obj["system"][i]["text"] for i in _billing_blocks(obj)), "")
    ids = turns.ids_of(obj, billing)
    chats: turns.Turns = session.turns
    for m in filter(_ai_wrote, msgs):                # the tools a chat sent whole names itself
        openai = m.get("tool_calls")
        for call in [*_parts_of(m), *(openai if isinstance(openai, list) else [])]:
            fn = call.get("function") if isinstance(call, dict) else None
            name = (fn if isinstance(fn, dict) else call).get("name") if isinstance(call, dict) else None
            if name:
                chats.tool_called(str(call.get("call_id") or call.get("id")), str(name))
    end = len(msgs)
    while not ids.tool and end and _ai_wrote(msgs[end - 1]):
        end -= 1                     # a program that starts the AI's answer for it
    new_from = next((i + 1 for i in range(end - 1, -1, -1) if _ai_wrote(msgs[i])), 0)
    title = (ids.tool == "claude-code" and obj.get("tools") == [] and len(msgs) == 1
             and any("<session>\n" in _text_of(b) for b in _parts_of(msgs[0])))
    if title or ids.own:             # Claude Code names the chat, say: the typed words once more
        return {id(m): ("web" if any(_text_of(b).lstrip().startswith("Web page content:") for b in _parts_of(m)) else "again", "")
                for m in msgs}, ids, ""
    if not ids.tool:
        first = next((m for m in msgs if isinstance(m, dict) and m.get("role") == "user"), None)
        ids.chat = "any " + hashlib.sha256("\0".join(map(_same, _parts_of(first))).encode("utf-8", "surrogatepass")).hexdigest()
    helper = bool(ids.agent)
    out: dict[int, tuple[str, str]] = {}
    fresh: list[tuple[int, str, bool]] = []          # (block, where, does it go with the message before)
    copies: dict[str, int] = {}
    typed = ""
    for i, m in enumerate(msgs):
        parts = _parts_of(m)
        beside_results = any(_result(p) for p in parts)
        if i < new_from and isinstance(m, dict):
            out[id(m)] = ("again", "")       # what stands beside its blocks (an old tool call); the blocks say their own
        for part in parts:
            text, got = _text_of(part), _result(part)
            where = chats.came_from(*got) if got else "typed"
            if got and part.get("is_error") is True and where == "report":
                chats.tool_failed(ids, got[0])
            if not got and ids.tool == "claude-code" and text.lstrip().startswith("Web page content:"):
                where = "web"                                    # WebFetch hands the page to a small model
            if where == "web":
                out[id(part)] = ("web", "")
                continue
            if i < new_from or where == "report" or not got and text.startswith(_NOT_THE_PERSON + _A_REPORT * ids.notice) or m.get("type") == "agent_message":
                out[id(part)] = ("again", "")
                continue
            if ids.tool:
                # The same words come as plain text or as a block. A chat sent whole
                # knows a part by its place; one sent in new parts only (every message
                # stands first) by the reply it follows; both by its message's own id.
                same = _same(part)
                copies[same] = copies.get(same, 0) + 1           # two equal paragraphs in one message are two
                spots = [f"at {ids.after} {i}"] + ([f"in {ids.prompt}"] if ids.prompt else [])
                marks = {hashlib.sha256(f"{ids.chat}\0{ids.agent}\0{s}\0{copies[same]}\0{same}".encode(
                    "utf-8", "surrogatepass")).hexdigest() for s in spots}
                known = bool(marks & session.counted)
                session.counted |= marks
                if known:
                    out[id(part)] = ("again", "")
                    continue
            if helper:
                fresh.append((id(part), "helper" if got else "again", False))
                continue
            if not got and (part.get("type") in _FILE_PARTS or m.get("role") == "system" or text.startswith("<system-reminder>")):
                where = "file"
            said = where == "typed" and (
                text.startswith(turns.MID_TURN) or not beside_results
                and not (ids.tool == "claude-code" and ids.prompt)
                and not (_APP_NOTE.match(text) if not ids.tool else text.startswith("<")))
            if not ids.tool and where == "file" and m.get("role") == "user" and part.get("type") in _FILE_PARTS and not beside_results:
                said = True                  # a picture or a file with no words is a message too
            if said:
                typed = os.urandom(8).hex()
            fresh.append((id(part), where, bool(got)))
    line, before = chats.lines(ids, typed)
    out.update({k: (where, before if old else line) for k, where, old in fresh})
    return out, ids, line


# Robot-check answers a page puts into its own requests (hCaptcha, reCAPTCHA,
# Cloudflare Turnstile, Arkose). The AI company's security layer: never
# masked, on any site, in any request (owner rule 2026-10-25; issue 19 —
# claude.ai's payment token was swapped by the JWT rule).
ROBOT_CHECK_KEYS = frozenset({
    "client_attestation", "hcaptcha_token", "h-captcha-response", "g-recaptcha-response",
    "recaptcha_token", "cf-turnstile-response", "turnstile_token", "arkose_token", "captcha_token",
})


def _put_back(session) -> bool:
    """Restore on reply is on now, or put a real value back earlier this run."""
    return live_policy().restore_browser or getattr(session, "put_back", False)


def mask_body(session: MaskingSession, obj, style: str = TOKENS, careful: bool = False):
    """Return (masked_copy, counts, labels). ``obj`` is not modified.

    ``counts`` maps entity name -> occurrences and carries reserved keys that
    the receipt writer pops off: ``_secrets`` / ``_pii`` (totals by layer),
    ``_validated`` (catches a checksum actually proved), ``_layer_L1`` etc.,
    ``_finds`` (the masking engine's L6 events, grouped — #184) and
    ``_not_read`` (pictures, PDFs and other bytes that went out unread).

    ``labels`` are the numbered token names minted for this body ("EMAIL_1"),
    whatever the style. Receipts count those, so the audit trail is the same
    under both styles even when the masked body carries no brackets at all.

    ``careful``: data that is not a prompt — a field named as the site's own
    identifier keeps everything but secrets and emails (``is_id_key``).
    """
    counts: dict[str, int] = {}
    labels: list[str] = []
    finds: list[list[dict]] = []
    sent: list[list[dict]] = []          # the finds the person just sent (open item 50)
    again: list[list[dict]] = []         # the old chat sent again: "duplicates hidden again" (open item 53)
    line, ids = "", None                 # the message this request belongs to (turns.py)
    said_in: dict[str, str | None] = {}  # a website's typed text -> the field it was first in
    obj_system = obj.get("system") if isinstance(obj, dict) else None

    c = counts

    # A chat website's own body (recorded live, ``sites.Site.person_text``):
    # the person's fields get smart masking, the site's own fields fast
    # masking, its tool list goes as it is (owner rule 2026-11-15; before
    # this, 35 of claude.ai's own fields were edited in one request).
    website = not _is_api_request(obj) and not any(x.api and x.name == sending_site() for x in sites.SITES)
    person = None if _is_api_request(obj) else sites.person_text(sending_site())
    site_tools = obj["tools"] if person is not None and _site_tool_list(obj) else None
    if site_tools is not None:
        obj = {**obj, "tools": None}

    def mask_text(text: str, only):
        if person is not None and not _in_person_text.get():
            with smart_models.rules_only():
                return session.mask_text(text, style=style, only=only)
        return session.mask_text(text, style=style, only=only)

    own = sites.as_is(sending_site()) if person is not None else frozenset()

    def not_the_persons(key: str | None) -> bool:
        """The company's security check (``sites.Site.as_is``), any website; or, on a
        website, anything but the person's fields (decision 1, rebuild 2026-12-07)."""
        return key in own or (website and (key or "").lower() in ROBOT_CHECK_KEYS) or (
            careful and person is not None and not _in_person_text.get())

    def tally(r: MaskResult, s: str, key: str | None) -> None:
        """Add what was found in one text or picture (``s``) to this request's counts."""
        # A website may carry the typed message in two fields (Perplexity, Poe): one message.
        where, its_line = _origin.get()
        count = where not in ("again", "web") and (
            person is None or not _in_person_text.get() or said_in.setdefault(s, key) == key)
        if r.finds:
            finds.append(r.finds)
            fps = {x for f in r.finds for x in f.get("fp") or ()}
            if count:
                sent.append([{**f, "from": where, **({"msg": its_line} if its_line and its_line != line else {})} for f in r.finds])
                session.web_only -= fps
                session.not_web |= fps
            elif where == "web":
                session.web_only |= fps - session.not_web
            elif where == "again":       # a page's own details, repeated by the AI, are no duplicates of yours
                again.append([f for f in r.finds if not f.get("fp") or set(f["fp"]) - session.web_only])
        for k, n in r.counts.items():
            c[k] = c.get(k, 0) + n
        if r.secrets:
            c["_secrets"] = c.get("_secrets", 0) + r.secrets
        if r.pii:
            c["_pii"] = c.get("_pii", 0) + r.pii
        if r.validated and count:
            c["_validated"] = c.get("_validated", 0) + r.validated
        if r.left_visible:
            c["_left_visible"] = c.get("_left_visible", 0) + r.left_visible
        if r.always_masked:
            c["_always_masked"] = c.get("_always_masked", 0) + r.always_masked
        for layer, n in r.by_layer.items():
            k = f"_layer_{layer}"
            c[k] = c.get(k, 0) + n

    def fn(s: str, key: str | None = None, _in_tool: bool = False) -> str:
        if not_the_persons(key):
            return s
        if careful and person is not None and (key in sites.LABEL_KEYS or is_id_key(key)):
            return s            # the site's label next to the typed words: a file's name, id, picture pointer (decision 1)
        only = ONLY_IN_IDS if careful and is_id_key(key) else None
        if _in_tool_result.get() and not _in_tool:
            split = _read_lines(s)
            if split is not None:   # mask the file as written, then number it again
                return _renumber(split[0], split[1], fn(split[1], key, _in_tool))
        if _in_tool and not _in_call_results.get():
            # Issue 16 (owner 2026-12-05): what the agent writes (its commands,
            # the files it writes) is its own text mixed with the person's
            # values — the tiebreaker case: fast masking, never smart. Values
            # Omna put back into it (a name only smart masking knew) get their
            # stand-ins again first.
            # Only once Omna has put a real value back can one be in it (even
            # if Restore on reply was turned off since): otherwise a word there
            # is the agent's own and a false alarm must not spread into it.
            k = session.mask_known(s, style=style) if _put_back(session) else MaskResult(s)
            with smart_models.rules_only():
                r = _merged(k, session.mask_text(k.masked, style=style, only=only))
        else:
            # Row 35: a value Omna put back into the AI's earlier reply may have
            # lost the keyword it was caught by ("password: ..."), so the rules
            # alone would let it through: its stand-in first, as in tool calls.
            k = session.mask_known(s, style=style) if _in_reply.get() and _put_back(session) else MaskResult(s)
            with engine_learn_names(_typed.get() or _in_person_text.get()):
                r = mask_text(k.masked, only)
            if k.labels:
                r = _merged(k, r)
        masked = r.masked
        if r.masked == s and key and _CRED_KEY.search(key) and s and not any(ch.isspace() for ch in s):
            # {"password": "S3cure-Horse-Battery-99"}: each value is masked on
            # its own, so the engine never saw the word that makes it a
            # password (finding 4). Ask again WITH its name, using the
            # engine's own rule (keyword + entropy floor), and keep the value.
            with (smart_models.rules_only() if _in_tool else contextlib.nullcontext()):
                r2 = mask_text(f"{key}={s}", only)
            head = f"{key}="
            if r2.masked.startswith(head) and r2.masked[len(head):] != s:
                r, masked = r2, r2.masked[len(head):]   # never edit r2: the engine caches it
        elif (r.masked == s and key and _phone_key(key) and not _not_phone_key(key)
              and _PHONE_SHAPE.match(s) and 7 <= sum(ch.isdigit() for ch in s) <= 15):
            # {"phone": "020 7946 0958"}: the field's name is the phone word the
            # engine needs for a local number. Ask again with "phone: " before
            # it, the same way as a password above, and keep the value.
            with (smart_models.rules_only() if _in_tool else contextlib.nullcontext()):
                r2 = mask_text(f"phone: {s}", only)
            head = "phone: "
            if r2.masked.startswith(head) and r2.masked[len(head):] != s:
                r, masked = r2, r2.masked[len(head):]   # never edit r2: the engine caches it
        labels.extend(r.labels)
        tally(r, s, key)
        return masked

    not_read: list[str] = []
    files_read: list[str] = []
    # Claude Code resends the whole chat every turn: a picture or file already
    # named "Sent as-is" this session is not named again (row 34, the flowchart:
    # a re-sent history changes nothing).
    unread_seen = getattr(session, "unread_seen", set())

    def detect(text: str) -> list[dict]:
        """Where the values are, without minting stand-ins (what a file sent as
        base64 still holds in places Omna does not rewrite)."""
        return smart_models.detect(text, session.smart, session._ruleset_arg())

    def media(parent: dict | None, key: str | None, value: str) -> str:
        # The smart model in use is part of the file cache's key, like
        # plain text's: smart masking switched on re-reads a resent file.
        made_with = f"{style}\x00{smart_models.model_now(session.smart)}"
        out, word = _media(parent, key, value, lambda text: fn(text, key), detect, files_read,
                           getattr(session, "file_cache", None), made_with,
                           None if not_the_persons(key) else
                           lambda payload, raw: _picture(payload, raw, session, made_with,
                                                         lambda r: tally(r, payload, key)))
        if not word:
            return out
        h = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
        if h in unread_seen:
            return out
        unread_seen.add(h)
        for w in ([word] if isinstance(word, str) else word or []):
            if w not in not_read:
                not_read.append(w)
        return out

    whole = obj
    obj, put_back, unsure = _app_parts(obj)
    spared = _billing_blocks(obj)
    if spared:
        obj = {**obj, "system": [None if i in spared else b for i, b in enumerate(obj["system"])]}
    user_id = obj["metadata"]["user_id"] if _claude_code_user_id(obj) else None
    if user_id is not None:
        obj = {**obj, "metadata": {**obj["metadata"], "user_id": None}}
    # How much text the request holds decides which smart model reads it
    # (smart.request: a long agent request gets the compact model alone).
    origins: dict[int, tuple[str, str]] = {}
    if _is_api_request(whole):
        inner = obj["request"] if _code_assist(whole) else obj
        msgs = next((inner[k] for k in ("messages", "input", "contents") if isinstance(inner.get(k), list)), [])
        try:
            origins, ids, line = _origins(whole, [unsure.get(i, m) for i, m in enumerate(msgs)], session)
        except Exception:            # an odd request: count all of it; the count never stops the masking
            pass
    size = [0]
    _walk(obj, lambda t, _k, _i: size.__setitem__(0, size[0] + len(t)) or t)
    ids_tok = _origin_ids.set(origins)
    try:
        with smart_models.request(size[0]):
            masked = _walk(obj, fn, media=media, person=person)
        # Text Omna cannot tell apart (Claude Code's system turns: its own notes
        # glued to data) gets fast masking — the rules for secrets, emails, cards,
        # phones and values Omna already knows — not the smart models, which read
        # its plugin text as names (owner 2026-11-15: fewer false alarms).
        with smart_models.rules_only():
            unsure_masked = {i: _walk(m, fn, media=media) for i, m in unsure.items()}
    finally:
        _origin_ids.reset(ids_tok)
    if site_tools is not None:
        masked["tools"] = site_tools
    for i in spared:
        masked["system"][i] = obj_system[i]
    if user_id is not None:
        masked["metadata"]["user_id"] = user_id
    masked = put_back(masked, unsure_masked)
    if not_read:
        counts["_not_read"] = not_read  # type: ignore[assignment]
    # Each file counts once a session under "Uploads protected": the same file
    # resent with every turn of the chat is not a new upload (fresh review).
    seen = getattr(session, "files_seen", set())
    new = {h for h in files_read if h not in seen}
    seen |= new
    if new:
        counts["_files"] = len(new)
    if finds:
        counts["_finds"] = receipts.merge_finds(*finds)  # type: ignore[assignment]
        counts["_sent"] = receipts.merge_finds(*sent)  # type: ignore[assignment]
        counts["_again"] = receipts.merge_finds(*again)  # type: ignore[assignment]
    if ids is not None:
        counts["_turn"] = (ids, line)  # type: ignore[assignment]
    return masked, counts, sorted(set(labels))


# Reply parts that are a TOOL CALL — something the agent will run or write
# (finding 2). Anthropic content blocks; OpenAI Responses output items (every
# "*_call": function_call, custom_tool_call, local_shell_call, mcp_call, …);
# OpenAI chat's ``tool_calls`` / legacy ``function_call``.
_TOOL_BLOCK_TYPES = ("tool_use", "server_tool_use", "mcp_tool_use")
# Gemini writes a tool call as a part ``{"functionCall": {"name", "args"}}``.
_TOOL_KEYS = frozenset({"tool_calls", "function_call", "functionCall"})


def _merged(a: MaskResult, b: MaskResult) -> MaskResult:
    """``b`` masked ``a.masked`` further: one result for both steps."""
    counts, layers = dict(a.counts), dict(a.by_layer)
    for k, n in b.counts.items():
        counts[k] = counts.get(k, 0) + n
    for k, n in b.by_layer.items():
        layers[k] = layers.get(k, 0) + n
    return MaskResult(b.masked, counts, a.secrets + b.secrets, a.pii + b.pii, layers, b.validated,
                      a.labels + b.labels, b.finds, a.left_visible + b.left_visible,
                      a.always_masked + b.always_masked)


def is_tool_call(obj: dict) -> bool:
    t = obj.get("type")
    # "*tool_use" also covers Anthropic Managed Agents' events
    # (agent.custom_tool_use, agent.tool_use, agent.mcp_tool_use) — found by
    # /security-review, 2026-11-12.
    return isinstance(t, str) and (t in _TOOL_BLOCK_TYPES or t.endswith("_call") or t.endswith("tool_use"))


def restore_body(session, obj, tools=None):
    """Return a copy with every reversible token replaced by its real value.

    ``tools``: the restorer for TOOL CALLS inside the reply (an
    ``engine.ToolView``) — secrets stay stand-ins there by default (finding
    2). None restores tool calls like any other text."""
    tools = tools or session
    return _walk(obj, lambda s, _key, in_tool: (tools if in_tool else session).restore_text(s))
