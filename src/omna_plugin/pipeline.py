"""The mail room. Every door (API, system, deep) hands its traffic to this
one object: mask on the way out, restore on the way back, one receipt per
request. It owns nothing network-related."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote, urlencode

from . import batchexecute, filecheck, office, pdf, picture, protobuf, receipts, sites, turns, webchannel
from . import ruleset as ruleset_file
from . import smart as smart_models
from .body import ONLY_IN_IDS, ROBOT_CHECK_KEYS, _looks_like_text, is_api_request, is_id_key, mask_body, restore_body
from .engine import MaskingSession, ToolView, sending_site
from .policy import Policy, live_tool_rule
from .stream import StreamRestorer, TextRestorer
from .style import TOKENS


log = logging.getLogger("omna")

# Decision 1 (owner 2026-12-07): file names are labels, never masked.
FILE_NAMES_MASKED = False


@dataclass
class MaskStats:
    counts: dict[str, int] = field(default_factory=dict)
    secrets: int = 0
    pii: int = 0
    mask_ms: int = 0
    tokens: list[str] = field(default_factory=list)
    # Catches a checksum proved (IBAN, card, national IDs) — certainty, not a
    # probability. See MaskResult.validated for why we surface this rather
    # than an average confidence score.
    validated: int = 0
    by_layer: dict[str, int] = field(default_factory=dict)
    # A file the curl command recognised but cannot mask in place (PDF, old
    # binary Word/Excel, an image, PowerPoint): it went through as it is, and
    # the receipt says so (MASTER #160 step 3, owner decision "A").
    # Since the 2026-11-11 security review (finding 7) EVERYTHING Omna could
    # not read is named here, comma-joined ("zip", "unknown", "office-hidden",
    # "image" inside an agent's request …): never blocked, always on the
    # report (owner decision). ``add_not_masked`` is the one way to add.
    not_masked: str = ""
    # The masking engine's (omna-pii-mask) L6 events, grouped
    # (receipts.finds_of): the record's totals are worked out from these (#184).
    finds: list[dict] = field(default_factory=list)
    # The finds the person just sent, not the chat's history (open item 50).
    # None = all of them.
    sent: list[dict] | None = None
    # The old chat sent again: "duplicates hidden again" (open item 53), and the
    # message this request belongs to: (turns.Ids, its receipt line).
    again: list[dict] = field(default_factory=list)
    turn: tuple | None = None
    # Open item 63, Gemini's channel: False = its own opening or closing call,
    # no typed message in it (no record); and the message two requests carry.
    typed: bool = True
    msg: str = ""
    # Decision 19 (owner 2026-12-07): files and pictures in this request that
    # Omna checked and masked ("Uploads protected"), and those it could not
    # read at all ("Sent as-is").
    files: int = 0
    files_unread: int = 0
    # Owner item 53: the person's "Never hide" words left visible, and their
    # "Always mask" words hidden, in this request (counts only).
    left_visible: int = 0
    always_masked: int = 0


def _dumps_like(original: bytes, obj, new) -> bytes:
    """The new JSON written in the same form the site wrote it (issue 23).
    AI Studio sends compact JSON (no spaces) and refused every message Omna
    had rewritten with spaces (403, live 2026-12-06). When the original is
    exactly the compact form of what was read, the new body is compact too;
    otherwise as before."""
    raw = original.strip()
    for ascii_only in (False, True):
        if json.dumps(obj, ensure_ascii=ascii_only, separators=(",", ":")).encode("utf-8") == raw:
            return json.dumps(new, ensure_ascii=ascii_only, separators=(",", ":")).encode("utf-8")
    return json.dumps(new, ensure_ascii=False).encode("utf-8")


def _as_sent(body: bytes, careful: bool) -> bool:
    """May an unchanged body go out as its exact bytes? Only a chat website's
    own request that is not a chat message (golden rule, issue 20: settings,
    reports — byte for byte), and only with no escaped characters: the
    developer APIs and an escaped stand-in (``\\u005b``) keep being written
    out plainly, so a disguised stand-in is never passed on (test_proxy)."""
    return (careful and b"\\u" not in body and not _repeats_a_key(body)
            and not any(x.api and x.name == sending_site() for x in sites.SITES))


def _repeats_a_key(body: bytes) -> bool:
    """A A JSON object naming one field twice: the reader keeps only the last
    copy, so an earlier copy was never checked — such a body is re-written,
    never sent as its bytes (2nd fresh review 2026-12-06)."""
    seen = [False]

    def hook(pairs):
        if len({k for k, _ in pairs}) != len(pairs):
            seen[0] = True
        return dict(pairs)
    try:
        json.loads(body, object_pairs_hook=hook)
    except ValueError:
        return True
    return seen[0]


@dataclass
class MaskedBody:
    body: bytes | None
    stats: MaskStats
    refused: str | None = None   # "unparseable" | "mask-failed" | None


# The kinds that are a whole recognisable file Omna never masks in place. A
# PIECE of a file sent in parts may pass only when it is one of these
# (adapters/uploads._piece); "unknown" bytes in a piece are still refused.
WHOLE_FILE_KINDS = frozenset({"pdf", "old-office", "image", "pptx"})



_BOMS = ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))
_CONTROL = re.compile("[\x00-\x08\x0b\x0e-\x1f\x7f]")


def _legacy_text(data: bytes) -> tuple[str, bytes, str] | None:
    """Text that is not UTF-8, as (the text, byte-order mark, codec to write it back): UTF-16
    that starts with its byte-order mark, or Windows-1252 (no zero bytes, not
    valid UTF-8, every byte a letter). None for anything else — binary data
    included: a control character in the "text" means it was not text."""
    for bom, codec in _BOMS:
        if data.startswith(bom) and data[2:4] != b"\x00\x00" and len(data) % 2 == 0:
            try:
                text = data[2:].decode(codec)
            except UnicodeDecodeError:
                return None
            if _CONTROL.search(text):
                return None
            return text, bom, codec
        if data.startswith(bom):
            return None
    if b"\x00" in data or len(data) < 64:      # a few random bytes can look like Windows text (fresh review)
        return None
    try:
        data.decode("utf-8")
        return None                      # plain UTF-8: the usual path
    except UnicodeDecodeError:
        pass
    try:
        text = data.decode("cp1252")
    except UnicodeDecodeError:
        return None
    if _CONTROL.search(text):
        return None
    return text, b"", "cp1252"


def add_not_masked(stats: MaskStats, *kinds: str) -> None:
    """Name something that went out unread, once each, in first-seen order."""
    have = [k for k in stats.not_masked.split(",") if k]
    for k in kinds:
        if k and k not in have:
            have.append(k)
    stats.not_masked = ",".join(have)


def _merge(total: MaskStats, *more: MaskStats) -> None:
    """Add ``more`` to ``total``. For the thousands of parts of one file: all in one call."""
    if any(st.sent is not None for st in (total, *more)):
        total.sent = receipts.merge_finds(*(st.finds if st.sent is None else st.sent for st in (total, *more)))
    if any(st.finds for st in more):
        total.finds = receipts.merge_finds(total.finds, *(st.finds for st in more))
    if any(st.again for st in more):
        total.again = receipts.merge_finds(total.again, *(st.again for st in more))
    total.tokens = sorted(set(total.tokens).union(*(st.tokens for st in more)))
    for st in more:
        for k, v in st.counts.items():
            total.counts[k] = total.counts.get(k, 0) + v
        total.secrets += st.secrets
        total.pii += st.pii
        total.mask_ms += st.mask_ms
        total.validated += st.validated
        for k, v in st.by_layer.items():
            total.by_layer[k] = total.by_layer.get(k, 0) + v
        add_not_masked(total, *st.not_masked.split(","))
        total.turn = st.turn or total.turn
        total.files += st.files
        total.files_unread += st.files_unread
        total.left_visible += st.left_visible
        total.always_masked += st.always_masked


# A file Omna could not read AT ALL ("Sent as-is", decision 19) — as opposed to
# one it read with a part left unchecked (office-hidden, pdf-scanned-pages …).
WHOLE_UNREAD = receipts.WHOLE_UNREAD


def holds_secret(stats: MaskStats) -> bool:
    from .report import _is_secret_kind
    return bool(stats.secrets) or any(_is_secret_kind(str(k).upper()) for k in stats.counts)


def _count_file(stats: MaskStats) -> MaskStats:
    if any(k in WHOLE_UNREAD for k in stats.not_masked.split(",") if k):
        stats.files_unread += 1
    else:
        stats.files += 1
    return stats


# A file's NAME is text the AI reads ("Jane Doe SSN 402-99-1234.txt"); it
# went out as it was while the contents were masked (security review
# 2026-11-11, finding 12). An "extension" is short and plain, so the type
# survives: only the part before it is masked.
_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,8}")
# filename="…" (the browser's form: the bytes as they are, a quote as %22) and
# filename*=UTF-8''… (RFC 5987, percent-encoded) in a Content-Disposition line.
_CD_FILENAME_RE = re.compile(rb'(?i)(\bfilename=")((?:[^"\\\r\n]|\\.)*)(")')
_CD_FILENAME_STAR_RE = re.compile(rb"(?i)(\bfilename\*=(?:utf-8|UTF-8)'[^']*')([^;\r\n]*)")


def split_file_name(name: str) -> tuple[str, str]:
    """("report.final", ".pdf"); (".env", ""); ("README", "")."""
    dot = name.rfind(".")
    if dot <= 0 or not _EXT_RE.fullmatch(name[dot:]):
        return name, ""
    return name[:dot], name[dot:]


class Pipeline:
    def __init__(self, session: MaskingSession, tool_rule=None):
        self.session = session
        # What may go back into a tool call (finding 2). A callable, so the
        # saved setting is read when each reply is restored, not at start-up.
        self.tool_rule = tool_rule or live_tool_rule
        self._route_cache: dict[str, str] = {}
        self._turns_counted: dict[str, None] = {}     # Gemini turns already counted (_channel_json)

    # ------------------------------------------------------------ masking
    def mask_json(self, obj, style: str = TOKENS, careful: bool = False) -> tuple[object, MaskStats]:
        t0 = time.time()
        masked, counts, labels = mask_body(self.session, obj, style, careful=careful)
        c = dict(counts)
        by_layer = {k[len("_layer_"):]: c.pop(k) for k in [x for x in list(c) if x.startswith("_layer_")]}
        stats = MaskStats(
            secrets=c.pop("_secrets", 0),
            pii=c.pop("_pii", 0),
            validated=c.pop("_validated", 0),
            finds=c.pop("_finds", []),
            sent=c.pop("_sent", None),
            again=c.pop("_again", []),
            turn=c.pop("_turn", None),
            left_visible=c.pop("_left_visible", 0),
            always_masked=c.pop("_always_masked", 0),
            not_masked=",".join(c.pop("_not_read", [])),
            files=c.pop("_files", 0),
            by_layer=by_layer,
            counts=c,
            mask_ms=int((time.time() - t0) * 1000),
            tokens=labels,
        )
        return masked, stats

    def _detect(self, text: str) -> list[dict]:
        """Where the values are, with this session's settings (fast/smart,
        ruleset) — without minting stand-ins: a picture's values are blacked
        out, never sent as tokens, so they must not appear as "sent"."""
        from .engine import _drop_not_values
        with smart_models.for_text(text):
            found = smart_models.detect(text, self.session.smart, self.session._ruleset_arg())
        # The same false-alarm filters as a typed message (owner 2026-12-12: a screenshot's
        # calendar days and cities were blacked out; pictures skipped these filters).
        found = _drop_not_values(text, {"spans": found})["spans"] if found else found
        filecheck.step(any(s.get("layer") == "L2" for s in found))
        return found

    def mask_text(self, text: str, style: str = TOKENS, only: frozenset[str] | None = None) -> tuple[str, MaskStats]:
        t0 = time.time()
        with smart_models.for_text(text):
            r = self.session.mask_text(text, style=style, only=only)
        filecheck.step(r.secrets > 0)
        return r.masked, MaskStats(counts=dict(r.counts), secrets=r.secrets, pii=r.pii,
                                    validated=r.validated, by_layer=dict(r.by_layer),
                                    mask_ms=int((time.time() - t0) * 1000), tokens=list(r.labels),
                                    finds=list(r.finds), left_visible=r.left_visible,
                                    always_masked=r.always_masked)

    def mask_ws_message(self, text: str, style: str = TOKENS, agent: bool = False) -> tuple[str, MaskStats]:
        """One WebSocket message a tool or site sends. An agent's request sent
        that way (Codex signed in with a ChatGPT account, recorded live
        2026-11-16: {"type": "response.create", "model", "input"}) is an AI
        API request and gets the same rule as one sent by HTTP: the
        conversation is masked, the agent's own parts go as they are. As flat
        text, 37 of Codex's own fields were edited — two key names among them
        — and OpenAI refused the turn. Any other message is checked whole."""
        if agent and text.lstrip()[:1] == "{":
            try:
                obj = json.loads(text)
            except ValueError:
                obj = None
            if is_api_request(obj):
                masked, stats = self.mask_json(obj, style)
                return json.dumps(masked, ensure_ascii=False, separators=(",", ":")), stats
        if not agent and "\x1e" in text and sites.person_text(sending_site()) is not None:
            # SignalR (Copilot's message WebSocket, recorded live 2026-12-05,
            # issue 20): JSON records, each ended by \x1e. Each is read on its
            # own so the site's table applies; one that is not JSON falls
            # through to the flat-text check below (never sent unread).
            parts = text.split("\x1e")
            if all(p.lstrip()[:1] in ("{", "[") for p in parts if p.strip()):
                total, out = MaskStats(), []
                for p in parts:
                    if not p.strip():
                        out.append(p)
                        continue
                    m, st = self.mask_ws_message(p, style, agent)
                    out.append(m)
                    _merge(total, st)
                return "\x1e".join(out), total
        if not agent and text.lstrip()[:1] in ("{", "[") and sites.person_text(sending_site()) is not None:
            # A chat website that sends its message this way (grok.com,
            # recorded live 2026-11-16): the site's table says which fields
            # are the person's, exactly as for its HTTP bodies. As flat text
            # Grok's anti-abuse token was edited and it refused the message.
            try:
                obj = json.loads(text)
            except ValueError:
                obj = None
            if isinstance(obj, (dict, list)):
                masked, stats = self.mask_json(obj, style)
                return (text if masked == obj else json.dumps(masked, ensure_ascii=False, separators=(",", ":"))), stats
        return self.mask_text(text, style)

    def mask_proto(self, body: bytes, content_type: str, style: str = TOKENS) -> MaskedBody:
        """Mask a body in the packed binary format (``protobuf.py``): the
        Claude desktop app's messages since 5.x. Text that reads like writing
        (it has a space or an "@") is the person's and gets smart masking;
        a single word — an id, a model's or a tool's name — is the app's and
        gets fast masking (owner rule 2026-11-15, the tiebreaker). Raw bytes
        are never touched. Refused, never forwarded, when it cannot be read."""
        total = MaskStats()
        visit = self._proto_visit(total, style)
        try:
            out = (protobuf.rewrite_frames if protobuf.is_framed(content_type) else protobuf.rewrite)(body, visit)
        except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError):
            return MaskedBody(None, MaskStats(), refused="mask-failed")
        if out is None:
            return MaskedBody(None, MaskStats(), refused="unparseable")
        return MaskedBody(out, total)

    def _proto_visit(self, total: MaskStats, style: str) -> protobuf.Visit:
        def visit(text: str) -> str:
            if _looks_like_text(text):
                masked, st = self.mask_text(text, style)
            else:
                with smart_models.rules_only():
                    masked, st = self.mask_text(text, style)
            _merge(total, st)
            return masked
        return visit

    def _channel_json(self, total: MaskStats, style: str, typed: list[bool]):
        """Gemini's newer address (``/v1/executeGraphqlStream``, recorded live
        2026-12-25): the channel's values are JSON. The typed message is
        ``query.text`` — once plainly, once inside ``variablesJson`` (JSON
        written as a string). Only it is masked; Google's own fields, its
        anti-abuse token included, are written back exactly as they came.
        ``typed`` gets a True for a message."""
        def walk(node) -> bool:
            changed = False
            for k, v in (node.items() if isinstance(node, dict) else enumerate(node)):
                if k == "query" and isinstance(v, dict) and isinstance(v.get("text"), str):
                    masked, st = self.mask_text(v["text"], style)
                    # Gemini sends one message in two requests with the same
                    # "clientTurnId": the second is hidden again, counted once (the flowchart).
                    turn = node.get("clientTurnId") if isinstance(node, dict) else None
                    if isinstance(turn, str) and turn:
                        total.msg = turns._hash(turn)
                        if st.finds:
                            if turn in self._turns_counted:
                                st.sent, st.again = [], st.finds
                            self._turns_counted[turn] = None
                            while len(self._turns_counted) > 200:
                                self._turns_counted.pop(next(iter(self._turns_counted)))
                    _merge(total, st)
                    typed.append(bool(v["text"].strip()))
                    if masked != v["text"]:
                        v["text"], changed = masked, True
                elif isinstance(v, str) and str(k).endswith("Json") and v[:1] == "{":
                    try:
                        inner = json.loads(v)
                    except ValueError:
                        continue                # not JSON after all: Google's own value, as it came
                    if walk(inner):
                        node[k], changed = json.dumps(inner, ensure_ascii=False, separators=(",", ":")), True
                elif isinstance(v, (dict, list)):
                    changed = walk(v) or changed
            return changed

        def rewrite(raw: bytes) -> bytes:
            obj = json.loads(raw)
            # Opening and closing the channel is a "sessionRequest"; anything else counts.
            typed.append(not (isinstance(obj, dict) and "sessionRequest" in obj))
            if not isinstance(obj, (dict, list)) or not walk(obj):
                return raw
            return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return rewrite

    def mask_channel(self, body: bytes, style: str = TOKENS) -> MaskedBody:
        """Mask a message sent through Google's channel format
        (``webchannel.py``: the Gemini website since 2026-11). The text
        inside is treated exactly as in ``mask_proto``. Refused, never
        forwarded, when a value in it cannot be read."""
        total = MaskStats()
        visit = self._proto_visit(total, style)
        typed: list[bool] = []           # per value read: is a typed message in it

        def packed_value(packed: bytes) -> bytes | None:
            typed.append(webchannel.holds_message(packed))
            return protobuf.rewrite(packed, visit)

        try:
            out = webchannel.rewrite_form(body, packed_value, self._channel_json(total, style, typed))
        except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError, RecursionError):
            return MaskedBody(None, MaskStats(), refused="mask-failed")
        if out is None:
            return MaskedBody(None, MaskStats(), refused="unparseable")
        # "count=0": the channel is opened with nothing on it yet.
        total.typed = any(typed) or bool(total.finds) or not (typed or body.startswith(b"count=0"))
        return MaskedBody(out, total)

    def mask_batch(self, body: bytes, style: str = TOKENS) -> MaskedBody | None:
        """Mask a Google "batchexecute" form (``batchexecute.py``: the Gemini
        website's own calls). Each string is treated as in ``mask_proto``;
        Google's function names and the page's anti-forgery token go as they
        are. None when the body is not that format — the caller masks it the
        way it did before."""
        total = MaskStats()
        try:
            out = batchexecute.rewrite_form(body, self._proto_visit(total, style))
        except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError, RecursionError):
            return MaskedBody(None, MaskStats(), refused="mask-failed")
        return None if out is None else MaskedBody(out, total)

    def mask_file_name(self, name: str, style: str = TOKENS) -> tuple[str, MaskStats]:
        """A file's name with its values masked and its extension kept
        (finding 12). Never a path separator or a control character."""
        stem, ext = split_file_name(name)
        if len(stem.strip()) < 3:
            return name, MaskStats()
        masked, stats = self.mask_text(stem, style)
        if masked == stem:
            return name, stats
        masked = re.sub(r"[/\\\x00-\x1f]", "_", masked).strip() or "file"
        return masked + ext, stats

    def mask_content_disposition(self, value: bytes, style: str = TOKENS) -> tuple[bytes, MaskStats]:
        """A ``Content-Disposition`` line (of a form part, or of a raw
        upload's own headers) with the file name in it masked. Anything that
        is not readable as a name is left exactly as it was.

        Rebuild 2026-12-07, owner decision 1: a file's NAME is one of the
        labels packed around what the person sends ("never the site's own
        labels: file IDs, file names, chat IDs, model") — the same name is in
        the chat send's own fields, which go as they are, so the upload's copy
        goes as it is too (a renamed upload no longer matches the name the
        site announced). The file's CONTENT is still masked."""
        if not FILE_NAMES_MASKED:
            return value, MaskStats()
        total = MaskStats()

        def plain(m: re.Match) -> bytes:
            try:
                name = m[2].decode("utf-8").replace("%22", '"')
            except UnicodeDecodeError:
                return m[0]
            masked, st = self.mask_file_name(name, style)
            if masked == name:
                return m[0]
            _merge(total, st)
            return m[1] + masked.replace('"', "%22").replace("\r", "").replace("\n", "").encode("utf-8") + m[3]

        def star(m: re.Match) -> bytes:
            try:
                name = unquote(m[2].decode("ascii"), errors="strict")
            except (UnicodeDecodeError, ValueError):
                return m[0]
            masked, st = self.mask_file_name(name, style)
            if masked == name:
                return m[0]
            _merge(total, st)
            return m[1] + quote(masked, safe="").encode("ascii")

        out = _CD_FILENAME_STAR_RE.sub(star, _CD_FILENAME_RE.sub(plain, value))
        return out, total

    def mask_form_field(self, body: bytes, field: str, style: str = TOKENS) -> MaskedBody:
        """A chat send posted as a web form (``sites.form_sends``): only ``field``
        is masked; every other byte goes exactly as sent (the site's own
        security tokens included — never touched)."""
        try:
            parts = body.decode("utf-8").split("&")
        except UnicodeDecodeError:
            return MaskedBody(None, MaskStats(), refused="unparseable")
        total, changed = MaskStats(), False
        try:
            for i, part in enumerate(parts):
                k, eq, v = part.partition("=")
                if not eq or unquote(k.replace("+", " ")) != field:
                    continue
                text = unquote(v.replace("+", " "), errors="strict")
                masked, st = self.mask_text(text, style)
                _merge(total, st)
                if masked != text:
                    parts[i] = k + "=" + quote(masked, safe="").replace("%20", "+")
                    changed = True
        except (ValueError, UnicodeDecodeError, UnicodeEncodeError):
            return MaskedBody(None, MaskStats(), refused="mask-failed")
        return MaskedBody("&".join(parts).encode("utf-8") if changed else body, total)

    def mask_bytes(self, body: bytes, content_type: str, style: str = TOKENS, careful: bool = False) -> MaskedBody:
        """Mask a request body by content type. Never forwarded unmasked.

        Two distinct refusal reasons: "unparseable" means the body itself
        couldn't even be read as the shape its content-type promised (bad
        JSON syntax, bad text encoding); "mask-failed" means the body parsed
        fine but the masking step itself blew up on it (e.g. a lone Unicode
        surrogate that survives ``json.loads`` but can't be re-encoded to
        UTF-8). Both are refused, but callers may treat them differently.

        ``careful``: the body is not a prompt (see ``body.mask_body``).
        """
        ct = (content_type or "").lower()
        if "json" in ct:
            try:
                obj = json.loads(body)
            except ValueError:
                return MaskedBody(None, MaskStats(), refused="unparseable")
            try:
                masked, stats = self.mask_json(obj, style, careful=careful)
                if masked == obj and _as_sent(body, careful):
                    return MaskedBody(body, stats)   # nothing changed: the exact bytes (golden rule, issue 20)
                return MaskedBody(_dumps_like(body, obj, masked), stats)
            except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError):
                return MaskedBody(None, MaskStats(), refused="mask-failed")
        if "x-www-form-urlencoded" in ct:
            try:
                pairs = parse_qsl(body.decode("utf-8"), keep_blank_values=True)
            except (ValueError, UnicodeDecodeError, TypeError):
                return MaskedBody(None, MaskStats(), refused="unparseable")
            try:
                total, out = MaskStats(), []
                for k, v in pairs:
                    if k.lower() in ROBOT_CHECK_KEYS:
                        out.append((k, v))      # a robot check's answer: the company's security layer (issue 19)
                        continue
                    person = sites.person_text(sending_site()) if careful else None
                    if person is not None and k not in person:
                        # Not a chat message, on a recorded site (issue 20): only
                        # the person's fields — also inside a form value that is
                        # JSON (Meta AI's GraphQL "variables") — the rest as is.
                        obj = None
                        if v.lstrip()[:1] in ("{", "["):
                            try:
                                obj = json.loads(v)
                            except ValueError:
                                obj = None
                        if isinstance(obj, (dict, list)):
                            mo, st = self.mask_json(obj, style, careful=True)
                            out.append((k, v if mo == obj else json.dumps(mo, ensure_ascii=False, separators=(",", ":"))))
                            _merge(total, st)
                        else:
                            out.append((k, v))
                        continue
                    mv, st = self.mask_text(v, style, only=ONLY_IN_IDS if careful and is_id_key(k) else None)
                    out.append((k, mv))
                    _merge(total, st)
                if out == pairs:
                    return MaskedBody(body, total)   # nothing changed: the exact bytes (golden rule)
                return MaskedBody(urlencode(out).encode("utf-8"), total)
            except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError):
                return MaskedBody(None, MaskStats(), refused="mask-failed")
        if "multipart/form-data" in ct:
            return self._mask_multipart(body, content_type, style)
        if ct.startswith("text/"):
            try:
                text = body.decode("utf-8")
            except (ValueError, UnicodeDecodeError, TypeError):
                return MaskedBody(None, MaskStats(), refused="unparseable")
            if sites.person_text(sending_site()) is not None:
                # A chat website (its person's fields are recorded): JSON sent
                # as plain text is read as JSON, so the site's table applies;
                # any other text is the site's own (ChatGPT's page-speed
                # report, client test 2026-11-21: 98% of all false catches and
                # ~4 s of masking each) and gets the rules, not the smart model
                # (owner rule 2026-11-15, the tiebreaker). Emails, keys and
                # card numbers are still caught there.
                if text.lstrip()[:1] in ("{", "["):
                    try:
                        obj = json.loads(text)
                    except ValueError:
                        obj = None
                    if isinstance(obj, (dict, list)):
                        try:
                            masked, stats = self.mask_json(obj, style, careful=careful)
                            if masked == obj and _as_sent(body, careful):
                                return MaskedBody(body, stats)   # nothing changed: the exact bytes
                            return MaskedBody(_dumps_like(body, obj, masked), stats)
                        except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError):
                            return MaskedBody(None, MaskStats(), refused="mask-failed")
                try:
                    with smart_models.rules_only():
                        masked, stats = self.mask_text(text, style)
                    return MaskedBody(masked.encode("utf-8"), stats)
                except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError):
                    return MaskedBody(None, MaskStats(), refused="mask-failed")
            try:
                masked, stats = self.mask_text(text, style)
                return MaskedBody(masked.encode("utf-8"), stats)
            except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError):
                return MaskedBody(None, MaskStats(), refused="mask-failed")
        return MaskedBody(None, MaskStats(), refused="unparseable")

    def mask_upload_form(self, body: bytes, content_type: str, style: str = TOKENS) -> MaskedBody:
        """A multipart upload form: mask the file parts only, leave every other
        part byte-for-byte (see ``_mask_multipart(files_only=True)``)."""
        return self._mask_multipart(body, content_type, style, files_only=True)

    def mask_file(self, data: bytes, content_type: str, style: str = TOKENS) -> tuple[bytes, MaskStats]:
        """Mask an uploaded file if it is text; anything else comes back untouched.

        Browsers label files they don't recognise (.env, .pem, source code) as
        application/octet-stream, and those are exactly the files that carry
        secrets, so "is it text" is decided by the bytes (strict UTF-8, no NUL),
        not by the label. Word and Excel files are masked inside and stay Word
        and Excel files (``office.py``). Other binary formats (PDF, images,
        .doc, .ppt) go through as they are — masking those is MASTER #160.
        """
        out, stats = self._mask_file(data, content_type, style, same_size=False)
        return (data if out is None else out), _count_file(stats)

    def mask_file_same_size(self, data: bytes, content_type: str, style: str = TOKENS) -> tuple[bytes | None, MaskStats]:
        """``mask_file``, but the masked file is exactly as long as ``data``.

        For sites that announce the file's size before they upload it and then
        refuse any other size (ChatGPT, "file_size_mismatch", 2026-10-25). Text
        is filled up with spaces at its very end; Word and Excel files with
        their zip comment (``office.py``), .xls inside its own sectors. None when the masked file would be
        longer and cannot be shrunk: the caller refuses the upload, never
        sends it unmasked.
        """
        out, stats = self._mask_file(data, content_type, style, same_size=True)
        return out, _count_file(stats)

    def _mask_file(self, data: bytes, content_type: str, style: str, same_size: bool) -> tuple[bytes | None, MaskStats]:
        from .policy import file_uploads_on
        if not file_uploads_on():
            # The person switched File uploads off (issue 13): the file goes as
            # it is, and the record says so ("Sent as-is").
            return data, MaskStats(not_masked="uploads-off")
        if len(data) > filecheck.MAX_BYTES:
            return data, MaskStats(not_masked="too-large")
        done, error, secret = filecheck.run(lambda: self._read_file(data, content_type, style, same_size))
        if error is None:
            return done
        if secret or isinstance(error, office.SecretNotHidden):
            raise office.SecretNotHidden from None      # the only block: a secret Omna read and cannot hide
        log.warning("omna: a file could not be checked (%s): sent as it is, recorded", type(error).__name__)
        slow_or_big = isinstance(error, (filecheck.TooBig, filecheck.TooSlow, MemoryError))
        return data, MaskStats(not_masked="too-large" if slow_or_big else "engine-error")

    def _read_file(self, data: bytes, content_type: str, style: str, same_size: bool) -> tuple[bytes | None, MaskStats]:
        doc = office.kind(data)
        if doc is not None:
            total = MaskStats()
            parts: list[MaskStats] = []

            def mask(text: str) -> str:
                masked, st = self.mask_text(text, style)
                parts.append(st)
                return masked
            mask.undo = parts.pop       # type: ignore[attr-defined]  # office.titled_values
            try:
                try:
                    with self.session.one_save():
                        out = office.mask_office(data, mask, same_size=same_size)
                finally:
                    _merge(total, *parts)
            except office.SizeChanged:
                if same_size:
                    return None, total
                if holds_secret(total):
                    raise office.SecretNotHidden from None
                out = None
            if out is not None:
                # Places that are not masked (formulas, sheet names, links,
                # pictures inside …): the file still goes, the receipt says so.
                unsure = dataclasses.replace(total)
                add_not_masked(unsure, "office-unchecked")
                filecheck.keep((out, unsure))
                add_not_masked(total, *office.not_read(out, self._detect))
                return out, total
            # Locked with a password, damaged, or too big to open.
            return data, MaskStats(not_masked=office.unmaskable_kind(data) or doc)
        if office.is_rtf(data):
            total = MaskStats()

            def mask_rtf_text(text: str) -> str:
                masked, st = self.mask_text(text, style)
                _merge(total, st)
                return masked
            out, stats = office.mask_rtf(data, mask_rtf_text), total
        else:
            out, stats = self._mask_plain_file(data, content_type, style, same_size)
        if not same_size or len(out) == len(data):
            return out, stats
        if len(out) > len(data):
            return None, stats
        return out + b" " * (len(data) - len(out)), stats

    def _mask_plain_file(self, data: bytes, content_type: str, style: str, same_size: bool = False) -> tuple[bytes, MaskStats]:
        kind = office.unmaskable_kind(data)
        if kind == "image":
            # On a Mac: read it and black out the lines holding a value
            # (picture.py). Elsewhere, or when that can't be done safely, the
            # picture goes as it is and the receipt says so, as before.
            done = picture.redact(data, self._detect)
            if done is not None:
                out, st = done
                return out, MaskStats(counts=st["counts"], secrets=st["secrets"], pii=st["pii"],
                                      validated=st["validated"], by_layer=st["by_layer"],
                                      finds=st["finds"])
        if kind == "pdf":
            # On a Mac: paint over each value inside the PDF (pdf.py). Pages
            # without a value stay as they were. Otherwise: as before.
            done = pdf.redact(data, self._detect)
            if done is not None and same_size and len(done[0]) > len(data):
                # The painted pages are a picture, always bigger than a text PDF,
                # and ChatGPT refuses any other size: rebuild the pages as text.
                texts = pdf.page_texts(data)
                total = MaskStats()
                masked = []
                for t in texts:
                    m, st = self.mask_text(t, style)
                    _merge(total, st)
                    masked.append(m)
                rebuilt = pdf.from_texts(masked) if any(t.strip() for t in texts) else None
                if rebuilt is not None and len(rebuilt) <= len(data):
                    return rebuilt, total
            if done is not None:
                out, spans = done
                st = picture.stats_of(spans)
                # A painted page loses its comments and the file its
                # properties; pages left as they were keep theirs.
                stats = MaskStats(counts=st["counts"], secrets=st["secrets"], pii=st["pii"],
                                  validated=st["validated"], by_layer=st["by_layer"], finds=st["finds"])
                if not same_size or len(out) <= len(data):          # the size _read_file gives it
                    ready = out + b" " * (len(data) - len(out)) if same_size else out
                    filecheck.keep((ready, dataclasses.replace(stats, not_masked="pdf-unchecked")))
                return out, dataclasses.replace(stats, not_masked=",".join(pdf.not_read(data, out, self._detect)))
        if kind:
            return data, MaskStats(not_masked=kind)
        ct = (content_type or "").lower()
        if "json" in ct:
            with self.session.one_save():
                out = self.mask_bytes(data, ct, style)
            if out.refused is None:
                out.stats.sent, out.stats.again, out.stats.turn = None, [], None   # a file, whatever it holds: every copy in it was sent
                return out.body, out.stats
        if not data:
            return data, MaskStats()
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
            return data, MaskStats(not_masked="zip")       # a zip, or an Office file too damaged to open
        if data.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"\x28\xb5\x2f\xfd")):
            return data, MaskStats(not_masked="compressed")
        legacy = _legacy_text(data)
        if legacy is not None:
            # Text saved by Windows (Excel's "CSV" is Windows-1252, its "Unicode
            # Text" is UTF-16): read, masked, and written back the way it came.
            text, bom, codec = legacy
            masked, stats = self.mask_text(text, style)
            try:
                out = bom + masked.encode(codec)
            except UnicodeEncodeError:
                return data, MaskStats(not_masked="unknown")
            if same_size and len(out) < len(data):
                out += (" " * ((len(data) - len(out)) // len(" ".encode(codec)))).encode(codec)
            return out, stats
        if b"\x00" in data:
            return data, MaskStats(not_masked="unknown")   # not text: nothing Omna can read
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return data, MaskStats(not_masked="unknown")   # binary, or text in an encoding Omna does not know
        masked, stats = self.mask_text(text, style)
        return masked.encode("utf-8"), stats

    def _mask_multipart(self, body: bytes, content_type: str, style: str, files_only: bool = False) -> MaskedBody:
        """multipart/form-data: mask each text part, keep every byte of the framing.

        ``files_only``: mask only the parts that carry a file (``filename=``) —
        for storage forms whose other parts are a signature that must arrive
        exactly as signed (Perplexity's Amazon S3 upload, MASTER #176)."""
        boundary = next((v.strip().strip('"') for k, _, v in
                         (x.strip().partition("=") for x in content_type.split(";"))
                         if k.strip().lower() == "boundary"), "")
        delim = b"--" + boundary.encode("latin-1")
        if not boundary or not body.startswith(delim):
            return MaskedBody(None, MaskStats(), refused="unparseable")
        chunks = body.split(b"\r\n" + delim)
        first = chunks[0][len(delim):]          # b"\r\n<headers>\r\n\r\n<data>"
        total, out = MaskStats(), [chunks[0][:len(delim)]]
        # A website's form: its own fields (ids, flags) get fast masking only; the
        # person's fields and every field of a developer API keep smart (fresh reviewer 2026-12-14).
        site_fields = sites.person_text(sending_site())
        person = None if site_fields is None else {f.lower() for f in site_fields | sites.DEFAULT_PERSON_TEXT}
        try:
            for i, chunk in enumerate([first] + chunks[1:]):
                if chunk.startswith(b"--"):     # the closing delimiter and whatever trails it
                    out.append(chunk)
                    continue
                head, sep, data = chunk.partition(b"\r\n\r\n")
                if not sep:
                    return MaskedBody(None, MaskStats(), refused="unparseable")
                part_ct = next((ln.split(b":", 1)[1].decode("latin-1").strip() for ln in head.split(b"\r\n")
                                if ln.lower().startswith(b"content-type:")), "")
                is_file = b"filename" in head.lower()
                if files_only and not is_file:
                    out.append(chunk)
                    continue
                if is_file:
                    # The file's NAME is in this part's own header (finding 12).
                    head, st = self.mask_content_disposition(head, style)
                    _merge(total, st)
                field = re.search(rb'(?<![A-Za-z])name="?([^";\r\n]*)', head)
                name = field.group(1).decode("latin-1").strip().lower() if field else ""
                if is_file or person is None:
                    masked, st = self.mask_file(data, part_ct, style)   # a file, or words typed into the form ("prompt", finding 7)
                elif name in person:
                    masked, st = self._typed_field(data, style)         # a recorded site's message field: typed, not an upload
                else:
                    # The form's own fields (claude.ai: client_upload_id, a fresh random
                    # id; found live 2026-12-14): fast masking only, like a site's own
                    # JSON fields. The smart model read the id as a secret on every
                    # clean file, so "Fields masked" went up for nothing.
                    with smart_models.rules_only():
                        masked, st = self.mask_file(data, part_ct, style)
                    st.files = st.files_unread = 0   # a form's text field is not an upload (decision 19)
                _merge(total, st)
                out.append(head + sep + masked)
        except (TypeError, ValueError, UnicodeEncodeError, UnicodeDecodeError):
            return MaskedBody(None, MaskStats(), refused="mask-failed")
        if not out[-1].startswith(b"--"):
            return MaskedBody(None, MaskStats(), refused="unparseable")
        return MaskedBody(out[0] + (b"\r\n" + delim).join(out[1:]), total)

    def _typed_field(self, data: bytes, style: str) -> tuple[bytes, MaskStats]:
        """A recorded site's form field that holds what the person typed. A list
        of chat messages (DeepAI's "chatHistory", recorded live 2026-12-25) is
        the whole chat sent again every turn: every message is masked, only
        the last one is new (the flowchart: the old chat counts 0)."""
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            # Another encoding (UTF-16, Latin-1): read the way a file is, still not an upload.
            out, st = self.mask_file(data, "", style)
            st.files = st.files_unread = 0
            return out, st
        try:
            chat = json.loads(text) if text.lstrip()[:1] == "[" else None
        except ValueError:
            chat = None
        if not (isinstance(chat, list) and chat
                and all(isinstance(m, dict) and isinstance(m.get("content"), str) for m in chat)):
            masked, st = self.mask_text(text, style)
            return masked.encode("utf-8"), st
        total, changed = MaskStats(), False
        for i, m in enumerate(chat):
            masked, st = self.mask_text(m["content"], style)
            if i < len(chat) - 1:
                st.sent, st.again = [], st.finds
            _merge(total, st)
            if masked != m["content"]:
                m["content"], changed = masked, True
        return (json.dumps(chat, ensure_ascii=False, separators=(",", ":")).encode("utf-8") if changed else data), total

    # ------------------------------------------------------------ restoring
    def restore_json(self, obj, minted: list[str] | None = None, site: str | None = None,
                     tools_only: bool = False):
        """``minted``: the stand-in names masking this request made
        (``MaskStats.tokens``). When given, only those are put back
        (``MaskingSession.scoped``). ``site``: only values sent to that site
        come back (``MaskingSession.for_site``, the system door).
        ``tools_only``: the whole reply follows the tool-call rule — an agent
        API whose reply format Omna does not read part by part (finding 2)."""
        r = self._restorer(minted, site)
        t = self._tools(r)
        return restore_body(t if tools_only else r, obj, tools=t)

    def _tools(self, restorer):
        """The view for tool calls in a reply (finding 2): ``restorer``
        limited by the saved tool-call rule, read live from policy.json."""
        return ToolView(restorer, self.session, self.tool_rule())

    def _restorer(self, minted: list[str] | None, site: str | None = None):
        if site is not None:
            return self.session.for_site(site)
        if minted is None:
            return self.session
        return self.session.scoped(minted)

    def restore_text(self, text: str, json_escape: bool = False, site: str | None = None,
                     tools_only: bool = False) -> str:
        r = self._restorer(None, site)
        return (self._tools(r) if tools_only else r).restore_text(text, json_escape=json_escape)

    def restore_proto(self, body: bytes, site: str | None = None) -> bytes:
        """A whole reply in the packed binary format, real values put back
        (``site`` as in ``restore_json``). Returned as it came when it cannot
        be read."""
        try:
            out = protobuf.rewrite(body, lambda t: self.restore_text(t, site=site))
        except Exception:  # noqa: BLE001 — the person's reply must arrive
            return body
        return body if out is None else out

    def proto_restorer(self, site: str | None = None, active=None) -> protobuf.FrameReader:
        """The same for a framed reply that streams in (the Claude desktop
        app's …/StreamTimeline). ``active`` is asked for every frame: the
        line stays open for minutes, and Restore on reply can change meanwhile."""
        return protobuf.FrameReader(lambda t: self.restore_text(t, site=site), active)

    def proto_event_restorer(self, site: str | None = None, active=None) -> protobuf.EventStreamFrameReader:
        """The same for the Claude desktop app 19.99's reply line: an event
        stream of base64 frames (live 2026-12-12)."""
        return protobuf.EventStreamFrameReader(lambda t: self.restore_text(t, site=site), active)

    def ws_chunk_restorer(self, site: str | None) -> "WsChunkRestorer | None":
        """For a site whose WebSocket replies carry the answer a few
        characters at a time (``sites.Site.ws_chunks``: grok.com); None for
        every other site."""
        spec = sites.ws_chunks(site)
        return None if spec is None else WsChunkRestorer(lambda: self.text_restorer(False, site=site), *spec)

    def channel_restorer(self, site: str | None = None) -> webchannel.ReplyReader:
        """The same for replies on Google's channel format (the Gemini website)."""
        return webchannel.ReplyReader(
            lambda packed: protobuf.rewrite(packed, lambda t: self.restore_text(t, site=site)))

    def sse_restorer(self, minted: list[str] | None = None, site: str | None = None) -> StreamRestorer:
        """For Anthropic / OpenAI shaped SSE (the API door's formats, and the
        provider APIs when an agent reaches them through the system door).
        ``minted`` / ``site`` as in ``restore_json``."""
        r = self._restorer(minted, site)
        return StreamRestorer(r, tools=self._tools(r))

    def text_restorer(self, json_escape: bool, site: str | None = None, tools_only: bool = False) -> TextRestorer:
        """Token-level restore over any text stream, with partial-token hold-back.
        ``site`` / ``tools_only`` as in ``restore_json``."""
        r = self._restorer(None, site)
        return TextRestorer(self._tools(r) if tools_only else r, json_escape=json_escape)

    def reply_watcher(self, stats: MaskStats):
        """``feed(bytes)`` for the reply to a request that ``stats`` came from: it
        learns which tool each call names (turns.py). None: not an agent's."""
        return turns.reply_watcher(self.session.turns, *stats.turn) if stats.turn else None

    # ------------------------------------------------------------ receipts
    def safe_route(self, route: str) -> str:
        """The address path as it may be written to a receipt. A path can
        carry a value (``/v1/files/ghp_…/content``, ``/api/users/jane@x.io``):
        the receipt held it as it was, on disk — the one exception to
        "receipts hold no values" (security review 2026-11-11, finding 18).
        Whatever the engine finds in the path is replaced by its kind."""
        route = str(route or "")
        hit = self._route_cache.get(route)
        if hit is not None:
            return hit
        safe = route
        if len(route) >= 8:
            try:
                text = unquote(route)
                # Fast masking only (rules + checksums): it finds the keys,
                # emails and ids an address can carry; the smart models read
                # an API path ("/v1/messages") as a personal link (2026-11-15).
                found = smart_models.detect(text, False, self.session._ruleset_arg())
                spans = sorted(found, key=lambda sp: sp["start"], reverse=True)
                raw = text.encode("utf-8")
                for sp in spans:      # the engine's spans are BYTE offsets
                    raw = raw[:sp["start"]] + f"[{sp.get('entity') or 'VALUE'}]".encode() + raw[sp["end"]:]
                if spans:
                    safe = raw.decode("utf-8", "replace")
            except Exception:  # noqa: BLE001 - a receipt must never carry what could not be checked
                safe = "/[unchecked]"
        if len(self._route_cache) > 2048:
            self._route_cache.clear()
        self._route_cache[route] = safe
        return safe

    def receipt(self, *, door: str, route: str, host: str, status: int, stats: MaskStats,
                nbytes: int, ms: int, stream: bool, app: str | None, note: str | None,
                session_id: str | None, style: str = TOKENS, checked: bool = True) -> None:
        # Decision 15 (owner 2026-12-07): records ONLY for the chat messages and
        # files Omna checked — nothing for background traffic. A refused app
        # (tls-refused) is still written: it says why an app does not work.
        if (not checked or not stats.typed) and note != "tls-refused":
            return
        # Keep Local Reports off suppresses ordinary usage receipts, but never a
        # refusal: that's "this app isn't working, here's why" diagnostic
        # information (surfaced by `omna status`'s refused line), not usage
        # tracking, and the person still needs to see it to fix a pinned app.
        if note != "tls-refused" and not Policy.load().reports_enabled:
            return
        # One record format for both products (#184, receipts.py): built from
        # the masking engine's L6 finds; the totals are worked out from them.
        rec = {
            "v": receipts.FORMAT, "product": "curl", "engine": smart_models.engine_fingerprint(),
            "door": door, "route": self.safe_route(route), "host": host, "upstream": host, "status": status,
            "stream": stream, "finds": stats.finds, **receipts.totals_of(stats.finds),
            "validated": stats.validated,
            "mask_ms": stats.mask_ms, "tokens": stats.tokens, "bytes_in": nbytes, "ms": ms,
            "app": app, "style": style,
            # Which ruleset (allowlist, custom rules, switched-off categories)
            # was in force: a change to what is NOT masked is on the record
            # (security review 2026-11-11, finding 15).
            "ruleset": ruleset_file.fingerprint(),
            # fast / smart / fast-smart-not-ready (smart.mode): which masking
            # this request really got.
            "masking": smart_models.mode(self.session.smart),
        }
        if stats.turn and not stats.turn[1]:
            rec["side"] = True                       # the app's own request (Claude Code names the chat): not a message
        from .cli import _is_message
        # The flowchart (open item 50): what counts under "Fields masked". A
        # website's own side request (a chat's title) is not something the person sent.
        rec["sent"] = receipts.sent_of(stats.finds if stats.sent is None else stats.sent, "file" if stats.files else "typed") \
            if stats.files or _is_message({**rec, "note": note}) else []
        if not rec["sent"]:
            rec["validated"] = 0
        if stats.turn and stats.turn[1]:
            rec["msg"] = stats.turn[1]               # the message this was sent for: one line on the Receipts page
        elif stats.msg:
            rec["msg"] = stats.msg
        if stats.again:
            rec["again"] = receipts.totals_of(stats.again)["masked"]     # duplicates hidden again: never in "sent"
        if stats.files or stats.files_unread:
            rec["files"] = stats.files               # decision 19: uploads protected
            rec["files_unread"] = stats.files_unread  # decision 19: sent as-is (could not read)
        if stats.left_visible:
            rec["left_visible"] = stats.left_visible     # owner item 53: "Never hide" words left visible
        if stats.always_masked:
            rec["always_masked"] = stats.always_masked   # owner item 53: "Always mask" words hidden
        if note:
            rec["note"] = note
        if session_id:
            rec["session"] = hashlib.sha256(str(session_id).encode("utf-8", "replace")).hexdigest()[:12]    # never the chat's own id
        try:
            receipts.append(rec)
        except OSError:
            pass


def _at(obj, path: tuple[str, ...]):
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


class WsChunkRestorer:
    """One WebSocket's replies, where the answer arrives a few characters per
    frame (grok.com, recorded live 2026-11-16). ``feed`` takes a frame and
    returns it with the real values put back, or None when it is not such a
    frame (the caller restores it whole, as before). The start of a stand-in
    is held until the rest arrives in a later frame of the same stream.

    ``leftover()`` hands back text still held when another kind of frame
    arrives — the stream ended on something that only looked like the start
    of a stand-in — as a frame of its own for the caller to deliver."""

    def __init__(self, new_restorer, event_type: str, text_path: tuple[str, ...], stream_path: tuple[str, ...]):
        self._new, self._type, self._text, self._stream = new_restorer, event_type, text_path, stream_path
        self._streams: dict = {}
        self._last: dict = {}

    def feed(self, frame: str) -> str | None:
        if self._type not in frame:
            return None
        try:
            obj = json.loads(frame)
        except ValueError:
            return None
        text = _at(obj, self._text)
        if _at(obj, ("event", "type")) != self._type or not isinstance(text, str):
            return None
        stream = _at(obj, self._stream)
        key = stream if isinstance(stream, str) else ""
        restorer = self._streams.get(key)
        if restorer is None:
            restorer = self._streams[key] = self._new()
        out = restorer.feed(text)
        self._last[key] = obj
        if out == text:
            return frame
        _at(obj, self._text[:-1])[self._text[-1]] = out
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))

    def leftover(self) -> list[str]:
        frames = []
        for key, restorer in self._streams.items():
            rest = restorer.flush()
            if rest:
                obj = self._last[key]
                _at(obj, self._text[:-1])[self._text[-1]] = rest
                frames.append(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
        return frames
