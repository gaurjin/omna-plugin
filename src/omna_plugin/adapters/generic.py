from __future__ import annotations

from .. import protobuf, sites
from .. import smart as smart_models
from ..pipeline import MaskStats, Pipeline
from ..style import TOKENS
from .base import ENDPOINT_RE, MaskOutcome, RequestView, ResponseMode

_MASKABLE = ("json", "x-www-form-urlencoded", "text/", "multipart/form-data")
# A raw file sent on its own (ChatGPT PUTs it to its storage at attach time)
# carries the file's own label: none, "unknown type" (.env, code) or a Word /
# Excel label. For those the bytes decide (Pipeline.mask_file). Any other
# binary label (protobuf, images, audio) is a site's own format: never touched.
_FILE_LABELS = ("", "application/octet-stream", "officedocument", "application/vnd.ms-excel", "application/msword")


def _is_file_label(ct: str) -> bool:
    ct = ct.split(";")[0].strip()
    return ct in ("", "application/octet-stream") or any(m in ct for m in _FILE_LABELS[2:])


# Decision 20 (owner 2026-12-07): a chat message Omna cannot read (a new
# format, an Omna error) goes as it is, recorded "sent as-is, could not read".
# The one exception: Omna read it, found a SECRET and failed to hide it.
COULD_NOT_READ = "could-not-read"


def _let_go(pipeline: Pipeline, req: RequestView) -> MaskOutcome:
    """Decision 20: let an unreadable chat message go — unless a secret is in it."""
    # Read whatever letters are there (fresh review 2026-12-08): a packed or
    # not-quite-UTF-8 body can still hold a key in plain letters, and a form
    # body writes it %-encoded.
    raw = req.body or b""
    text = raw.decode("utf-8", errors="replace")
    if b"%" in raw or b"+" in raw:
        from urllib.parse import unquote_plus
        text += "\n" + unquote_plus(text)
    if text.strip():
        try:
            with smart_models.rules_only():
                found = pipeline.session.mask_text(text, only=frozenset())
        except (KeyboardInterrupt, SystemExit):
            raise
        except BaseException:  # noqa: BLE001 — the engine's own panic too: nothing was read, so it goes (decision 20)
            found = None
        if found is not None and found.secrets:
            return MaskOutcome(None, MaskStats(), refused="secret-not-hidden")
    return MaskOutcome(None, MaskStats(not_masked=COULD_NOT_READ))


class GenericAdapter:
    """Default for every AI host. Rebuild 2026-12-07 (owner decisions 1, 8, 20):
    open ONLY the chat send and attached files. On a website only the person's
    fields are masked (sites.person_text); everything else of the site, and every
    request that is not the chat send or a file, goes byte for byte."""

    name = "generic"
    hosts: tuple[str, ...] = ()

    def is_prompt(self, req: RequestView) -> bool:
        if req.method not in ("POST", "PUT", "PATCH"):
            return False
        if sites.sends(req.host, req.path):
            return True
        if sites.website(req.host) and not sites.is_agent_api(req.host, req.path):
            # A recorded site's chat send is its ``sends`` address; a listed
            # website never recorded: the address must say chat/message/prompt.
            return not sites.recorded(sites.site_of(req.host)) and ENDPOINT_RE.search(req.path) is not None
        if sites.is_agent_api(req.host, req.path):
            # A developer API (decision 1, agents): every request that carries
            # a body is the agent's message — Gemini's ":generateContent",
            # Anthropic's agent sessions "/v1/sessions/…/events" have no
            # "chat" in their address. The app's own parts inside it are left
            # alone by body.py; the provider's reports and sign-in: hands_off.py.
            return bool(req.body)
        return ENDPOINT_RE.search(req.path) is not None

    def mask(self, pipeline: Pipeline, req: RequestView, style: str = TOKENS) -> MaskOutcome:
        ct = (req.content_type or "").lower()
        maskable = any(m in ct for m in _MASKABLE)
        site_page = sites.website(req.host) and not sites.is_agent_api(req.host, req.path)
        if req.body and sites.channel(req.host, req.path):
            # The Gemini website's messages (since 2026-11): Google's channel format.
            out = pipeline.mask_channel(req.body, style)
            if out.refused:
                return _let_go(pipeline, req)
            return MaskOutcome(None if out.body is req.body or out.body == req.body else out.body, out.stats)
        if req.body and "x-www-form-urlencoded" in ct and sites.batch(req.host, req.path):
            out = pipeline.mask_batch(req.body, style)
            if out is not None:
                if out.refused:
                    return _let_go(pipeline, req)
                return MaskOutcome(None if out.body is req.body or out.body == req.body else out.body, out.stats)
        form = sites.form_field(req.host, req.path) if req.body and "x-www-form-urlencoded" in ct else None
        if form:
            # Signed-out ChatGPT's send: only its message field (sites.form_sends).
            out = pipeline.mask_form_field(req.body, form, style)
            if out.refused:
                return _let_go(pipeline, req)
            return MaskOutcome(None if out.body is req.body else out.body, out.stats)
        if req.body and protobuf.is_packed(ct) and sites.packed(req.host, req.path):
            # The Claude desktop app's messages (5.x).
            out = pipeline.mask_proto(req.body, ct, style)
            if out.refused:
                return _let_go(pipeline, req)
            return MaskOutcome(None if out.body is req.body or out.body == req.body else out.body, out.stats)
        if not maskable and req.body and _is_file_label(ct) and req.method in ("POST", "PUT", "PATCH"):
            # A raw file sent on its own: an attached file (decisions 10-11).
            masked, stats = pipeline.mask_file(req.body, req.content_type, style)
            if masked == req.body:
                return MaskOutcome(None, stats, passthrough=not self.is_prompt(req))
            return MaskOutcome(masked, stats)
        upload = "multipart/form-data" in ct and b"filename=" in req.body
        if not self.is_prompt(req):
            # Decision 1/8: not the chat send. Only an attached file, or the
            # person's recorded fields on a recorded site (a copy of the chat
            # box: Copilot's title, Poe's GraphQL), are looked at.
            if req.body and maskable and (upload or (site_page and sites.fields_only(req.host))):
                out = pipeline.mask_bytes(req.body, req.content_type, style, careful=True)
                if out.refused is None:
                    if out.body == req.body:
                        return MaskOutcome(None, out.stats, passthrough=not upload)
                    return MaskOutcome(out.body, out.stats)
                return MaskOutcome(None, MaskStats(not_masked="engine-error" if upload else ""), passthrough=not upload)
            return MaskOutcome(None, MaskStats(), passthrough=True)
        if not req.body:
            return MaskOutcome(None, MaskStats(), passthrough=True)
        if not maskable:
            return _let_go(pipeline, req)
        # On a website: careful — only the person's fields (sites.person_text).
        out = pipeline.mask_bytes(req.body, req.content_type, style, careful=site_page)
        if out.refused:
            return _let_go(pipeline, req)
        return MaskOutcome(out.body, out.stats)

    def response_mode(self, content_type: str) -> ResponseMode:
        ct = (content_type or "").lower()
        if "event-stream" in ct or "x-ndjson" in ct:
            return "stream-json"
        if "json" in ct:
            return "json"
        if ct.startswith("text/"):
            return "stream-text"
        return "passthrough"
