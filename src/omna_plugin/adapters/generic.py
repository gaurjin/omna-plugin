from __future__ import annotations

import contextlib

from .. import protobuf, sites
from .. import smart as smart_models
from ..engine import sending_site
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


class GenericAdapter:
    """Default for every AI host: mask every prose string in a prompt body; refuse what we cannot parse."""

    name = "generic"
    hosts: tuple[str, ...] = ()

    def is_prompt(self, req: RequestView) -> bool:
        return req.method in ("POST", "PUT", "PATCH") and (
            ENDPOINT_RE.search(req.path) is not None or sites.sends(req.host, req.path))

    def mask(self, pipeline: Pipeline, req: RequestView, style: str = TOKENS) -> MaskOutcome:
        ct = (req.content_type or "").lower()
        maskable = any(m in ct for m in _MASKABLE)
        if req.body and sites.channel(req.host, req.path):
            # The Gemini website's messages (since 2026-11): Google's channel
            # format. Read, masked and sent on — or refused, never sent unread.
            out = pipeline.mask_channel(req.body, style)
            if out.refused:
                return MaskOutcome(None, MaskStats(), refused=out.refused)
            return MaskOutcome(None if out.body is req.body or out.body == req.body else out.body, out.stats)
        if req.body and "x-www-form-urlencoded" in ct and sites.batch(req.host, req.path):
            # The Gemini website's own calls: only what a person could have
            # typed is masked. Not that format after all → handled as before.
            out = pipeline.mask_batch(req.body, style)
            if out is not None:
                if out.refused:
                    return MaskOutcome(None, MaskStats(), refused=out.refused)
                return MaskOutcome(None if out.body is req.body or out.body == req.body else out.body, out.stats)
        if req.body and protobuf.is_packed(ct) and sites.packed(req.host, req.path):
            # The Claude desktop app's messages (5.x): read, masked, and sent
            # on — or refused when they cannot be read, never sent unread.
            out = pipeline.mask_proto(req.body, ct, style)
            if out.refused:
                return MaskOutcome(None, MaskStats(), refused=out.refused)
            return MaskOutcome(None if out.body is req.body or out.body == req.body else out.body, out.stats)
        if not maskable and req.body and _is_file_label(ct):
            masked, stats = pipeline.mask_file(req.body, req.content_type, style)
            if masked == req.body:
                return MaskOutcome(None, stats, passthrough=not self.is_prompt(req))
            return MaskOutcome(masked, stats)
        if not self.is_prompt(req):
            # Owner's golden rule (2026-11-15): only the person's data. A
            # request that is not a chat message goes byte for byte — the
            # site's payments, settings, sign-in and robot checks (issue 19:
            # masking claude.ai's payment token refused the payment). Two
            # exceptions carry what a person added: an upload, and the fields
            # a site is recorded to fill with typed text (sites.person_text;
            # only those fields are masked — ``careful`` in body.mask_body).
            # TRIPWIRE: a site's own usage report that copies typed text
            # (Perplexity, Grok — #162) now goes unmasked; owner accepted
            # 2026-12-05 (Omna for Chrome masks the box before it is sent).
            # Strict only where a site's fields are recorded (sites.Site.person_text,
            # issue 20: claude.ai, ChatGPT, Grok, Gemini, Perplexity …): there the
            # chat message address is sites.Site.sends, and the person's fields and uploads are masked,
            # nothing else. Every other site — and every developer API, where
            # all of it is the person's or the agent's data — keeps the
            # best-effort masking: Perplexity, Meta AI and Poe send the message
            # itself to addresses without "chat" in them (fresh review
            # 2026-12-05), so "not a chat address" is no proof there.
            # Robot-check tokens are never masked on any website (body.py).
            recorded = sites.recorded(sending_site())
            upload = "multipart/form-data" in ct and b"filename=" in req.body
            typed = "json" in ct or "text/" in ct or "x-www-form-urlencoded" in ct
            # A recorded site whose bodies have no field names (Gemini, AI
            # Studio: lists): outside its recorded message addresses Omna cannot
            # tell the person's words from the site's — the owner's tiebreaker:
            # fast masking only (secrets, emails, cards), never smart (fresh
            # review 2026-12-06: AI Studio's next message is saved through
            # another call). Muse has person_text=() — no field is the
            # person's: JSON goes as it is, other text gets the rules.
            nameless = recorded and sites.person_text(sending_site()) is None
            if req.body and maskable and (not recorded or upload or typed):
                with smart_models.rules_only() if nameless else contextlib.nullcontext():
                    out = pipeline.mask_bytes(req.body, req.content_type, style, careful=True)
                if out.refused is None:
                    return MaskOutcome(out.body, out.stats)
                if out.refused == "mask-failed":
                    # The masking engine failed on it. Owner decision (finding
                    # 7): not a prompt, so never blocked — but the receipt
                    # must say it went out unmasked, and why.
                    return MaskOutcome(None, MaskStats(not_masked="engine-error"), passthrough=True)
            return MaskOutcome(None, MaskStats(), passthrough=True)
        if not req.body:
            return MaskOutcome(None, MaskStats(), passthrough=True)
        if not maskable:
            return MaskOutcome(None, MaskStats(), refused="unparseable")
        out = pipeline.mask_bytes(req.body, req.content_type, style)
        return MaskOutcome(out.body, out.stats, refused=out.refused)

    def response_mode(self, content_type: str) -> ResponseMode:
        ct = (content_type or "").lower()
        if "event-stream" in ct or "x-ndjson" in ct:
            return "stream-json"
        if "json" in ct:
            return "json"
        if ct.startswith("text/"):
            return "stream-text"
        return "passthrough"
