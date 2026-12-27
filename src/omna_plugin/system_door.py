"""The system door and the deep door: one mitmproxy addon in front of the mail room.

Only hostnames on the policy list are ever decrypted (mitmproxy ``allow_hosts``;
everything else is tunnelled encrypted). For those: mask the request through the
site adapter, forward with ``accept-encoding: identity`` so replies arrive
uncompressed, restore streamed / JSON / websocket replies chunk by chunk, write one
receipt. A bypassed app is tunnelled untouched and receipted as such. An app that
refuses our certificate (pinned) is receipted as ``tls-refused`` and never forwarded.
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import shutil
import time
from pathlib import Path
from typing import Callable

from mitmproxy import ctx, http, tls
from mitmproxy.certs import CertStore
from mitmproxy.options import Options
from mitmproxy.proxy.mode_specs import ProxyMode
from mitmproxy.tools.dump import DumpMaster

from . import clippy, config, hands_off, onemasker, pause, protobuf, sites, turns, while_typing
from .adapters import for_host
from .adapters.base import RequestView
from .engine import from_extension
from .office import SecretNotHidden
from .pipeline import MaskStats, Pipeline
from .pipeline import _merge as merge_stats
from .policy import Policy
from .style import TOKENS, style_for_door

# Provider APIs an agent may reach through this door (Claude Code with an
# HTTPS proxy, an SDK): their streamed replies carry tool calls (finding 2).
_AGENT_API_HOSTS = frozenset({"api.anthropic.com", "api.openai.com"})
# Agent APIs whose server-sent events the structured restorer also reads:
# Gemini's (Antigravity CLI through Code Assist, live 2026-11-16 — a stand-in
# cut between two events came back as a stand-in under the flat restorer).
# Web browsers, by the app name procs.py gives (the .app name). The restore
# switch ("Restore on reply (shield mode)", off by default — owner decision H,
# 2026-11-22) is about the BROWSER only: an agent or desktop app on any other
# address must keep getting real values back, or it writes stand-ins into the
# person's files. Unknown app = not a browser = restored.
_BROWSER_APPS = frozenset({
    "google chrome", "chromium", "ungoogled chromium", "thorium", "safari", "arc", "firefox",
    "microsoft edge", "brave browser", "opera", "vivaldi", "orion", "zen", "dia", "comet",
    "duckduckgo", "island", "sidekick", "sigmaos", "wavebox", "ladybird", "chatgpt atlas", "atlas",
    "opera gx", "opera air", "zen browser", "tor browser", "mullvad browser", "librewolf", "waterfox",
    "floorp", "yandex", "min", "ghostery", "ghostery private browser", "google chrome for testing",
})
# Same browser, other edition or its helper process ("Google Chrome Canary",
# "Safari Technology Preview", "Microsoft Edge Beta", "Google Chrome Helper").
_EDITIONS = (" helper", " canary", " beta", " dev", " developer", " nightly", " technology preview",
             " developer edition", " stable", " snapshot", " rc")


def _is_browser(app: str | None) -> bool:
    a = (app or "").strip().lower()
    if a.startswith("com.apple.webkit"):        # Safari's (and every Apple web view's) network process
        return True
    changed = True
    while changed:                               # "Google Chrome Canary Helper" -> "google chrome"
        changed = False
        for e in _EDITIONS:
            if a.endswith(e):
                a, changed = a[: -len(e)], True
    return a in _BROWSER_APPS


# A coding tool's own program (exact name, as procs.py gives it) -> its
# `omna enable|disable` switch. Case matters: "Claude" is the desktop app.
_TOOL_PROGRAMS = {"claude": "claude-code"}

_GEMINI_SSE_HOSTS = frozenset({"generativelanguage.googleapis.com",
                               "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com"})


def _agent_coarse(flow) -> bool:
    """Agent traffic whose reply format is NOT read part by part here: every
    agent API but the two whose streams the structured restorer reads."""
    host = flow.request.pretty_host.lower()
    return sites.is_agent_api(host, flow.request.path) and host not in _AGENT_API_HOSTS


def _debug_dump(host: str, path: str, body: bytes) -> None:
    """Developer aid, same switch as proxy.py: OMNA_DEBUG_DUMP=<dir> writes
    each MASKED request body the Mac-wide door sends. Off unless Omna was
    started with that variable; never the original body."""
    import os
    d = os.environ.get("OMNA_DEBUG_DUMP")
    if not d or not isinstance(body, (bytes, bytearray)):
        return
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        name = f"{int(time.time() * 1000)}-{host}-{path.strip('/').split('?')[0].replace('/', '_')[:120]}.bin"
        with open(os.path.join(d, name), "wb") as f:
            f.write(body)
    except OSError:
        pass



log = logging.getLogger("omna.system_door")

CA_ORG = "Omna"
CA_CN = "Omna Local Certificate Authority"
# Set by the Chrome extension on the requests it is masking, and stripped here
# before forwarding. Lower-case: mitmproxy's header access is case-insensitive,
# but `pop` wants the name the way we store it.
EXT_HEADER = "x-omna-extension"
# The receipt-less note on what is left to Omna for Chrome (never written:
# decision 15, nothing the curl command did not check is recorded).
LEFT_TO_EXTENSION = "extension-masks-this-browser"
REFUSED_BODY = (b'{"type":"error","error":{"type":"omna_refused",'
                b'"message":"omna could not mask this request; refused rather than sent unmasked"}}')
BLOCKED_WHILE_TYPING = (b'{"type":"error","error":{"type":"omna_blocked_while_typing",'
                        b'"message":"Omna blocked a request this site sends while you type: it would carry what you are typing."}}')

# `mitmdump --mode local:...` (the deep door) extracts this Apple-signed bundle to
# /Applications on first use of `omna capture app NAME`. The bundle file itself is
# an ordinary file we can delete; the *system extension registration* it triggers
# is not — macOS refuses `systemextensionsctl uninstall` outright while System
# Integrity Protection is on (verified 2026-09-19), so only the person, by hand in
# System Settings → General → Login Items & Extensions → Network Extensions, can
# fully remove that part. It finishes disappearing on the next reboot once they do.
DEEP_REDIRECTOR_APP = Path("/Applications/Mitmproxy Redirector.app")


def remove_deep_redirector_app() -> None:
    shutil.rmtree(DEEP_REDIRECTOR_APP, ignore_errors=True)

Resolver = Callable[[tuple[str, int] | None], tuple[int, str] | None]


def ensure_ca(ca_dir: Path) -> Path:
    """Create the local CA once (private key 0600). Returns the public cert path."""
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca_dir.chmod(0o700)
    if not (ca_dir / "mitmproxy-ca.pem").exists():
        CertStore.create_store(ca_dir, "mitmproxy", 2048, organization=CA_ORG, cn=CA_CN)
    (ca_dir / "mitmproxy-ca.pem").chmod(0o600)
    return ca_dir / "mitmproxy-ca-cert.pem"


def _utf8_split(buf: bytearray) -> tuple[str, bytes]:
    """Decode all complete UTF-8 characters; keep an incomplete trailing sequence for the next chunk."""
    cut = len(buf)
    back = 0
    while cut > 0 and back < 3 and (buf[cut - 1] & 0xC0) == 0x80:
        cut -= 1
        back += 1
    if cut > 0 and (buf[cut - 1] & 0xC0) == 0xC0:
        cut -= 1
    elif back:
        cut = len(buf)  # the trailing continuation bytes complete a char that already started
    return bytes(buf[:cut]).decode("utf-8", "replace"), bytes(buf[cut:])


def _binary_text(data: bytes) -> str | None:
    """A binary WebSocket frame that is really text (strict UTF-8, no NUL) —
    a site can send its JSON that way — or None."""
    if not data or b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _is_json(text: str) -> bool:
    if text.lstrip()[:1] not in ("{", "["):
        return False
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


class OmnaAddon:
    def __init__(self, pipeline: Pipeline, policy: Policy, door: str, resolver: Resolver):
        self.pipeline = pipeline
        self.policy = policy
        self.door = door
        self.resolver = resolver
        self.refusals: dict[str, int] = {}     # "App → host" -> count this run (also receipted)
        self.seen_apps: dict[str, int] = {}
        self._said_refused: set[str] = set()   # doors we have already explained, once per run
        self._policy_mtime: float | None = None
        self._live: Policy = policy            # the two toggles, re-read from disk (see _fresh)
        # Issue 17: connections let through untouched during a Pause, closed the
        # moment it ends so nothing keeps going out unmasked (client id -> Client).
        self.paused_conns: dict[str, object] = {}
        self._conn_app: dict[str, str | None] = {}   # connection id -> app (issue 20)
        self._pause_watch: asyncio.Task | None = None
        self.ready = asyncio.Event()           # the door is open (mitmproxy's running hook)

    def running(self) -> None:
        self.ready.set()

    # ------------------------------------------------------------ live policy
    def _fresh(self) -> Policy:
        """The policy as it is on disk right now.

        The menu bar writes ``policy.json`` from a DIFFERENT process, so the
        copy this addon was built with goes stale the moment somebody flips a
        toggle there. Verified 2026-09-21: without this, "Restore Real Values
        in Browser" did nothing at all until the daemon restarted, while its
        own help text said it took effect on the next request. That is exactly
        the "a setting that silently does not apply" bug #143 is about.

        Only re-read when the file's timestamp actually moved, so the common
        case is one ``stat`` per request rather than a parse. When there is no
        file on disk at all, the object this addon was built with IS the
        policy — that is how a caller (and every test) hands one in directly.
        """
        try:
            path = config.policy_path()
            st = path.stat()
        except OSError:
            return self.policy
        from . import company
        stamp = (st.st_mtime, company.stamp())
        if stamp != self._policy_mtime:
            self._policy_mtime = stamp
            self._live = Policy.load()
        return self._live

    # ---------------------------------------------------------------- helpers
    async def _app_of(self, client) -> str | None:
        # self.resolver (ProcessResolver.resolve) can shell out to lsof/ps and block for
        # up to ~2.5s on a cache miss. mitmproxy runs each hook invocation as its own
        # asyncio Task (proxy/server.py's StartHook handling), so awaiting an executor
        # future here only delays THIS flow — it does not stall other connections or the
        # rest of the event loop, unlike calling self.resolver(...) directly would.
        # Issue 20 (idle CPU): a connection belongs to one app for its whole life,
        # so it is looked up once. Before, a long-lived connection (an app's
        # background pings) ran `lsof` again whenever the 30 s cache ran out.
        cid = getattr(client, "id", None)
        if cid is not None and cid in self._conn_app:
            return self._conn_app[cid]
        loop = asyncio.get_running_loop()
        got = await loop.run_in_executor(None, self.resolver, getattr(client, "peername", None))
        app = got[1] if got else None
        # "No app found" is kept too (idle CPU, 2026-12-09): before, such a
        # connection ran the lookup again on every request. Unknown = masked.
        if cid is not None:
            if len(self._conn_app) > 4096:
                self._conn_app.clear()          # a safety cap; the hook below normally empties it
            self._conn_app[cid] = app
        return app

    def client_disconnected(self, client) -> None:
        cid = getattr(client, "id", None)
        self._conn_app.pop(cid, None)

    def _door_for_client(self, client) -> str:
        """Deep vs system, from a raw ``connection.Client`` (works at both TLS-clienthello
        time and HTTP-flow time: ``flow.client_conn`` and ``data.context.client`` are the
        same ``connection.Client`` object, and ``proxy_mode`` is fixed once the connection
        lands on a given listener, before TLS even starts)."""
        return "deep" if type(client.proxy_mode).__name__ == "LocalMode" else self.door

    @staticmethod
    def _site(flow: http.HTTPFlow) -> str:
        """The site this flow talks to: what it sends is recorded against it,
        and its replies get back only what was sent to it (MASTER #179b)."""
        return sites.site_of(flow.request.pretty_host)

    def _door_for(self, flow: http.HTTPFlow) -> str:
        return self._door_for_client(flow.client_conn)

    def _style_for(self, flow: http.HTTPFlow) -> str:
        """Which masking style THIS flow may use.

        Decided per flow, not per addon, because one addon serves both the
        system door and the deep door and they are on opposite sides of the
        rule: the deep door captures a named desktop app, and that list can
        hold an editor as easily as a chat app. `style.py` owns the rule; a
        refusal is printed once per door per run rather than applied quietly.
        """
        door = self._door_for(flow)
        # An agent API through the Mac-wide door is a coding tool, not a
        # browser: the API door's rule applies (tokens; style.py _WHY).
        rule_door = "api" if flow.request.pretty_host.lower() in _AGENT_API_HOSTS else door
        decision = style_for_door(rule_door, self._fresh().style)
        if decision.refused and door not in self._said_refused:
            self._said_refused.add(door)
            print(decision.line(), flush=True)
        flow.metadata["omna_style"] = decision.style
        return decision.style

    def _receipt(self, flow: http.HTTPFlow, status: int, stream: bool) -> None:
        # The route is cut at 256, not 80: a claude.ai send with real ids is ~125
        # characters, and the message count reads its end (row 33, review of 1.19).
        if flow.metadata.get("omna_receipted"):
            return  # already wrote one for this flow (normal completion or abort) — never double-receipt
        flow.metadata["omna_receipted"] = True
        if (flow.metadata.get("omna_ext_site") and not flow.metadata.get("omna_masked_here")
                and onemasker.vouched(flow.metadata["omna_ext_site"], flow.metadata.get("omna_arrived"),
                                      late=onemasker.VOUCH_LATE_SECONDS)):
            # Nothing was hidden here, so it went on without waiting; by now
            # the extension's word has arrived: its message, its record (bug 7).
            return
        t0 = flow.metadata.get("omna_t0") or time.time()
        self.pipeline.receipt(
            door=self._door_for(flow), route=flow.request.path.split("?")[0][:256], host=flow.request.pretty_host,
            status=status, stats=flow.metadata.get("omna_stats") or MaskStats(),
            nbytes=flow.metadata.get("omna_nbytes", 0), ms=int((time.time() - t0) * 1000),
            stream=stream, app=flow.metadata.get("omna_app"), note=flow.metadata.get("omna_note"),
            session_id=None, style=flow.metadata.get("omna_style", TOKENS),
            # Decision 15: only a chat message or file Omna checked is recorded.
            checked=bool(flow.metadata.get("omna_checked")))

    # ---------------------------------------------------------------- TLS
    async def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        if pause.masking_off():
            # Issue 17: paused = as fast as no Omna. The connection is passed
            # through untouched (not opened, not read, no receipt per request);
            # the Pause's own start/end receipts say protection was off.
            client = data.context.client
            data.ignore_connection = True
            self.paused_conns[client.id] = client
            self._watch_pause_end()
            return
        app = await self._app_of(data.context.client)
        if app and app in getattr(for_host(data.client_hello.sni or ""), "skip_apps", ()):
            data.ignore_connection = True   # e.g. the OneDrive app's own sync: never an AI, never opened
            return
        note = None
        if self.policy.app_action(app) == "bypass":
            note = "bypassed-by-policy"
        elif app in _TOOL_PROGRAMS and self._fresh().tools.get(_TOOL_PROGRAMS[app]) == "off":
            note = f"bypassed-tool-off:{_TOOL_PROGRAMS[app]}"   # #47: `omna disable claude-code` means untouched
        if note:
            data.ignore_connection = True
            self.pipeline.receipt(door=self._door_for_client(data.context.client), route="CONNECT",
                                  host=data.client_hello.sni or "?", status=0,
                                  stats=MaskStats(), nbytes=0, ms=0, stream=False, app=app,
                                  note=note, session_id=None, checked=False)   # decision 15: no record
        # A browser that has Omna for Chrome is opened like any other (Omna
        # 1.20, bug 7). Until 1.19 its connections were passed through unread
        # here, for the whole app — but a private window, a Guest window or
        # another profile of that app has no extension, and nothing at this
        # point says which window a connection is from. `_request` decides
        # message by message.

    @staticmethod
    def _extension_site(app: str | None, host: str, path: str = "") -> str | None:
        """Decision 18: the site, when this request is from a browser whose
        Omna for Chrome is alive (its check-in is fresh and says switched on)
        and the site is one the extension masks. Never an agent API. Whether
        THIS message is the extension's is a second question
        (``onemasker.vouched``): the browser may have windows without it."""
        h = (host or "").lower()
        site = sites.site_of(h)
        if app and onemasker.has_extension(app) and site in sites.EXTENSION_SITES and not sites.is_agent_api(h, path):
            return site
        return None

    @staticmethod
    async def _word_arrives(flow: http.HTTPFlow, arrived: float) -> bool:
        """The curl command found something to hide in a message of a browser
        that has Omna for Chrome. The page's request can be here a moment
        before the extension's word about it: wait for it, briefly. True = the
        extension's message, leave it; False = no word, the curl command masks
        it (and may put its values back in the reply)."""
        ext_site = flow.metadata.get("omna_ext_site")
        if not ext_site:
            return False
        if await onemasker.wait_vouched(ext_site, arrived):
            return True
        flow.metadata["omna_masked_here"] = True
        return False

    @staticmethod
    def _left_to_extension(flow: http.HTTPFlow, app: str | None) -> None:
        """One masker per message: Omna for Chrome checked this one. It passes
        untouched, both ways, with no record."""
        flow.metadata.update(omna_app=app, omna_note=LEFT_TO_EXTENSION, omna_hands_off=True)

    def _watch_pause_end(self) -> None:
        if self._pause_watch is None or self._pause_watch.done():
            self._pause_watch = asyncio.get_running_loop().create_task(self._close_when_pause_ends())

    async def _close_when_pause_ends(self, every: float = 0.1) -> None:
        """Once the Pause is over (Resume, `omna start`, or its 15 minutes ran
        out), close every connection that was let through untouched: the
        browser opens a new one, and that one is masked again. A kept-alive
        connection must never carry unmasked messages after protection is back."""
        while self.paused_conns:
            if not pause.masking_off():
                self.close_paused_conns()
                return
            await asyncio.sleep(every)

    def close_paused_conns(self) -> int:
        conns, self.paused_conns = self.paused_conns, {}
        return self._close(conns)

    @staticmethod
    def _close(conns: dict) -> int:
        """Close these passed-through connections (client id -> Client)."""
        if not conns:
            return 0
        try:
            server = ctx.master.addons.get("proxyserver")
            live = server.connections if server else {}
        except Exception:  # noqa: BLE001 — no master (tests): nothing is open
            live = {}
        closed = 0
        for cid, client in conns.items():
            handler = live.get(cid)
            if handler is None:
                continue                      # already gone
            try:
                handler.close_connection(client)
                closed += 1
            except Exception as e:  # noqa: BLE001
                log.error("omna: could not close a passed-through connection (%s)", e)
        return closed

    async def tls_failed_client(self, data: tls.TlsData) -> None:
        app = await self._app_of(data.context.client) or "unknown app"
        host = data.context.client.sni or "?"
        key = f"{app} → {host}"
        self.refusals[key] = self.refusals.get(key, 0) + 1
        self.pipeline.receipt(door=self._door_for_client(data.context.client), route="TLS", host=host,
                              status=0, stats=MaskStats(), nbytes=0, ms=0, stream=False, app=app,
                              note="tls-refused", session_id=None)

    # ---------------------------------------------------------------- HTTP
    def _restores_background(self, flow: http.HTTPFlow) -> bool:
        """A request left alone may still get a reply holding this session's
        stand-ins (an app loading the chat it just had): it is read only when
        this app gets values back and the session list holds any (decision 14:
        idle = no work)."""
        session = self.pipeline.session
        return not self._skip_restore(flow) and (session.registry_size + session.secrets_held) > 0

    def _skip_restore(self, flow: http.HTTPFlow) -> bool:
        """Leave real values OUT of this response.

        1. The extension tagged this request, so it owns the tab. Restoring
           here would swap in the wrong person's value (see `request`).
        2. "Restore on reply" is off — ONE switch for every app: browsers,
           desktop apps and agents alike (owner 2026-12-08, issue 14; before,
           desktop apps and agents were always restored). Off by default.
        """
        if flow.metadata.get("omna_ext"):
            return True
        if flow.metadata.get("omna_ext_site") and not flow.metadata.get("omna_masked_here"):
            # A browser with Omna for Chrome: both maskers number their
            # stand-ins on their own, and nothing says which window a reply
            # goes to. A value comes back only in the reply to a message the
            # curl command masked itself (bug 7).
            return True
        return not self._restore_switch()

    def _restore_switch(self) -> bool:
        return bool(self._fresh().restore_browser)

    @staticmethod
    def _packed_reply(flow: http.HTTPFlow) -> bool:
        """A reply in the packed binary format from an address where the
        site's app uses it (``sites.Site.packed``)."""
        return (flow.response is not None
                and sites.packed(flow.request.pretty_host, flow.request.path)
                and protobuf.is_packed(flow.response.headers.get("content-type", "")))

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        # Uncompressed replies, so a streamed reply can be read piece by piece
        # and restored. Put back in `_request` when Omna will not read the reply
        # (issue 17: a page came 5x bigger for nothing — grok.com 246 KB vs 52 KB).
        flow.metadata["omna_accept_encoding"] = flow.request.headers.get("accept-encoding")
        flow.request.headers["accept-encoding"] = "identity"
        flow.metadata["omna_t0"] = time.time()

    @staticmethod
    def _open_reply_line(flow: http.HTTPFlow) -> bool:
        """Item 9 (owner 2026-12-12): the Claude desktop app's reply line
        (…/StreamTimeline, framed packed format) stays open for minutes, so
        Restore on reply is read per reply on it, not once when it opens."""
        return (not flow.metadata.get("omna_ext")
                and sites.packed(flow.request.pretty_host, flow.request.path)
                and (protobuf.is_framed(flow.request.headers.get("content-type", ""))
                     or flow.request.path.split("?", 1)[0].endswith("/StreamTimeline")))

    def _keep_compression_unless_restoring(self, flow: http.HTTPFlow) -> None:
        """The reply is not read (left alone, or not restored): let the site
        send it compressed, as it would without Omna."""
        if flow.metadata.get("omna_on_line"):
            return                    # may be read later in its life: kept readable
        stats = flow.metadata.get("omna_stats")
        if stats and stats.turn:
            return                    # an agent's: the tools it calls are read (turns.py)
        if flow.metadata.get("omna_hands_off") or self._skip_restore(flow):
            original = flow.metadata.get("omna_accept_encoding")
            if original is None:
                flow.request.headers.pop("accept-encoding", None)
            else:
                flow.request.headers["accept-encoding"] = original

    async def request(self, flow: http.HTTPFlow) -> None:
        # mitmproxy logs an add-on's exception and FORWARDS THE ORIGINAL
        # request: a full disk while saving the registry, an engine error or an
        # unknown content-encoding sent the real values (architecture review,
        # MASTER #177). Anything unexpected here is refused instead.
        try:
            await self._request(flow)
        except Exception as e:  # noqa: BLE001 — every failure must fail closed
            self._refuse_after_crash(flow, e)
            return
        if flow.response is None:
            self._keep_compression_unless_restoring(flow)

    def _refuse_after_crash(self, flow: http.HTTPFlow, e: Exception) -> None:
        """Decision 20 (owner 2026-12-07): an Omna error lets the message go as
        it is, recorded "sent as-is, could not read" — unless Omna can read a
        SECRET in it: then it is refused, never sent."""
        from .adapters.generic import _let_go
        body = flow.request.get_content() or b""
        try:
            secret = isinstance(e, SecretNotHidden) or _let_go(self.pipeline, RequestView("", "POST", "", "", body)).refused is not None
        except Exception:  # noqa: BLE001 — cannot look either: nothing was read
            secret = False
        if not secret:
            log.error("omna: masking failed (%s: %s) — sent as it is, recorded", type(e).__name__, e)
            flow.metadata.update(omna_note=f"file-not-masked:could-not-read,error-{type(e).__name__}",
                                 omna_checked=True, omna_hands_off=True)
            return
        log.error("omna: masking failed (%s: %s) with a secret in it — refused, nothing sent", type(e).__name__, e)
        flow.metadata.update(omna_note=f"refused-error:{type(e).__name__}", omna_refused=True, omna_checked=True)
        flow.response = http.Response.make(400, REFUSED_BODY, {"content-type": "application/json"})
        try:
            self._receipt(flow, 400, stream=False)
        except Exception:  # noqa: BLE001 — the refusal must stand even if the receipt cannot be written
            pass

    async def _request(self, flow: http.HTTPFlow) -> None:
        app = await self._app_of(flow.client_conn)
        if app:
            self.seen_apps[app] = self.seen_apps.get(app, 0) + 1
        # The Chrome extension tags the requests it is handling. When it does,
        # we still MASK (never leave a gap — masking twice is harmless, a hole
        # is not) but we must NOT restore: both halves mint tokens named
        # [EMAIL_1], [PERSON_1] … numbering independently, so restoring one the
        # EXTENSION minted swaps in an unrelated person's real value. The tag
        # rides on the request itself precisely so there is no staleness window.
        # Strip it before forwarding — the AI provider has no business seeing it.
        if flow.request.headers.pop(EXT_HEADER, None) is not None:
            flow.metadata["omna_ext"] = True
            # NOT onemasker.saw(app): this header is unsigned — a web page can
            # add it to a request some AI API allows from any origin, and would
            # switch masking off for the whole browser (security review
            # 2026-12-08). Only the extension's SIGNED check-in marks a browser.
        arrived = time.monotonic()
        ext_site = self._extension_site(app, flow.request.pretty_host, flow.request.path)
        if ext_site:
            # Decision 18 (owner 2026-12-07), one masker per message: this
            # browser has Omna's extension, which masks its chat box and files.
            # But not in every window (bug 7): only a message the extension
            # says it let go is left to it. Anything else of this browser is
            # from a window without the extension, or something the extension
            # never saw, and is handled like any other browser's.
            flow.metadata.update(omna_ext_site=ext_site, omna_arrived=arrived)
        typing = while_typing.blocked(flow.request.pretty_host, flow.request.path, dict(flow.request.headers))
        socket = flow.request.headers.get("upgrade", "").lower() == "websocket"
        if ext_site and not (typing and socket) and onemasker.vouched(ext_site, arrived):
            self._left_to_extension(flow, app)
            return
        if pause.masking_off():
            # Paused from the menu bar (issue 16): Omna stays up so open Claude
            # Code chats keep working, and forwards everything as it is. The
            # hands-off path leaves the reply alone too and writes the receipt.
            flow.metadata.update(omna_app=app, omna_note="paused", omna_hands_off=True)
            return
        if typing and ext_site and socket:
            # A while-you-type socket (Perplexity's suggestions). In a window
            # with the extension the page keeps it open and the extension
            # stops what goes into it, so it opens here too; what a window
            # without the extension sends into it is dropped (websocket_message).
            flow.metadata.update(omna_app=app, omna_typing_socket=True, omna_hands_off=True)
            return
        if typing:
            # Sent while you type: would carry what is in the box, half-typed
            # values included. Answered here, never forwarded (MASTER #156).
            flow.metadata.update(omna_app=app, omna_note="blocked-while-typing", omna_refused=True)
            flow.response = http.Response.make(403, BLOCKED_WHILE_TYPING, {"content-type": "application/json"})
            self._receipt(flow, 403, stream=False)
            return
        if ext_site and not socket and not (flow.request.get_content() or b""):
            # Nothing in it to read (a page load, a poll): left alone, and no
            # value is put back into its reply (see `_skip_restore`).
            flow.metadata.update(omna_app=app, omna_hands_off=True)
            return
        adapter = for_host(flow.request.pretty_host)
        untouched = hands_off.reason(flow.request.pretty_host, flow.request.path,
                                     flow.request.get_content() or b"")
        if untouched:
            # The site's own security check or report — never what you typed.
            # Editing one got people signed out of claude.ai (hands_off.py).
            flow.metadata.update(omna_app=app, omna_adapter=adapter, omna_note=untouched, omna_hands_off=True)
            return
        req = RequestView(host=flow.request.pretty_host, method=flow.request.method, path=flow.request.path,
                          content_type=flow.request.headers.get("content-type", ""),
                          body=flow.request.get_content() or b"", headers=dict(flow.request.headers))
        style, site, ext = self._style_for(flow), self._site(flow), bool(flow.metadata.get("omna_ext"))

        def mask():
            with self.pipeline.session.sending_to(site), from_extension(ext), turns.headers(req.headers):
                return adapter.mask(self.pipeline, req, style)

        # Off the door's one shared loop: masking a big upload takes seconds,
        # and on the loop every AI site on the Mac waited for it (client test
        # 2026-11-21, bug list row 2). The API door does the same (proxy.py).
        out = await asyncio.to_thread(mask)
        if ext_site and (out.refused or _found(out.stats) or (out.body is not None and out.body != req.body)):
            # There is something to hide, or a file Omna cannot read. Nothing
            # of what was just worked out has touched the request yet.
            if await self._word_arrives(flow, arrived):
                self._left_to_extension(flow, app)
                return
        note = f"file-not-masked:{out.stats.not_masked}" if out.stats.not_masked else (
            "passthrough-nonprompt" if out.passthrough else None)
        flow.metadata.update(omna_app=app, omna_adapter=adapter, omna_stats=out.stats, omna_nbytes=len(req.body),
                             omna_note=note, omna_checked=not out.passthrough)
        if out.passthrough and out.refused is None:
            # Decision 1/8 (rebuild 2026-12-07): not the chat send and not a
            # file — left completely alone, both ways, with no record (15).
            flow.metadata["omna_hands_off"] = not self._restores_background(flow)
            if flow.metadata["omna_hands_off"] and self._open_reply_line(flow):
                flow.metadata.update(omna_hands_off=False, omna_on_line=True)
            return
        if out.refused:
            # Fail closed: answer locally, never forward a body we could not mask.
            flow.metadata["omna_note"] = out.refused
            flow.metadata["omna_refused"] = True
            flow.response = http.Response.make(400, REFUSED_BODY, {"content-type": "application/json"})
            self._receipt(flow, 400, stream=False)
            return
        if out.body is not None:
            flow.request.set_content(out.body)
            _debug_dump(flow.request.pretty_host, flow.request.path, out.body)
        # A raw upload names its file in its own headers (finding 12).
        cd = flow.request.headers.get("content-disposition")
        if cd:
            with self.pipeline.session.sending_to(self._site(flow)):
                new, st = self.pipeline.mask_content_disposition(cd.encode("utf-8", "surrogateescape"), flow.metadata.get("omna_style", TOKENS))
            if st.counts:
                flow.request.headers["content-disposition"] = new.decode("utf-8", "surrogateescape")
                merge_stats(out.stats, st)
        for k, v in (out.headers or {}).items():
            if v is None:
                flow.request.headers.pop(k, None)
            else:
                flow.request.headers[k] = v

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        self._stream_reply(flow)
        stats = flow.metadata.get("omna_stats")
        watch = self.pipeline.reply_watcher(stats) if stats and flow.response is not None else None
        if watch is None or not flow.response.stream:
            return
        # An agent's reply: the names of the tools it calls are read as it goes
        # by, restored or not (turns.py). Every byte is handed on as it came.
        onward = flow.response.stream if callable(flow.response.stream) else (lambda chunk: chunk)

        def cb_watch(chunk: bytes) -> bytes | list[bytes]:
            watch(chunk)
            return onward(chunk)

        flow.response.stream = cb_watch

    def _stream_reply(self, flow: http.HTTPFlow) -> None:
        if flow.response is None or flow.metadata.get("omna_refused"):
            return
        if flow.metadata.get("omna_hands_off"):
            flow.response.stream = True   # their answer is left alone too; `response` still receipts it
            return
        rct = flow.response.headers.get("content-type", "")
        if self._open_reply_line(flow) and (protobuf.is_framed(rct) or "event-stream" in rct.lower()):
            # Item 9: read frame by frame only while Restore on reply is on
            # and there is something to put back; otherwise each frame goes
            # as it came, unread (decision 14: idle = no work). The app 19.99
            # sends the frames base64-encoded in an event stream.
            make = self.pipeline.proto_restorer if protobuf.is_framed(rct) else self.pipeline.proto_event_restorer
            reader = make(site=self._site(flow), active=lambda: self._restores_background(flow))

            def cb_line(chunk: bytes) -> bytes | list[bytes]:
                if chunk == b"":
                    self._receipt(flow, flow.response.status_code if flow.response else 0, stream=True)
                    return reader.flush()
                out = reader.feed(chunk)
                return out if out else []   # never b"" mid-stream: see cb below

            flow.response.stream = cb_line
            flow.metadata["omna_streamed"] = True
            return
        if self._skip_restore(flow):
            # Not restored, so not read: pass each piece on as it arrives (issue 17:
            # a browser saw an AI's answer only once the whole of it had come in).
            # `response` still receipts it.
            flow.response.stream = True
            return
        adapter = flow.metadata.get("omna_adapter") or for_host(flow.request.pretty_host)
        if sites.channel(flow.request.pretty_host, flow.request.path):
            # The Gemini website's replies: Google's channel format, restored
            # piece by piece as they stream in.
            channel = self.pipeline.channel_restorer(site=self._site(flow))

            def cb_channel(chunk: bytes) -> bytes | list[bytes]:
                if chunk == b"":
                    self._receipt(flow, flow.response.status_code if flow.response else 0, stream=True)
                    return channel.flush()
                out = channel.feed(chunk)
                return out if out else []   # never b"" mid-stream: see cb below

            flow.response.stream = cb_channel
            flow.metadata["omna_streamed"] = True
            return
        if self._packed_reply(flow):
            # The Claude desktop app's replies (5.x): the packed binary
            # format. A streamed one is restored frame by frame; a plain one
            # is small and is restored whole in `response`.
            if protobuf.is_framed(flow.response.headers.get("content-type", "")):
                reader = self.pipeline.proto_restorer(site=self._site(flow))

                def cb_frames(chunk: bytes) -> bytes | list[bytes]:
                    if chunk == b"":
                        self._receipt(flow, flow.response.status_code if flow.response else 0, stream=True)
                        return reader.flush()
                    out = reader.feed(chunk)
                    return out if out else []   # never b"" mid-stream: see cb below

                flow.response.stream = cb_frames
                flow.metadata["omna_streamed"] = True
            return
        mode = adapter.response_mode(flow.response.headers.get("content-type", ""))
        if mode == "passthrough":
            # Nothing to restore, so don't hold the whole reply in memory first
            # (a OneDrive download can be gigabytes). `response` still receipts it.
            flow.response.stream = True
            return
        if mode not in ("stream-json", "stream-text"):
            return
        host = flow.request.pretty_host.lower()
        is_sse = "event-stream" in flow.response.headers.get("content-type", "").lower()
        # Agent traffic not read part by part: every agent API but the two
        # whose SSE the structured restorer reads — and THEIR other streams
        # (x-ndjson, text/*) too.
        structured = is_sse and (host in _AGENT_API_HOSTS or host in _GEMINI_SSE_HOSTS)
        coarse = sites.is_agent_api(host, flow.request.path) and not structured
        if coarse:
            # Another agent API (OpenRouter, Groq, Gemini, Copilot, Codex via
            # chatgpt.com …): its stream is not read part by part, so the WHOLE
            # reply follows the tool-call rule — a secret is never put back
            # into it (finding 2; found by /security-review of the first fix).
            restorer = self.pipeline.text_restorer(json_escape=(mode == "stream-json"), site=self._site(flow),
                                                   tools_only=True)
        elif structured:
            # An agent reaching a provider API through this door (finding 2):
            # its reply holds TOOL CALLS — commands it will run, files it will
            # write — and a secret must stay a stand-in there. The plain text
            # restorer below cannot tell a tool call from text, so the provider
            # formats get the structured restorer the API door uses.
            sse = self.pipeline.sse_restorer(site=self._site(flow))

            def cb_sse(chunk: bytes) -> bytes | list[bytes]:
                if chunk == b"":
                    self._receipt(flow, flow.response.status_code if flow.response else 0, stream=True)
                    return sse.flush()
                out = sse.feed(chunk)
                return out if out else []   # never b"" mid-stream: see cb below

            flow.response.stream = cb_sse
            flow.metadata["omna_streamed"] = True
            return
        else:
            restorer = self.pipeline.text_restorer(json_escape=(mode == "stream-json"), site=self._site(flow))
        buf = bytearray()

        def cb(chunk: bytes) -> bytes | list[bytes]:
            if chunk == b"":
                # mitmproxy's real end-of-message signal (ResponseEndOfMessage) — genuinely
                # ends the stream, so a `bytes` return (even empty) is correct here.
                tail = restorer.feed(bytes(buf).decode("utf-8", "replace")) + restorer.flush() if buf else restorer.flush()
                self._receipt(flow, flow.response.status_code if flow.response else 0, stream=True)
                return tail.encode("utf-8")
            buf.extend(chunk)
            text, rest = _utf8_split(buf)
            buf.clear()
            buf.extend(rest)
            out = restorer.feed(text).encode("utf-8")
            # A mid-stream chunk with nothing to flush yet (partial token / partial UTF-8
            # sequence held back) MUST NOT return b"". mitmproxy's HTTP/1 writer serializes
            # a zero-length ResponseData chunk as b"0\r\n\r\n" under chunked transfer-encoding
            # — byte-identical to the real terminating chunk — which ends the client's stream
            # early and silently drops everything after it. An empty list means "nothing to
            # send yet, stream continues": http/__init__.py's state_stream_response_body just
            # iterates the returned chunks, so an empty list sends nothing and yields no
            # ResponseData event at all. (Verified against the installed mitmproxy 12.2.3
            # source: proxy/layers/http/__init__.py `state_stream_response_body`, and
            # proxy/layers/http/_http1.py `Http1Server.send`'s ResponseData branch.)
            return out if out else []

        flow.response.stream = cb
        flow.metadata["omna_streamed"] = True

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.response is None or flow.metadata.get("omna_streamed") or flow.metadata.get("omna_refused"):
            return
        if flow.metadata.get("omna_hands_off"):
            self._receipt(flow, flow.response.status_code, stream=False)
            return
        adapter = flow.metadata.get("omna_adapter") or for_host(flow.request.pretty_host)
        if self._skip_restore(flow):
            self._receipt(flow, flow.response.status_code, stream=False)
            return
        if self._packed_reply(flow):
            if flow.response.status_code < 400:
                body = flow.response.get_content() or b""
                restored = self.pipeline.restore_proto(body, site=self._site(flow))
                if restored != body:
                    flow.response.set_content(restored)
        elif adapter.response_mode(flow.response.headers.get("content-type", "")) == "json" and flow.response.status_code < 400:
            try:
                obj = json.loads(flow.response.get_content() or b"null")
                restored = self.pipeline.restore_json(obj, site=self._site(flow), tools_only=_agent_coarse(flow))
                flow.response.set_content(json.dumps(restored, ensure_ascii=False).encode("utf-8"))
            except ValueError:
                pass
        self._receipt(flow, flow.response.status_code, stream=False)

    def error(self, flow: http.HTTPFlow) -> None:
        """Client disconnect / upstream error mid-stream: `cb`'s `chunk == b""` branch (the
        only other place a streamed response gets receipted) never runs on an abnormal
        termination, so the audit trail would otherwise get no entry at all for this
        request. `_receipt`'s own `omna_receipted` guard makes this a no-op if a receipt
        was already written (normal completion raced the abort, or vice versa).

        A request that ended before any reply (the site cancelled it while you typed:
        AI Studio CountTokens, Copilot suggestions) was still masked, so it gets a
        receipt too, noted "cancelled" — otherwise the report under-states what Omna
        protected (MASTER #158)."""
        if flow.metadata.get("omna_receipted"):
            return
        if flow.metadata.get("omna_streamed"):
            flow.metadata["omna_note"] = "stream-aborted"
            self._receipt(flow, flow.response.status_code if flow.response else 0, stream=True)
        elif flow.metadata.get("omna_stats") is not None:
            flow.metadata["omna_note"] = "cancelled"
            self._receipt(flow, flow.response.status_code if flow.response else 0, stream=False)

    def _mask_ws_message(self, flow: http.HTTPFlow, text: str, style: str) -> tuple[str, MaskStats]:
        agent = sites.is_agent_api(flow.request.pretty_host.lower(), flow.request.path)
        return self.pipeline.mask_ws_message(text, style, agent=agent)

    async def _mask_clippy(self, flow: http.HTTPFlow, msg) -> bool:
        """Issue 22: Meta AI's binary message frame (clippy.py). True when it was
        read (masked, or nothing to mask); False = not that layout, handled as
        any binary frame. A masking error drops the frame, never sends it unread."""
        try:
            site, style = self._site(flow), self._style_for(flow)
            stats: list[MaskStats] = []

            def visit(text: str) -> str:
                masked, st = self._mask_ws_message(flow, text, style)
                stats.append(st)
                return masked

            def run():
                with self.pipeline.session.sending_to(site):
                    return clippy.rewrite(msg.content, visit)

            new = await asyncio.to_thread(run)
        except Exception as e:  # noqa: BLE001 — same rule as `request`
            log.error("omna: masking a Meta AI message failed (%s) — message dropped", type(e).__name__)
            msg.drop()
            return True
        if new is None:
            return False
        if new != msg.content and await self._word_arrives(flow, time.monotonic()):
            return True         # Omna for Chrome checked this one: as it is
        msg.content = new
        if not stats and new[:1] == clippy.MESSAGE_KIND:
            # A message frame with no text where it was recorded: never call it
            # read (reviewer 2026-12-06) — the receipt says it was not masked.
            flow.metadata["omna_note"] = "websocket-binary-not-masked"
        st: MaskStats = flow.metadata.setdefault("omna_stats", MaskStats())
        for one in stats:
            merge_stats(st, one)
        return True

    async def websocket_message(self, flow: http.HTTPFlow) -> None:
        assert flow.websocket
        msg = flow.websocket.messages[-1]
        ext_site, arrived = flow.metadata.get("omna_ext_site"), time.monotonic()
        if msg.from_client and flow.metadata.get("omna_typing_socket"):
            if not pause.masking_off():
                msg.drop()      # sent while you type, from a window without the extension (see `_request`)
            return
        if msg.from_client and ext_site and onemasker.vouched(ext_site, arrived):
            return              # one masker per message: Omna for Chrome checked this one (bug 7)
        if (msg.from_client and not msg.is_text and flow.request.pretty_host.lower() == clippy.HOST
                and not pause.masking_off()):
            if await self._mask_clippy(flow, msg):
                return
        text = msg.text if msg.is_text else _binary_text(msg.content)
        if not msg.from_client and text and flow.metadata.get("omna_watch"):
            flow.metadata["omna_watch"](text.encode("utf-8", "surrogatepass"))
        if text is None:
            # Audio, a picture, a site's own packed format: nothing readable to
            # mask, and dropping it would break voice chat. It passes — and
            # the receipt says so instead of saying nothing (MASTER #178).
            if msg.from_client:
                flow.metadata["omna_note"] = "websocket-binary-not-masked"
            return
        if msg.from_client and not _ws_chat(flow):
            return   # decision 1/8: a WebSocket that is not the chat send goes as it is
        if msg.from_client and pause.masking_off():
            flow.metadata["omna_note"] = "paused"   # paused from the menu bar (issue 16): sent as it is
            return
        if msg.from_client:
            try:
                site, style = self._site(flow), self._style_for(flow)   # on the loop, like `_request`

                def mask():
                    with self.pipeline.session.sending_to(site), turns.headers(flow.request.headers):
                        return self._mask_ws_message(flow, text, style)

                # Off the shared loop, like `_request`: a big pasted message
                # must not hold up every other AI site. mitmproxy waits for
                # this hook before it sends the message, so order is kept.
                masked, stats = await asyncio.to_thread(mask)
            except Exception as e:  # noqa: BLE001 — same rule as `request`: never send it unmasked
                log.error("omna: masking a WebSocket message failed (%s) — message dropped", type(e).__name__)
                msg.drop()
                return
            if ext_site and (masked != text or _found(stats)) and await self._word_arrives(flow, arrived):
                return
            msg.content = masked.encode("utf-8")
            if stats.turn:
                # One request of an agent (Codex keeps one line open for the whole
                # chat): its own receipt now, so the message's line goes up live.
                flow.metadata["omna_watch"] = self.pipeline.reply_watcher(stats)
                self._ws_receipt(flow, stats, "websocket")
                return
            st: MaskStats = flow.metadata.setdefault("omna_stats", MaskStats())
            # The one merge every door uses (pipeline._merge): the record is
            # built from the L6 finds it carries (#184); a hand-made copy here
            # dropped the finds, layers and stand-in names.
            merge_stats(st, stats)
        elif not self._skip_restore(flow):
            # Same rules as an HTTP reply: the restore switch and the
            # extension's tag are honoured, only this site's values come back,
            # and a value spliced into a JSON frame is JSON-escaped (a quote
            # in it broke the frame — architecture review, MASTER #178).
            # An agent API's WebSocket (OpenAI Realtime / Responses WebSocket
            # mode, Codex on chatgpt.com, Gemini Live) carries tool calls: the
            # whole message follows the tool-call rule (finding 2 — found by
            # /security-review of the second fix).
            agent = sites.is_agent_api(flow.request.pretty_host.lower(), flow.request.path)
            if "omna_ws_chunks" not in flow.metadata:
                flow.metadata["omna_ws_chunks"] = self.pipeline.ws_chunk_restorer(self._site(flow))
            chunks = flow.metadata["omna_ws_chunks"]
            if chunks is not None and getattr(msg, "injected", False):
                return          # held text Omna itself is delivering (below): already restored
            if chunks is not None:
                # grok.com: the answer arrives a few characters per frame.
                piece = chunks.feed(text)
                if piece is not None:
                    msg.content = piece.encode("utf-8")
                    return
                for late in chunks.leftover():
                    # Text held as the possible start of a stand-in, and the
                    # stream moved on: deliver it rather than lose it.
                    try:
                        ctx.master.commands.call("inject.websocket", flow, True, late.encode("utf-8"), True)
                    except Exception as e:  # noqa: BLE001 — the reply still arrives, minus those few characters
                        log.warning("omna: could not deliver held reply text (%s)", type(e).__name__)
            msg.content = self.pipeline.restore_text(text, json_escape=_is_json(text),
                                                     site=self._site(flow), tools_only=agent).encode("utf-8")


    def websocket_end(self, flow: http.HTTPFlow) -> None:
        """One receipt for what this WebSocket masked, written when it closes."""
        st: MaskStats | None = flow.metadata.get("omna_stats")
        note = flow.metadata.get("omna_note")
        if not (st and (st.counts or st.secrets or st.pii)) and note != "websocket-binary-not-masked":
            return
        self._ws_receipt(flow, st or MaskStats(), note)

    def _ws_receipt(self, flow: http.HTTPFlow, stats: MaskStats, note: str | None) -> None:
        self.pipeline.receipt(
            door=self._door_for(flow), route="websocket", host=flow.request.pretty_host,
            status=101, stats=stats, nbytes=0, ms=0, stream=True,
            app=flow.metadata.get("omna_app"), note=note, session_id=None,
            style=flow.metadata.get("omna_style", TOKENS), checked=True)


def _found(stats: MaskStats) -> bool:
    """Did masking find anything to hide, or a file it could not read?"""
    return bool(stats.counts or stats.secrets or stats.pii or stats.finds or stats.not_masked
                or stats.files or stats.files_unread)


def _ws_chat(flow: http.HTTPFlow) -> bool:
    """Decision 1/8: is this WebSocket where the chat send goes? An agent API,
    a site's recorded send address (Copilot's Chathub), a recorded site whose
    person's fields are read wherever they are (Grok), or a listed website
    never recorded (its frames: the usual message fields only)."""
    host, path = flow.request.pretty_host, flow.request.path
    if not sites.website(host) or sites.is_agent_api(host, path) or sites.sends(host, path):
        return True
    return sites.fields_only(host) or not sites.recorded(sites.site_of(host))


@functools.cache             # once: it changes the library's own classes
def _whole_websocket_messages() -> None:
    """Open item 74: every WebSocket message goes on in one piece. mitmproxy
    already waits for the whole message, then cut it up again: its first piece
    came out empty when compressed (Apple's browser engine hangs up on that:
    ChatGPT's "Connection interrupted"), and a cut inside a letter lost it."""
    try:
        from mitmproxy.proxy.layers.websocket import Fragmentizer
        from wsproto.extensions import PerMessageDeflate

        def in_one_piece(self, content: bytes):
            yield self.msg(content, True)

        def complete(self, proto, fin):
            # A ping between two pieces: the message around it is still compressed.
            if self._inbound_compressed and not self._inbound_is_compressible:
                return None
            return finish(self, proto, fin)

        finish = PerMessageDeflate.frame_inbound_complete
        if not (hasattr(Fragmentizer, "msg") and {"_inbound_compressed", "_inbound_is_compressible"} <= vars(PerMessageDeflate()).keys()):
            raise AttributeError("not the parts this was written for")
        Fragmentizer.__call__ = in_one_piece
        PerMessageDeflate.frame_inbound_complete = complete
    except Exception as e:  # noqa: BLE001 — another version of the library: it works as it did
        log.warning("omna: WebSocket messages are sent on as the library cuts them (%s: %s)", type(e).__name__, e)


def build_master(policy: Policy, addon: OmnaAddon, *, port: int, ca_dir: Path,
                 upstream_ca: str | None = None) -> DumpMaster:
    ensure_ca(ca_dir)
    _whole_websocket_messages()
    opts = Options(listen_host="127.0.0.1", mode=[f"regular@{port}"], confdir=str(ca_dir),
                   allow_hosts=policy.allow_hosts(), websocket=True, http2=True)
    if upstream_ca:
        opts.update(ssl_verify_upstream_trusted_ca=upstream_ca)
    master = DumpMaster(opts, loop=asyncio.get_running_loop(), with_termlog=False, with_dumper=False)
    # Registered by the proxyserver addon, so it can only be set once the addons are loaded.
    master.options.update(store_streamed_bodies=False)
    master.addons.add(addon)
    master.addons.get("errorcheck").repeat_errors_on_stderr = True      # proxy.log says WHY it quit
    return master


async def start_deep(master: DumpMaster, apps: list[str]) -> str:
    """Also capture ``apps``; "" or why it did not work. Only after the start: until then
    mitmproxy quits on any error, and macOS may have the capture helper switched off."""
    check = master.addons.get("errorcheck").logger
    while check in logging.getLogger().handlers:
        await asyncio.sleep(0.1)
    servers = master.addons.get("proxyserver").servers
    mode = ProxyMode.parse("local:" + ",".join(apps))
    if await servers.update([*(s.mode for s in servers), mode]):
        return ""
    return next((str(s.last_exception) for s in servers if s.mode == mode and s.last_exception), "") or "it did not start"
