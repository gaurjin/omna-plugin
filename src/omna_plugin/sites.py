"""Everything Omna knows about each AI site, in one table.

This used to live in four places that had to be edited together — the host
list (policy.py), the requests sent while you type (while_typing.py), the
site's own security checks and reports (hands_off.py) and which hosts belong
to which site — and adding a site meant finding all four (architecture review,
MASTER #178). Those modules now read from here. The upload handlers stay in
``adapters/`` because they are code, not facts; a test checks every host they
serve belongs to a site listed here.

**A site is the unit real values are put back in** (MASTER #179b, owner "A",
2026-10-25): a reply from one site only gets back values that were sent to
that same site. The site's own page already saw everything typed into it, so
restoring there tells it nothing new; restoring into a different site would.
So a site groups the hosts ONE page talks to (ChatGPT's chat and its file
storage), and two pages of one company (Gemini, AI Studio) stay two sites.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import shared as _shared


@dataclass(frozen=True)
class Site:
    name: str
    hosts: tuple[str, ...]
    # Sent while you type, blocked outright (MASTER #156; see while_typing.py):
    # (host, path pattern, only when the request comes from one of these sites).
    typing: tuple[tuple[str, str, tuple[str, ...]], ...] = ()
    # The site's own anti-abuse check, forwarded byte-for-byte (hands_off.py).
    security: tuple[tuple[str, str], ...] = ()
    # The site's own usage/error reports, verified live to carry no typed text.
    reports: tuple[tuple[str, str], ...] = ()
    # A provider API that agents call (finding 2): its replies carry TOOL CALLS
    # — commands an agent runs, files it writes — so a secret is never put
    # back into them. The chat websites' tool calls run on the site's servers.
    api: bool = False
    # The fields of the site's OWN request bodies that hold what the person
    # typed, pasted or attached (owner rule 2026-11-15: Omna masks only the
    # person's data). Those get smart masking; every other field is the
    # site's — ids, settings, connector addresses — and gets fast masking
    # (the rule's tiebreaker: what Omna cannot tell apart is checked with the
    # rules); the site's tool list goes as it is. None = not recorded live
    # yet: the whole body is masked as before. Fill it only from a real
    # recorded request, never from memory.
    person_text: tuple[str, ...] | None = None
    # Addresses where the site's app sends its requests in the packed binary
    # format (protobuf) — read and masked by ``protobuf.py``. Listed only
    # where recorded live: the same format on any other address is some
    # site's own traffic and is handled as before.
    packed: tuple[str, ...] = ()
    # Addresses where the site sends its messages through Google's channel
    # format (a form of base64 values, each one the packed binary format) —
    # read by ``webchannel.py``. Listed only where recorded live.
    channel: tuple[tuple[str, str], ...] = ()
    # Addresses where the site sends its own calls as a Google "batchexecute"
    # form (function names + arguments without field names) — read by
    # ``batchexecute.py``. Listed only where recorded live.
    batch: tuple[tuple[str, str], ...] = ()
    # Fields of the site's own bodies that hold the company's security check
    # (an anti-abuse token sent WITH the message): never read, never edited
    # (owner rule: never touch an AI company's security layer). Listed only
    # where recorded live.
    as_is: tuple[str, ...] = ()
    # Where the site's WebSocket replies carry the answer a few characters at
    # a time: (the frame's event type, the path to the text, the path to the
    # name of the stream it belongs to). A stand-in then arrives cut across
    # frames and is put back by ``pipeline.WsChunkRestorer``. Recorded live only.
    ws_chunks: tuple[str, tuple[str, ...], tuple[str, ...]] | None = None
    # Where the site sends the person's chat message: (host, path pattern),
    # recorded live (issue 20: extension/test-browser/record-send.mjs, a
    # made-up message, no Omna in the way). A request there is a chat message
    # even when its address has no "chat" in it. A site with ``sends`` or
    # ``person_text`` is RECORDED (``recorded()``): every other request of it
    # goes byte for byte except uploads and the person's fields (golden rule,
    # owner 2026-12-05: "like claude.ai"). Not recorded = masked as before.
    sends: tuple[tuple[str, str], ...] = ()
    # A send posted as a web form: (host, path pattern, the ONE field that is
    # the typed message). Only that field is masked; every other byte as sent.
    form_sends: tuple[tuple[str, str, str], ...] = ()
    # The site seals what the person typed inside its own anti-abuse token:
    # ANY change to the message is refused. Changing it back would mean
    # rebuilding or removing the company's token (owner rule: never touch an
    # AI company's security layer), so the curl command passes every request
    # of the site unchanged (receipt note "passthrough-chrome-only") and only
    # Omna for Chrome masks it — in the box, before the page seals it.
    chrome_only: bool = False


_COPILOT = ("copilot.com", "copilot.microsoft.com")

# Rebuild 2026-12-07 (owner decisions 1 + 8): a listed website whose chat
# send was never recorded live. Its guessed chat send (a POST whose address
# says chat/message/prompt…) is opened, but only these fields — the usual names
# for "what the person typed" — are masked; ids, settings and every other
# field of the site go as they are. Any other request of the site: untouched.
DEFAULT_PERSON_TEXT: frozenset[str] = frozenset({
    "prompt", "message", "messages", "content", "text", "query", "question", "input", "parts", "chatInput",
    "userMessage", "user_message", "body",
})

SITES: tuple[Site, ...] = (
    # ---- the public APIs: the API door already covers tools that use base
    # URLs; these are for apps that call the APIs directly through the system door
    Site("Anthropic API", ("api.anthropic.com",), api=True, security=(
        # An app authorising itself with Anthropic (found live 2026-11-15,
        # Claude desktop app): masking the redirect address, "state" and
        # "code_challenge" got every attempt refused (400). The company's
        # security layer, never the person's data.
        ("api.anthropic.com", r"^/v1/oauth/"),
        # The Claude desktop app registering this computer ("bridge": its
        # name, its work folder, an id). Found live the same day: the folder
        # "/cowork" was masked. The app's own registration with the company,
        # never data sent to the AI.
        ("api.anthropic.com", r"^/v1/environments/(?:[^/]+/)?bridge(?:/|$)"),
    ), reports=(
        # Claude Code's own usage reports and feature-switch lookups (client
        # test 2026-11-21, Claude Code through the Mac-wide door): 4,752 false
        # catches in two requests, which then timed out. The same usage-report
        # service as claude.ai's /api/event_logging/ below; the conversation
        # goes to /v1/messages, never here. TRIPWIRE: if Anthropic ever puts
        # what you typed in these, this is where it would get through.
        ("api.anthropic.com", r"^/api/event_logging/"),
        ("api.anthropic.com", r"^/api/eval/"),
    )),
    Site("OpenAI API", ("api.openai.com",), api=True),
    Site("Gemini API", ("generativelanguage.googleapis.com",), api=True),
    # Antigravity CLI (`agy`, Google's coding tool for personal accounts since
    # 2026-06-18): its own log names daily-cloudcode-pa.googleapis.com
    # (…/v1internal:streamGenerateContent carries the conversation), found
    # 2026-11-16. Both names listed: a "daily-" prefix is not a subdomain.
    Site("Antigravity", ("daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com"), api=True),
    Site("Mistral API", ("api.mistral.ai",), api=True),
    Site("Groq API", ("api.groq.com",), api=True),
    Site("DeepSeek API", ("api.deepseek.com",), api=True),
    Site("xAI API", ("api.x.ai",), api=True),
    Site("OpenRouter", ("openrouter.ai",), api=True),
    Site("Cohere API", ("api.cohere.com",), api=True),
    Site("Together API", ("api.together.xyz",), api=True),
    Site("Fireworks API", ("api.fireworks.ai",), api=True),
    Site("GitHub Copilot API", ("api.githubcopilot.com",), api=True),
    # ---- the chat websites
    Site("Claude", ("claude.ai",), security=(
        # Signing in (found live 2026-11-15, Claude desktop app): masking the
        # sign-in email and Anthropic's "client_attestation" token made the
        # app refuse the sign-in ("Invalid email address"). Not data sent to
        # the AI; the token is the company's own security layer.
        ("claude.ai", r"^/api/auth/"),
    ), reports=(
        ("claude.ai", r"^/api/v2/rum\b"),
        ("claude.ai", r"^/api/event_logging/"),
    ),
        # Recorded live 2026-11-15 (one message, signed in): "prompt" is the
        # message, "attachments" what was attached or pasted long,
        # "message_content" / "recent_titles" the chat-title request; the
        # rest are where a person types elsewhere on the site (a chat's or
        # project's name, a project document).
        # Rebuild 2026-12-07 (owner decision 1, "only the chat box"): a chat's
        # or project's name ("name", "title") and a file's name ("file_name")
        # are not the chat box — taken off the list; they go as they are.
        # "files" left off (found live 2026-12-14): it is only the ids of attached
        # pictures; the smart model read one as a secret and claude.ai refused
        # the message ("files.0: Input should be a valid UUID").
        person_text=("prompt", "attachments", "message_content", "recent_titles",
                     "content", "text"),
        # The chat send (decision 1): the message, a retry, a document added to
        # a project (an attached file), and the desktop app's message (below).
        # Not the title the site makes from the first message: its fields are
        # masked anyway (person_text), and it is not a second message (row 33).
        sends=(("claude.ai", r"^/api/organizations/[^/]+/chat_conversations/[^/]+/(?:completion|retry_completion)$"),
               ("claude.ai", r"^/api/organizations/[^/]+/projects/[^/]+/docs$"),
               ("claude.ai", r"^/claudeai-rpc/[^/]+\.ConversationService/PerformAction$")),
        # The Claude desktop app 5.1231.2 (recorded live 2026-11-15): the
        # message goes to …ConversationService/PerformAction, the reply
        # channel is …/StreamTimeline.
        packed=(r"^/claudeai-rpc/",)),
    Site("ChatGPT", (
        "chatgpt.com", "chat.openai.com",
        # Found by the live upload test 2026-10-24 (MASTER #157): the raw file
        # goes to ChatGPT's own file storage at attach time.
        "oaiusercontent.com",
    ), typing=(
        ("chatgpt.com", r"^/backend-api/f/conversation/prepare$", ()),
    ), security=(
        ("chatgpt.com", r"^/backend-api/sentinel/"),   # ChatGPT's anti-abuse check before each message
        # The ChatGPT desktop app 26.1106 proving it runs on a real Mac
        # (Apple's device token). Found live 2026-11-16: the token was read
        # as a secret and edited, and the app refused the message ("Unusual
        # activity has been detected from your device").
        ("chatgpt.com", r"^/backend-api/devicecheck$"),
        # Signing in (same day, same app): the app's own sign-in token
        # ("auth_token") was edited and OpenAI refused it (403). Not data
        # sent to the AI — the company's security layer, like claude.ai's.
        ("chatgpt.com", r"^/api/auth/"),
        # The app registering this Mac for push notifications: its token was
        # read as a secret and edited (same day). The app's own registration.
        ("chatgpt.com", r"^/backend-api/notifications/subscription/register$"),
    ), reports=(
        ("chatgpt.com", r"/events/statsc/"),
        ("chatgpt.com", r"^/ces/"),
        ("chat.openai.com", r"^/ces/"),   # the same reports, sent here by the ChatGPT desktop app (live 2026-11-16)
        # The app asking which of its features are switched on (Statsig):
        # device ids and the account's own email, no typed text (live 2026-11-16).
        ("ab.chatgpt.com", r"^/v1/(?:initialize|rgstr)$"),
        ("chatgpt.com", r"^/realtime/wm$"),   # device codes + numbers, no text (purpose not public)
    ),
        # Recorded live 2026-11-15 (one typed message, signed in): "parts" is
        # the message (messages[].content.parts); every other field of the
        # request is the site's — ids, time zone, its own function names.
        person_text=("parts",),
        # Signed out (live 2026-12-13, overnight QA bug 1): the message is the
        # web form's "prompt" field, at this one address only (fresh reviewer:
        # never "prompt" on every ChatGPT address); every other field byte for byte.
        form_sends=(("chatgpt.com", r"^/unauth-mweb/conversation/updates$", "prompt"),),
        # The chat send (decision 1): the website and the desktop app post the
        # message here (the 422 of 2026-12-07 was on /backend-api/f/conversation).
        sends=(("chatgpt.com", r"^/backend-api/(?:f/)?conversation$"),
               ("chatgpt.com", r"^/backend-api/f/steer_turn$"),   # sent while ChatGPT still answers (live 2026-12-27)
               ("chat.openai.com", r"^/backend-api/(?:f/)?conversation$"),
               # Signed out: a web form, sent once on Enter ("…/prepare" before it
               # carries no typed text — checked live the same night).
               ("chatgpt.com", r"^/unauth-mweb/conversation/updates$"))),
    Site("Gemini", (
        "gemini.google.com",
        "push.clients6.google.com",   # Gemini -> Google's upload server (MASTER #157)
        # Where the website sends the message since 2026-11 (found live
        # 2026-11-16: until then it was not listed and the message went out
        # unmasked through the curl command).
        "geminiweb-pa.clients6.google.com",
    ), reports=(
        ("gemini.google.com", r"^/_/BardChatUi/(jserror|web-reports)\b"),
    ),
        # Re-recorded 2026-12-05 (issue 20, signed out): the message is inside
        # processSession's channel values (read by webchannel.py); no JSON
        # field of the site holds it, so every other request of the site goes
        # byte for byte. Uploads: GeminiUploadAdapter.
        # Found live 2026-12-25 (real Chrome, signed out): some visits send the
        # message to …/v1/executeGraphqlStream instead — the same channel form,
        # its values JSON (the message is query.text), not the packed format.
        # It was not listed: the message went out as typed, with no record.
        sends=(("geminiweb-pa.clients6.google.com", r"^/v1/(?:processSession|executeGraphqlStream)$"),),
        channel=(
        ("geminiweb-pa.clients6.google.com", r"^/v1/(?:processSession|executeGraphqlStream)$"),
    ), batch=(
        # The website's own calls — list my chats, load one, rename one —
        # recorded live 2026-11-16; before 2026-11 the message itself went to
        # …/data/…/StreamGenerate in the same form.
        ("gemini.google.com", r"^/_/BardChatUi/data/"),
    )),
    # Found by the live typing-leak test 2026-10-24 (MASTER #156) — each one
    # received what a person typed BEFORE pressing Send:
    Site("AI Studio", (
        "aistudio.google.com",
        "alkalimakersuite-pa.clients6.google.com",   # AI Studio's prompts and its CountTokens-while-typing
    ),
        # Issue 23 (live 2026-12-06, hidden test Chrome, no Omna, the request
        # changed inside Chrome before it left): one letter of the typed text
        # changed = 403; a model setting or the end of the "!…" token changed
        # = 200. Google seals the message in that token, so AI Studio is
        # Omna for Chrome only (owner 2026-12-06: "if not, we will go with #1").
        # Its CountTokens-while-typing is no longer blocked: the send itself
        # goes out unchanged, so blocking it protected nothing.
        chrome_only=True,
        # Recorded live 2026-12-05 (issue 20, signed in, one typed message):
        # lists without field names (application/json+protobuf), so the whole
        # body there is the person's. GenerateContent = the message to the
        # model, CreatePrompt = the chat saved with it, GenerateTitle = its
        # title made from it. UpdatePrompt = the chat saved again with the
        # NEXT message in it (client gate G33; rebuild 2026-12-07 caught that
        # "only the chat send" had left it out).
        sends=tuple(("alkalimakersuite-pa.clients6.google.com", rf"\.MakerSuiteService/{m}$")
                    for m in ("GenerateContent", "CreatePrompt", "GenerateTitle", "UpdatePrompt"))),
    Site("Copilot", (
        "copilot.microsoft.com",
        "copilot.com",                       # Copilot moved here from copilot.microsoft.com
        "substrate.office.com",              # Copilot's suggestions while typing (also Outlook/Teams search — owner chose to mask it)
        "my.microsoftpersonalcontent.com",   # Copilot -> OneDrive (MASTER #157)
    ), typing=(
        # The same address serves Outlook's search-as-you-type, which must keep working.
        ("substrate.office.com", r"^/search/api/v1/suggestions", _COPILOT),
    ),
        # Recorded live 2026-12-05 (issue 20, signed in, one typed message):
        # the message goes over a WebSocket to substrate.office.com
        # /m365Copilot/Chathub/… (SignalR frames: JSON + \x1e), in
        # arguments[].message.text. copilot.com/chat then saves the chat with
        # its title cut from the message ("conversationTitle") and the earlier
        # chats' names ("chatName"). The suggestions address is NOT listed:
        # Copilot's requests there are blocked while typing, and Outlook's /
        # Teams' search there must keep working (2nd fresh review 2026-12-06).
        person_text=("text", "conversationTitle", "chatName"),
        sends=(("substrate.office.com", r"^/m365Copilot/Chathub/"),)),
    Site("Perplexity", (
        "perplexity.ai",
        "ppl-ai-file-upload.s3.amazonaws.com",   # Perplexity -> its own Amazon S3 bucket (MASTER #176)
    ), typing=(
        ("suggest.perplexity.ai", r"^/", ()),   # a WebSocket: blocking the handshake blocks every frame
    ),
        # Recorded live 2026-12-05 (issue 20, signed out, one typed message):
        # POST /rest/sse/perplexity_ask carries it twice — "query_str" and
        # params.dsl_query. The page copies it into its own analytics
        # (/rest/event/analytics, event_data.queryStr): masked there too.
        # "q" is the suggest WebSocket's copy (blocked while typing anyway).
        person_text=("query_str", "dsl_query", "queryStr", "q"),
        sends=(("perplexity.ai", r"^/rest/sse/perplexity_ask$"),)),
    # Recorded live 2026-12-05 (issue 20, signed in, one typed message):
    # POST /api/v0/chat/completion, the message in "prompt".
    Site("DeepSeek", ("chat.deepseek.com",), person_text=("prompt",),
         sends=(("chat.deepseek.com", r"^/api/v0/chat/completion$"),)),
    # Recorded live 2026-12-05 (issue 20, signed in, one typed message):
    # POST /api/chat, the message in content[].text. The page's other calls
    # (/api/trpc/event.…, experiments) carried no message.
    Site("Le Chat", ("chat.mistral.ai",), person_text=("content",),
         sends=(("chat.mistral.ai", r"^/api/chat$"),)),
    Site("Grok", ("grok.com",), reports=(
        ("grok.com", r"^/monitoring\b"),
        ("grok.com", r"^/ht/v1/"),
        # Which of the page's experiments this visit saw: the page's own key,
        # the account's own email, no typed text (live 2026-11-16 — the key
        # was read as a secret and edited).
        ("grok.com", r"^/_data/v1/exp/exposures$"),
    ),
        # Recorded live 2026-11-16 (one typed message, signed in): the page
        # sends the message over a WebSocket as JSON — "text" is the message
        # (event.item.x_grok.input_chunks[].text.text), "castle_request_token"
        # Grok's anti-abuse token in the same frame. Masked as flat text, the
        # token and the page's own settings were edited and Grok answered
        # "Connection lost". "message" is where the page put the message
        # before 2026-11 (POST /rest/app-chat/conversations/new).
        person_text=("text", "message"),
        as_is=("castle_request_token",),
        # The answer streams back as {"event": {"type": "response.chunk",
        # "chunk": {"text": {"text": "PERSON", "channel": …}}}} — one stand-in
        # came in five frames ("[", "PERSON", "_", "4", "],").
        ws_chunks=("response.chunk", ("event", "chunk", "text", "text"), ("event", "chunk", "text", "channel"))),
    # Recorded live 2026-12-05 (issue 20, signed in, one typed message): every
    # call of the page — settings too — goes to POST /api/gql_POST (GraphQL);
    # the message is variables.query, and its copy variables.fullChatInput.
    # No ``sends``: that address is not only the message, so only those two
    # fields are masked, wherever they are; the rest goes byte for byte.
    Site("Poe", ("poe.com",), person_text=("query", "fullChatInput")),
    Site("Meta AI", ("meta.ai",), reports=(
        ("meta.ai", r"^/monitoring\b"),        # rejected 401 once masked
        ("meta.ai", r"^/api/analytics$"),
    ),
        # Recorded live 2026-12-05 (issue 20, signed in, one typed message):
        # the message goes over a WebSocket to gateway.meta.ai/ws/clippy as a
        # BINARY frame (a short header, JSON, its "payload" base64 of the packed
        # format with the text inside). The curl command cannot read that frame
        # today and sends it as it is (receipt note websocket-binary-not-masked):
        # issue 22. Omna for Chrome masks the box before it is sent.
        # "sensitive_string_value" is where /api/graphql carried the message
        # before (issue 19): still masked there, the rest byte for byte.
        person_text=("sensitive_string_value",),
        sends=(("gateway.meta.ai", r"^/ws/clippy"),)),
    # Meta's personal AI agent, launched 2026-09-08 — handles real tasks:
    # email, bookings, purchases, forms
    Site("Muse", ("muse.ai",), reports=(
        # #25 (2026-11-21): an idle tab sends these every minute. Masked, 3,776
        # values were changed with nothing typed and 18 were rejected (400).
        # /api/falco = Meta's event log {sessionId, user, machineId, events[{event,
        # timeInMs, payload, rate}]}; payload keys seen live: event names, uri,
        # action target/type, timings, locale — no message field. Not yet seen
        # signed in while typing (gate-browser.mjs muse check covers the idle tab).
        ("muse.ai", r"^/api/falco$"),
        ("muse.ai", r"^/_vercel/speed-insights/"),
        ("muse.ai", r"^/api/marketing/x-marketing/pixel/"),
    ),
        # Recorded live 2026-12-05 (issue 20, signed in, one typed message):
        # the message never goes to muse.ai. The page encrypts it itself and
        # sends it over a WebSocket to hatch.metaaivm.com/v1/noise (random-
        # looking base64 frames; the made-up word is in none of them). The
        # curl command cannot read it — only Omna for Chrome, which masks the
        # box before the page encrypts. So nothing on muse.ai is the person's
        # message: it goes byte for byte (uploads still masked).
        person_text=()),
    # Recorded live 2026-12-25 (real Chrome, signed out, one typed message; until
    # then the message went out as typed, with no record). DeepAI posts it
    # as a form to /hacking_is_a_serious_crime (field "chatHistory"): the send,
    # counted once. Its copies are masked as the person's fields wherever they
    # are and count nothing: the saved chat at /save_chat_session ("messages")
    # and the one posted to /gravity-display-proxy (JSON, messages[].content).
    Site("DeepAI", ("deepai.org",), person_text=("chatHistory", *DEFAULT_PERSON_TEXT),
         sends=(("api.deepai.org", r"^/hacking_is_a_serious_crime$"),)),
    # Recorded the same day: POST /api/search (JSON), the message in "inputTranscript".
    Site("Andi", ("andisearch.com",), person_text=("inputTranscript", *DEFAULT_PERSON_TEXT),
         sends=(("andisearch.com", r"^/api/search$"),)),
)

# Every other listed AI site: one host each, nothing site-specific known yet.
# The name is what the report and the Receipts page call it (open item 90).
OTHER_SITES: dict[str, str] = {
    "chat.qwen.ai": "Qwen",
    "character.ai": "Character.AI",
    "pi.ai": "Pi",
    # general-purpose chatbots
    "duck.ai": "Duck.ai",
    "huggingface.co": "Hugging Face",
    "you.com": "You.com",
    "assistant.kagi.com": "Kagi Assistant",
    "lmarena.ai": "LMArena",
    "kimi.com": "Kimi",
    "t3.chat": "T3 Chat",
    "z.ai": "Z.ai",
    # Chinese / regional AI chatbots
    "chatglm.cn": "ChatGLM",
    "yiyan.baidu.com": "Baidu ERNIE Bot",
    "xinghuo.xfyun.cn": "iFlytek Spark",
    "doubao.com": "Doubao",
    "hunyuan.tencent.com": "Tencent Hunyuan",
    "minimax.io": "MiniMax",
    # AI coding / agent web platforms (browser chat, not IDE extensions)
    "v0.app": "v0",
    "bolt.new": "Bolt",
    "lovable.dev": "Lovable",
    "replit.com": "Replit",
    "warp.dev": "Warp",
    "devin.ai": "Devin",
    "manus.im": "Manus",
    # AI writing / productivity assistants
    "jasper.ai": "Jasper",
    "copy.ai": "Copy.ai",
    "writesonic.com": "Writesonic",
    "rytr.me": "Rytr",
    "wordtune.com": "Wordtune",
    "quillbot.com": "QuillBot",
    "jenni.ai": "Jenni",
    "fireflies.ai": "Fireflies",
    # AI companion / character chat
    "replika.com": "Replika",
    "chai-research.com": "Chai",
    "polybuzz.ai": "PolyBuzz",
    "janitorai.com": "JanitorAI",
    # enterprise AI assistant
    "glean.com": "Glean",
    # education AI tutor
    "khanmigo.khanacademy.org": "Khanmigo",
    # legal / medical AI (high sensitivity)
    "harvey.ai": "Harvey",
    "nabla.com": "Nabla",
    # research AI
    "app.reka.ai": "Reka",
    "elicit.org": "Elicit",
    # creative tools with a real chat/prompt interface
    "midjourney.com": "Midjourney",
    "ideogram.ai": "Ideogram",
    "leonardo.ai": "Leonardo",
    "elevenlabs.io": "ElevenLabs",
    "heygen.com": "HeyGen",
    # computation
    "wolframalpha.com": "WolframAlpha",
}
OTHER_HOSTS: tuple[str, ...] = tuple(OTHER_SITES)


# The sites Omna for Chrome runs on (its manifest.json content scripts —
# tests/test_one_masker.py compares the two). Decision 18: only on these does
# the curl command step aside for a browser that has the extension.
EXTENSION_SITES: frozenset[str] = frozenset(_shared.EXTENSION_SITES)  # shared.json (issue 21)


def all_hosts() -> list[str]:
    """The built-in host list (policy.DEFAULT_HOSTS)."""
    return [h for s in SITES for h in s.hosts] + list(OTHER_HOSTS)


def _bare(host: str) -> str:
    return (host or "").lower().rsplit(":", 1)[0]


def on(host: str, entry: str) -> bool:
    """``host`` is ``entry`` or one of its subdomains."""
    h = _bare(host)
    return h == entry or h.endswith("." + entry)


def _site(host: str) -> Site | None:
    return next((s for s in SITES if any(on(host, h) for h in s.hosts)), None)


def listed(host: str) -> bool:
    return _site(host) is not None or any(on(host, h) for h in OTHER_HOSTS)


def site_of(host: str) -> str:
    """The site a host belongs to, as a stable name: real values sent to one
    site are only ever put back in replies from that same site (#179b).

    A host on no list (one the person added with ``omna hosts add``) is its
    own site: the entry it falls under, else the host itself."""
    s = _site(host)
    if s is not None:
        return s.name
    h = _bare(host)
    return next((e for e in OTHER_HOSTS if on(h, e)), h)


# Keys that are the site's own LABELS even inside the person's field: a file's
# name, its id, its type, the picture pointer ChatGPT packs next to the typed
# words (decision 1: "never the site's own labels packed around them").
LABEL_KEYS: frozenset[str] = frozenset({
    "name", "file_name", "filename", "fileName", "mime_type", "mimeType", "content_type", "contentType",
    "asset_pointer", "type", "model", "role", "url", "file_type", "fileType", "source", "status",
})


def person_text(site_name: str | None) -> frozenset[str] | None:
    """The person's-text fields of a site's own request bodies: the recorded
    table (``Site.person_text``), or ``DEFAULT_PERSON_TEXT`` for a listed
    website that was never recorded. None for a developer API (the whole
    request is the agent's data) and for no site."""
    if not site_name:
        return None
    s = next((x for x in SITES if x.name == site_name), None)
    if s is None:
        return DEFAULT_PERSON_TEXT if any(on(site_name, h) for h in OTHER_HOSTS) else None
    if s.api:
        return None
    return frozenset(s.person_text) if s.person_text is not None else None


def website(host: str) -> bool:
    """A listed chat website (not a developer API, not an agent path)."""
    s = _site(host)
    if s is not None:
        return not s.api
    return any(on(host, h) for h in OTHER_HOSTS)


def fields_only(host: str) -> bool:
    """A recorded site whose person's fields are masked wherever they are
    (no single chat-send address: Poe's GraphQL, Grok, Copilot's title, Muse)."""
    s = _site(host)
    return s is not None and not s.api and s.person_text is not None


def recorded(site_name: str | None) -> bool:
    """Has this site's message address or person's fields been recorded live
    (``Site.sends`` / ``Site.person_text``)? Then only those are masked."""
    s = next((x for x in SITES if x.name == site_name), None)
    return s is not None and (bool(s.sends) or s.person_text is not None)


def chrome_only(host: str) -> bool:
    """A host of a site only Omna for Chrome can mask (``Site.chrome_only``)."""
    s = _site(host)
    return s is not None and s.chrome_only


def as_is(site_name: str | None) -> frozenset[str]:
    """The security-check fields of a site's own bodies (``Site.as_is``)."""
    s = next((x for x in SITES if x.name == site_name), None)
    return frozenset(s.as_is) if s is not None else frozenset()


def ws_chunks(site_name: str | None):
    """Where a site's WebSocket replies carry the answer in pieces (``Site.ws_chunks``), or None."""
    s = next((x for x in SITES if x.name == site_name), None)
    return s.ws_chunks if s is not None else None


def sends(host: str, path: str) -> bool:
    """Is this the address where a site sends the person's chat message (``Site.sends``)?"""
    p = (path or "").split("?", 1)[0]
    return any(on(host, h) and re.search(rx, p) for s in SITES for h, rx in s.sends)


def form_field(host: str, path: str) -> str | None:
    """The web-form field that holds the typed message at this address (``Site.form_sends``), or None."""
    p = (path or "").split("?", 1)[0]
    return next((f for s in SITES for h, rx, f in s.form_sends if on(host, h) and re.search(rx, p)), None)


def packed(host: str, path: str) -> bool:
    """Is this an address where the site's app sends the packed binary format?"""
    s = _site(host)
    return s is not None and any(re.search(rx, (path or "").split("?", 1)[0]) for rx in s.packed)


def channel(host: str, path: str) -> bool:
    """Is this an address where the site talks through Google's channel format?"""
    p = (path or "").split("?", 1)[0]
    return any(on(host, h) and re.search(rx, p) for s in SITES for h, rx in s.channel)


def batch(host: str, path: str) -> bool:
    """Is this an address where the site sends a Google "batchexecute" form?"""
    p = (path or "").split("?", 1)[0]
    return any(on(host, h) and re.search(rx, p) for s in SITES for h, rx in s.batch)


def compiled(attr: str) -> list[tuple]:
    """``typing`` / ``security`` / ``reports`` of every site, patterns compiled."""
    return [(rule[0], re.compile(rule[1]), *rule[2:]) for s in SITES for rule in getattr(s, attr)]


# Agent traffic that reaches a chat website's host: Codex signed in with a
# ChatGPT account talks to chatgpt.com under this path (finding 2).
_AGENT_PATHS = (("chatgpt.com", "/backend-api/codex/"),)


def is_agent_api(host: str, path: str = "") -> bool:
    """Does this request carry an agent's conversation — replies with tool
    calls the agent will run (finding 2)?"""
    h = (host or "").lower().rsplit(":", 1)[0]
    for site in SITES:
        if site.api and any(h == x or h.endswith("." + x) for x in site.hosts):
            return True
    return any(h == x or h.endswith("." + x) for x, p in _AGENT_PATHS if (path or "").startswith(p))
