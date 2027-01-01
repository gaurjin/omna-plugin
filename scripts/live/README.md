# Live leak tests (manual — not part of pytest)

Prove what an AI website sends to its servers BEFORE you press Send, and whether
the curl command (system door) masks it. Nothing on the Mac changes: Omna runs in a
sandbox folder and only a test Chrome is pointed at it.

    SB=$(mktemp -d); OMNA_HOME=$SB OMNA_REGISTRY_ENCRYPTION=off .venv/bin/omna start --port 7796 -d   # system door on 127.0.0.1:7789
    C=~/.cache/puppeteer/chrome/mac_arm-149*/chrome-mac-arm64/"Google Chrome for Testing.app"/Contents/MacOS/"Google Chrome for Testing"
    PASTE=1   node scripts/live/leak_test.mjs chatgpt "$C" out.json      # paste, never Send
    DELAY=140 node scripts/live/leak_test.mjs copilot "$C" out.json      # type like a person (suggestions need it)
    node scripts/live/upload_test.mjs grok "$C" file.txt out.json        # attach a file, never Send
    OMNA_HOME=$SB .venv/bin/omna stop

- Uses a signed-in test Chrome profile: `OMNA_LIVE_PROFILE` if set, else `omna-test-work/live-profile` next to this clone, else `~/.omna-live-profile` (made on the first run; sign in there once). Always invisible (hidden Chrome with the normal browser ID, so ChatGPT accepts it) — never an off-screen window: those show up on a second monitor.
- `out.json` lists every request sent before Send and which fake values the BROWSER put in it. Prove Omna masked them by (a) the sandbox `registry.json` holding the fake email/phone (secrets are memory-only, never written), or (b) running the captured body through `adapters.for_host(host).mask(...)`.
- A masked request the site cancels before any reply is receipted with the note `cancelled` (MASTER #158, fixed 2026-10-25); blocked while-typing requests show as `blocked-while-typing`.
- Results 2026-10-24: MASTER #156 (typing) and #157 (uploads).

## Both products on: a window without Omna for Chrome (Omna 1.20, bug 7)

    .venv/bin/python scripts/live/window_without_extension.py

Runs both real doors in a sandbox with a stand-in for perplexity.ai and sends one message the way a window
without the extension would, and one the way a normal window would (Omna for Chrome's signed "sent" record
first). Prints what the site received and the records. No Chrome needed; the real check is still a private
window on the installed build.
