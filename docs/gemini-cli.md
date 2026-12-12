# Set up Gemini CLI with Omna

> **Status: not working end to end yet. Do not use a real Gemini key with this setup.** Omna's local address does not route Gemini requests today (see [Current limitations](#current-limitations)). This page shows the intended setup so you are ready when Gemini support lands, and it lists what does not work. When support lands, this page gets a one-line update.

This page uses invented values only (`AIza-FAKE-KEY-0000`, `alex@example.com`). Use your own key in your own shell, and never commit it.

## What Gemini CLI supports

Gemini CLI can send its API calls to a different address. Set `GOOGLE_GEMINI_BASE_URL` and it uses that address instead of Google's. This only applies when you sign in with a Gemini API key (`GEMINI_API_KEY`). If you sign in with "Login with Google" (OAuth), the variable is ignored and nothing goes through the address you set.

Gemini CLI adds the standard Gemini API paths (such as `/v1beta/models/...`) to the base URL, so give it the root address only, with no path.

This comes from the setup guides of third-party gateways (LiteLLM, Cloudflare AI Gateway, Kong and others). Google's own Gemini CLI documentation may describe it differently, so check it for your version.

## 1. Start Omna

```sh
omna start -d
omna status
```

Omna listens on `127.0.0.1:7788` by default. If something else already uses that port, see [troubleshooting](troubleshooting.md).

## 2. Point Gemini CLI at Omna

macOS, Linux and WSL:

```sh
export GEMINI_API_KEY=AIza-FAKE-KEY-0000      # your own key goes here
export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:7788
gemini
```

Windows (PowerShell):

```powershell
$env:GEMINI_API_KEY = "AIza-FAKE-KEY-0000"    # your own key goes here
$env:GOOGLE_GEMINI_BASE_URL = "http://127.0.0.1:7788"
gemini
```

To undo it, unset both variables (`unset GOOGLE_GEMINI_BASE_URL` in a shell, `Remove-Item Env:GOOGLE_GEMINI_BASE_URL` in PowerShell).

## Current limitations

- **Omna's local address does not route Gemini requests yet.** On port 7788 Omna chooses between the Anthropic and OpenAI upstreams only (`pick_upstream` in `proxy.py`), and anything that is not recognised as Anthropic goes to the OpenAI upstream. Omna forwards request headers as they are. From reading the code, a Gemini request sent to port 7788 would therefore be forwarded to `api.openai.com` with your Gemini key in its headers. This has not been run, but treat it as a reason to keep real keys out of this setup until Gemini routing lands. If you test it, use a throwaway key.
- **`omna init` does not set Gemini CLI up.** Unlike Claude Code, aider, Codex CLI and Continue, there is no `omna disable` switch for it, because nothing is wired.
- **Login with Google is not covered.** The base URL variable is ignored in that mode.
- **Sandbox mode.** Gemini CLI's sandbox does not pass `GOOGLE_GEMINI_BASE_URL` into the container (a known Gemini CLI issue). Start it with `gemini --sandbox=false` if you test this.
- **Windows.** Omna has no Windows engine wheel yet, so run Omna inside WSL (see the [README limits](../README.md)). Gemini CLI can run in the same WSL shell. WSL 2 shares `127.0.0.1` with Windows in the default setup, but a Gemini CLI running in Windows PowerShell reaching an Omna running in WSL has not been tested here.
- **Related:** the Antigravity CLI (`agy`) goes through Omna only when started with `HTTPS_PROXY=http://127.0.0.1:7789`. Whether Gemini CLI can use the same route has not been checked.

## How to check

After you send one prompt, run:

```sh
omna log
```

A line for the request means it reached Omna. It does not mean the prompt was masked or that the request went to Google. Until Gemini routing lands, do not treat a line in the log as proof of masking.

Related pages: [Not masked](troubleshooting-not-masked.md), [Custom AI hosts](custom-ai-hosts.md), [Uninstall](uninstall.md).
