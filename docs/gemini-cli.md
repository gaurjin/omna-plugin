# Set up Gemini CLI with Omna

> **Status: setup only, masking is not confirmed.** Omna does not yet mask Gemini CLI end to end. This page shows how to point Gemini CLI at Omna so you are ready when upstream support lands, and it lists what does not work today. Do not rely on it to keep secrets out of Gemini prompts yet. When support lands, this page gets a one-line update.

This page uses invented values only (`AIza-FAKE-KEY-0000`, `alex@example.com`). Use your own key in your own shell, and never commit it.

## What Gemini CLI supports

Gemini CLI can send its API calls to a different address. Set `GOOGLE_GEMINI_BASE_URL` and it uses that address instead of Google's. This only applies when you sign in with a Gemini API key (`GEMINI_API_KEY`). If you sign in with "Login with Google" (OAuth), the variable is ignored and nothing goes through the address you set.

Gemini CLI adds the standard Gemini API paths (such as `/v1beta/models/...`) to the base URL. Give it the root address only, with no path.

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

- **Omna's local address does not route Gemini requests yet.** On port 7788 Omna chooses between the Anthropic and OpenAI upstreams only. A Gemini request sent there is not forwarded to Google and is not masked as a Gemini request. Expect an error or an empty reply, not a masked one.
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

A line for the Gemini request means it reached Omna. No line means it did not. Omna's masking of the prompt cannot be assumed from a line alone until Gemini routing lands.

Related pages: [Not masked](troubleshooting-not-masked.md), [Custom AI hosts](custom-ai-hosts.md), [Uninstall](uninstall.md).
