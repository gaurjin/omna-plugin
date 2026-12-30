# Troubleshooting: my tool's requests are not being masked

Omna is running, but a tool's requests are not being masked at all. Usually the tool was never pointed at the proxy. Check in this order.

1. **Check the tool is pointed at the proxy.**
   - **Claude Code, aider, Codex CLI, VS Code and Continue:** run `omna init` again, or turn on one tool with `omna enable <tool>` (for example `omna enable aider`).
   - **Cline and Windsurf:** open the tool's settings and check the base URL still points at `http://127.0.0.1:7788/v1`.
   - **A custom SDK app:** check the environment variables still point at the proxy:

     ```sh
     echo "$ANTHROPIC_BASE_URL"   # should print http://127.0.0.1:7788
     echo "$OPENAI_BASE_URL"      # should print http://127.0.0.1:7788/v1
     ```

2. **Confirm the proxy is running.**

   ```sh
   omna status
   ```

   If it says "Omna is OFF", start it with `omna start -d` and run `omna status` again.

3. **Send one test request and check it shows up in the log.** Send a short message from the tool, using a made-up value such as `test@example.com`, never a real secret. Then run:

   ```sh
   omna log
   ```

   A new entry for your request means traffic is going through Omna. No new entry means the tool is still not pointed at the proxy: go back to step 1.

## Claude Code masks requests, but aider does not

Check these in order. For aider setup, run `omna enable aider` (or `omna init`); see aider's [configuration](https://aider.chat/docs/config/aider_conf.html) and [`.env` file](https://aider.chat/docs/config/dotenv.html) docs.

1. **Check aider's model/base URL.** For OpenAI-compatible models, inspect the URL in `~/.aider.conf.yml`:

   ```sh
   grep '^openai-api-base:' ~/.aider.conf.yml
   ```

   It should point to Omna's proxy, not the provider. Example only: `openai-api-base: "http://127.0.0.1:7788/v1"`. For Anthropic models, run:

   ```sh
   grep -A1 'added by omna' ~/.env
   ```

   It should print a URL pointing to Omna's proxy, for example `ANTHROPIC_BASE_URL=http://127.0.0.1:7788`. Do you have your own address for Claude (a company gateway) in that file? Then Omna's line ends in `/aider`: Omna hides private details first and sends on to your address. Your own line stays above it. If you changed or added your address later, run `omna enable aider` again.

2. **Check the request is not going straight to the provider.** Send a harmless test prompt in aider, then run `omna log`. A new entry for that aider request means it went through Omna; no new entry means aider is bypassing the proxy. API keys are credentials, not proxy addresses. Example-only config values are `openai-api-base: "http://127.0.0.1:7788/v1"` and `openai-api-key: sk-fake-example-key`—do not use these fake values for a real request or share your actual key.

3. **Check that the proxy is running.**

   ```sh
   omna status
   ```

   A good result starts with "Omna is on." If it says "Omna is OFF", run `omna start -d` and check `omna status` again.

## Claude Code started with `--setting-sources`

`omna status` says "Not protected: 1 Claude Code session". That session was started with
`--setting-sources` and a list that leaves out `user` (for example `claude --setting-sources project`).
Claude Code then never reads `~/.claude/settings.json`, where `omna init` puts the lines that send it
through Omna, so what that session sends goes to the AI as it is. An app built on the Claude Agent SDK
can start Claude Code the same way, with an empty list.

Omna cannot change this for a session that is already open. Restart the session one of these ways, then
run `omna status` again; the line goes away once no such session is open.

- **Put Omna's address in front:** `ANTHROPIC_BASE_URL=http://127.0.0.1:7788 claude --setting-sources project`.
  For an SDK app, set the same variable in the app's environment.
- **Add `user` to the list:** `claude --setting-sources user,project`.
- **Wire the project folder:** run `omna init --project` in that folder. It writes the same lines to
  `./.claude/settings.json`, which `--setting-sources project` does read. That file is usually shared
  with everyone who works on the project, so use this only where they all run Omna.

To check, send a made-up value such as `test@example.com` and look for a new entry in `omna log`.

## Requests are masked, but one value came through

If the requests themselves are being masked and one particular value came back as it is, the request is not the problem, the value is. Ask Omna what it decided:

```sh
omna mask --explain "mail a@example.com, card 4111 1111 1111 1111"
```

The masked text prints as usual, and one line per catch follows on the error stream: what it is, whether fast or smart masking found it, and `its check digits are right` when a checksum proved it. When nothing was caught, or a value you expected to be hidden was left alone, it says why: an entry of yours in the Never hide list (`omna allow`) matches it, a category is switched off (`omna categories`), the entry was refused by the masking engine because it would hide everything, or nothing in the text looks like a secret or a personal detail. Values inside a file or a picture are a different case: those are named on the Sent as-is line of `omna report`.
