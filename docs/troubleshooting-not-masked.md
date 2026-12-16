# Troubleshooting: my tool's requests are not being masked

Omna is running, but a tool's requests are not being masked at all. Usually the tool was never pointed at the proxy. Check in this order.

1. **Check the tool is pointed at the proxy.**
   - **Claude Code, aider, Codex CLI, VS Code and Continue:** run `omna init` again, or turn on one tool with `omna enable <tool>` (for example `omna enable aider`).
   - **Cursor, Cline and Windsurf:** open the tool's settings and check the base URL still points at `http://127.0.0.1:7788/v1`.
   - **A custom SDK app:** check the environment variables still point at the proxy:

     ```sh
     echo "$ANTHROPIC_BASE_URL"   # should print http://127.0.0.1:7788
     echo "$OPENAI_BASE_URL"      # should print http://127.0.0.1:7788/v1
     ```

2. **Confirm the proxy is running.**

   ```sh
   omna status
   ```

   If it says the proxy is not running, start it with `omna start -d` and run `omna status` again.

3. **Send one test request and check it shows up in the log.** Send a short message from the tool, using a made-up value such as `test@example.com`, never a real secret. Then run:

   ```sh
   omna log
   ```

   A new entry for your request means traffic is going through Omna. No new entry means the tool is still not pointed at the proxy: go back to step 1.

## Requests are masked, but one value came through

If the requests themselves are being masked and one particular value came back as it is, the request is not the problem, the value is. Ask Omna what it decided:

```sh
omna mask --explain "mail a@example.com, card 4111 1111 1111 1111"
```

The masked text prints as usual, and one line per catch follows on the error stream: the kind, the layer that found it (`L1` the rules, `L2` secrets, `L3` the on-device model), and `checksum-validated` when a checksum proved it. When nothing was caught, or a value you expected to be hidden was left alone, it says why: an entry of yours in the Never hide list (`omna allow`) matches it, a category is switched off (`omna categories`), the entry was refused by the masking engine because it would hide everything, or nothing in the text looks like a secret or a personal detail. Values inside a file or a picture are a different case: those are named on the Sent as-is line of `omna report`.
