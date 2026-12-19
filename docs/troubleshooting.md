# Troubleshooting

## A stand-in like `[EMAIL_1]` came back in the answer

The AI's answer contains `[EMAIL_1]` or `[PERSON_2]` where you expected an email address or a name. That is Omna's stand-in for a real value, and the reply did not have the real value put back. It is the safe default rather than a bug: **Restore on reply** is off unless you turn it on.

Turn it on in the menu bar (**Settings…** → **Restore on reply**) and send again, or read the value in `omna mappings`. The four cases where a stand-in stays even with the switch on are in [A stand-in came back in the AI's answer](token-in-reply.md).

## Port 7788 is already in use

Omna listens on `127.0.0.1:7788` by default. If something else already holds that port, `omna start` cannot bind to it.

1. **Confirm the port is the problem.** Run `omna status`. If it says the proxy is not running, run `omna start -d` and read the error. A message that the address or port is already in use means another program has 7788.

   If `omna start -d` says `omna: already running`, Omna is already on and nothing needs fixing. To restart it, run `omna stop`, then `omna start -d`.

2. **Find what is using the port.**

   ```sh
   lsof -i :7788
   ```

   Example output (all values are made up):

   ```text
   COMMAND   PID  USER   FD   TYPE  NODE NAME
   python3  4242  alex   7u   IPv4   TCP 127.0.0.1:7788 (LISTEN)
   ```

   On Linux, `ss -ltnp | grep 7788` shows the same thing.

3. **Free the port, or use another one.**
   - If the program is an old Omna proxy, run `omna stop`. If you do not need the other program, stop it with `kill <PID>` using the PID from step 2.
   - To keep the other program running, start Omna on a different port: `omna start -d --port 7799`. Then point your tool at that port, for example `export ANTHROPIC_BASE_URL=http://127.0.0.1:7799` or `export OPENAI_BASE_URL=http://127.0.0.1:7799/v1`. Tools that `omna init` set up still use 7788, so for those, freeing 7788 is the simpler fix.

4. **Check Omna is running.**

   ```sh
   omna status
   ```

   It should report the proxy as running on the port you chose.

## A request was refused (`400 omna_refused`)

The tool shows an error whose type is `omna_refused`. That is not a bug and nothing leaked: Omna
could not read the request, could still see a secret in it, and refused rather than send it. The
receipt for it is in `omna log`, with `note: secret-not-hidden`. A worked example of the request,
the answer and the receipt is in [What a refused request looks like](refused-request.md).
