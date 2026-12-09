# Troubleshooting

## Port 7788 is already in use

Omna listens on `127.0.0.1:7788` by default. If something else already holds that port, `omna start` cannot bind to it.

1. **Confirm the port is the problem.** Run `omna status`. If it says the proxy is not running, run `omna start -d` and read the error. A message that the address or port is already in use means another program has 7788.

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

## `omna: command not found` after install

1. **Check the install finished without an error.** Re-run your install command (`uv tool install ...` or `brew install ...`) and confirm there were no errors at the end.

2. **Open a new terminal window and try again.** Your current shell session may not have picked up the updated `PATH` yet.

3. **Check that the `omna` bin folder is on your `PATH`.**
   - For a `uv` install, `omna` lives in `~/.local/bin`.
   - For Homebrew, `omna` lives in the Homebrew bin folder (`/opt/homebrew/bin` on Apple Silicon Macs, `/usr/local/bin` on Intel Macs).

   Check your current `PATH`:

   ```sh
   echo "$PATH"
   ```

   If the folder is missing, add it to your shell profile (for example `~/.zshrc`):

   ```sh
   export PATH="$HOME/.local/bin:$PATH"
   ```

   Then open a new terminal window and run `omna --version`.
