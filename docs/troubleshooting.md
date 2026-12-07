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

## Port 7788 is taken by another Omna process

If `omna start` fails because the port is already in use, the holder may be another Omna proxy (for example, a second `omna start` or a leftover background process after a crash).

1. **Check whether Omna is already running.** Run `omna status`. You can also check `~/.omna/omna.pid` for the recorded PID and `~/.omna/proxy.log` for recent startup messages.

2. **Restart cleanly.** Stop the existing proxy and start a fresh one:

   ```sh
   omna stop
   omna start -d
   ```

3. **Remove a stale PID file only if no Omna process is running.** If `omna status` or `lsof -i :7788` (or `ps -p $(cat ~/.omna/omna.pid)`) confirms that no Omna process is alive, delete `~/.omna/omna.pid` and run `omna start -d` again. Never remove `omna.pid` while an Omna process is still running.
