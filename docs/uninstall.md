# Uninstall Omna cleanly

Follow these steps in order. They match the commands and file locations in the README.

1. **Stop the proxy and check it is stopped.**

   ```sh
   omna stop
   omna status
   ```

   `omna status` should say the proxy is not running.

2. **Remove Omna from your AI tools and editor.** Run this before you remove the program, so Omna can undo its own changes:

   ```sh
   omna uninstall
   ```

   This un-wires Claude Code, aider, Codex CLI, VS Code and Continue (each only if Omna had wired it). It removes only the keys Omna added and keeps the backups `omna init` made. On a Mac it also removes the system proxy and the local certificate. If you added Omna by hand to Cursor or Cline, clear the base URL you pasted into the tool's settings (`http://127.0.0.1:7788` or `http://127.0.0.1:7788/v1`). Remove the Omna Chrome extension from `chrome://extensions` if you installed it.

3. **Remove the Omna config and rules files.** `omna uninstall` deletes the `~/.omna` folder (settings, the record file, the smart masking models) and the key of the hidden-values list. It does not touch reports you saved yourself (PDF, CSV or JSON): delete those too if you do not want them. One Keychain item stays on purpose: the record chain's key and last link, so a reinstall continues the same chain. Check what is left:

   ```sh
   ls ~/.omna
   ```

   Typical contents were `ruleset.json` (your allowlist and custom patterns), the receipts log, `dashboard.token` and `install_id`. The folder should now be gone.

4. **Remove the program itself.**

   ```sh
   uv tool uninstall omna-plugin      # if you installed with uv
   brew uninstall omna                # if you installed with Homebrew (after omna uninstall)
   ```

   Run `omna uninstall` before `brew uninstall`. Homebrew cannot undo Omna's Mac proxy setting, certificate and Claude Code settings, and `omna uninstall` can.

5. **Check nothing is still running on port 7788.**

   ```sh
   lsof -i :7788
   ```

   No output means the port is free. If a line is listed, note its PID and stop it with `kill <PID>`. An example of what you would see (all values are made up):

   ```text
   COMMAND   PID  USER   FD   TYPE  NODE NAME
   python3  4242  alex   7u   IPv4   TCP 127.0.0.1:7788 (LISTEN)
   ```
