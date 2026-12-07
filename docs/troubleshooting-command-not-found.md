# Troubleshooting: `omna: command not found`

If the terminal says `omna: command not found` right after you install Omna, work through these steps in order.

1. **Check the install finished without an error.** Scroll up in the terminal and look for an error line. If you installed with `uv`, run the install again and read the end of the output:

   ```sh
   uv tool install --python 3.12 omna-plugin
   ```

   For Homebrew, run `brew install --cask omna` again and check that it ends without an error.

2. **Open a new terminal window and try again.** A terminal that was open during the install may not see the new command yet.

   ```sh
   omna status
   ```

3. **Check the folder that holds `omna` is on your PATH.**
   - `uv` (and `pipx`) installs put the command in `~/.local/bin`.
   - Homebrew installs put it in the Homebrew bin folder: `/opt/homebrew/bin` on an Apple silicon Mac, `/usr/local/bin` on an Intel Mac. Run `brew --prefix` to see yours; the folder is `<prefix>/bin`.

   Print your PATH, one folder per line:

   ```sh
   echo "$PATH" | tr ':' '\n'
   ```

   If the folder is missing, add it. For `uv`, `uv tool update-shell` does this for you. To do it by hand with zsh (the default on a Mac), add this line to `~/.zshrc`, then open a new terminal:

   ```sh
   export PATH="$HOME/.local/bin:$PATH"
   ```

   For bash, add the same line to `~/.bashrc` instead. For Homebrew, use the bin folder from above in place of `$HOME/.local/bin`.

4. **Check it worked.**

   ```sh
   which omna
   omna status
   ```

   `which omna` should print a path such as `/Users/alex/.local/bin/omna` (a made-up example).
