# Add or remove a custom AI hostname

Omna's system proxy (browsers and desktop apps that use the system proxy) only looks at a named list of AI hostnames. Everything else goes straight to the internet, untouched. If you use an AI site that is not on the list, for example your company's own chat page, add its hostname with `omna hosts add`. If you want Omna to leave one site alone, remove it with `omna hosts remove`.

This page uses the invented hostname `llm.example.com`. Replace it with the real hostname you want.

## 1. See the current list

```sh
omna hosts
```

This prints one hostname per line, for example:

```text
api.anthropic.com
api.openai.com
...
```

## 2. Add a hostname

Type the hostname only. Leave out `https://`, any path and any port.

```sh
omna hosts add llm.example.com
```

```text
  ✓ Omna now checks llm.example.com
      Saved. Omna restarted, so this applies now.
```

What this does:

- The hostname is saved in `~/.omna/policy.json` (or `$OMNA_HOME/policy.json`), in lower case, once.
- It also covers every subdomain: `chat.llm.example.com` counts too. A look-alike such as `notllm.example.com` does not.
- The system proxy's PAC file now sends that site to Omna, and Omna decrypts its HTTPS traffic on port 443 so it can mask what you type. Traffic to another port on the same host (for example `llm.example.com:8443`) is not decrypted.
- Omna restarts the proxy so the change takes effect. If you started the proxy yourself in a terminal (`omna start` without `-d`), it cannot do that from the outside and says so: stop it and start it again.

Check it:

```sh
omna hosts | grep llm.example.com
```

```text
llm.example.com
```

If you paste a full address such as `https://llm.example.com/chat`, it is saved exactly as typed and matches nothing. Remove it with the same text and add the bare hostname instead.

## 3. Remove a hostname

```sh
omna hosts remove llm.example.com
```

```text
  ○ Omna no longer checks llm.example.com
      Messages to it go out as they are.
      Saved. Omna restarted, so this applies now.
```

After the restart the site goes straight to the internet again and nothing on it is masked.

Things to know:

- **Removing a built-in site** (for example `chatgpt.com`) is remembered. It stays off the list after you update Omna, even though newer versions still ship it as built in. Run `omna hosts add chatgpt.com` to bring it back.
- **Removing a subdomain does not help if its parent is on the list.** With `llm.example.com` listed, `omna hosts remove chat.llm.example.com` changes nothing, because the parent entry still covers it. Remove the parent instead.
- **Removing a hostname that is not on the list** still prints `Omna no longer checks ...`. Run `omna hosts` to check what is actually listed.
- `omna hosts add` and `omna hosts remove` without a hostname ask `Which address?` and change nothing.

## Hosts or bypass?

`omna hosts remove` works per site, for every app. To stop masking one desktop app on every site, use `omna bypass app NAME` instead (see the Commands table in the [README](../README.md#commands)).
