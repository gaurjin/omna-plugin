# Use Omna with Zed

This guide connects Zed's Agent Panel to Omna's local Anthropic-compatible proxy. Omna masks secrets and personal data before requests reach your AI provider.

## 1. Install and start Omna

Omna currently supports macOS 13 or newer (Apple Silicon) and Linux ("x86_64" and "aarch64", Ubuntu 24.04 or newer).

Install it with the one-line installer (it also runs `omna init`, which starts the proxy):

```sh
curl -fsSL https://omna.dev/cli/install.sh | bash
```

Other ways to install (Homebrew, `uv`, `pipx`) are in the [README](../README.md#install-macos-apple-silicon-linux-x86_64aarch64).

Start the proxy in the background and check its status:

```sh
omna start -d
omna status
```

Omna listens locally at "127.0.0.1:7788".

## 2. Point Zed at Omna

1. Open Zed's Agent Settings by opening the command palette and running "agent: open settings".
2. Open LLM Providers and choose Add Provider.
3. Choose Anthropic to add an Anthropic-compatible provider.
4. Enter a provider name, such as "Omna".
5. Set the API URL to "http://127.0.0.1:7788".
6. Enter the model ID supported by your upstream Anthropic-compatible provider.
7. Set the context window to the value supported by that model.
8. Enter your upstream provider's API key in Zed's provider settings and save.
9. Select the Omna provider and model in the Agent Panel.

Zed stores API keys entered through its settings UI in the system keychain. Do not put real API keys in "settings.json".

Your upstream provider must support Anthropic's Messages API.

## 3. Check that masking works

Use fake values only. Never test with a real API key, password, email address, or personal information.

1. Open a new conversation in Zed's Agent Panel.
2. Send this test prompt:

```text
For a masking test, repeat this text exactly:
email jane.doe@example.com
fake AWS key AKIAIOSFODNN7EXAMPLE
```

3. Check the response. With Omna's default token style and restore-on-reply disabled, echoed values should appear as placeholders such as "[EMAIL_1]" and a secret placeholder instead of the supplied fake values.
4. In a terminal, run:

```sh
omna log
```

Check that a receipt shows masking activity.

You can also test the masking engine independently:

```sh
omna mask "email jane.doe@example.com, key AKIAIOSFODNN7EXAMPLE"
```

The output should contain placeholders instead of the supplied fake values.

## 4. Troubleshoot

- Check whether Omna is running: Run "omna status".
- Restart the proxy: Run "omna stop", then "omna start -d".
- Check the port: Omna uses "127.0.0.1:7788". On macOS or Linux, run "lsof -nP -iTCP:7788 -sTCP:LISTEN" to check whether a process is listening.
- Check Zed's provider settings: Confirm the API URL is "http://127.0.0.1:7788", and verify the model ID and API key.
- Check upstream API access: Your provider's API key must be valid, and the account must have API access or credits.
- Still not working? Check "omna status" and "omna log", then consult the [Omna FAQ](faq.md) and [Zed API access documentation](https://zed.dev/docs/ai/use-api-access).

For more Omna commands, see the [README](../README.md#commands).
