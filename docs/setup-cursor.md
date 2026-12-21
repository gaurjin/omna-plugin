# Set up Omna with Cursor

This guide connects Cursor to Omna's local proxy so secrets and personal information are masked before prompts reach the AI provider.

## 1. Install and start Omna

1. Open your terminal.
2. Install Omna using the one-line installer:

```sh
curl -fsSL https://omna.dev/cli/install.sh | bash
```

3. Start the proxy in the background:

```sh
omna start -d
```

4. Check that Omna is running:

```sh
omna status
```

5. By default, Omna listens locally at `http://127.0.0.1:7788`.

## 2. Configure Cursor

1. Open Cursor.
2. Open Settings using `⌘,` on macOS.
3. Navigate to **Models**.
4. Find **Override OpenAI Base URL**.
5. Paste the following URL into that setting:

```text
http://127.0.0.1:7788/v1
```

6. Save or apply the setting.
7. If you use your own API key (BYOK), keep your actual key private. Never add a real API key to this guide or commit it.

Note: Cursor has a separate base URL setting for Claude. The OpenAI Base URL setting applies to other models using the OpenAI-compatible API.

## 3. Verify that masking works

1. Open a new Cursor chat.
2. Send a test prompt containing only a fake secret:

```text
Please check this test key: AKIAIOSFODNN7EXAMPLE
```

3. Check the local Omna receipt or log:

```sh
omna log
```

4. Verify that the AI provider receives a masked placeholder, such as:

```text
[SECRET_AWS_KEY_1]
```

The original test value should not reach the provider.

Never use a real API key, password, email address, or personal information for this test.

## 4. Troubleshooting

1. Check whether Omna is running:

```sh
omna status
```

2. If it is not running, restart the proxy:

```sh
omna start -d
```

3. Confirm that Cursor's **Override OpenAI Base URL** setting contains:

```text
http://127.0.0.1:7788/v1
```

4. Make sure you are configuring the correct provider setting and that your selected model supports the configured provider.

5. If Cursor cannot connect, check that Omna is running before trying again.