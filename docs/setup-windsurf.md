# Set up Omna with Windsurf

This guide connects Windsurf to Omna's local proxy so prompts are masked before they reach the AI provider.

## 1. Install and start Omna

Install Omna with the one-line installer (it also runs `omna init`, which starts the proxy):

```sh
curl -fsSL https://omna.dev/cli/install.sh | bash
```

Other ways to install (Homebrew, `uv`, `pipx`) are in the [README](../README.md#install-macos-apple-silicon-linux-x86_64aarch64).

Start the proxy in the background:

```sh
omna start -d
```

Check that it is running:

```sh
omna status
```

By default, Omna listens locally at "http://127.0.0.1:7788".

## 2. Configure Windsurf

1. Open Windsurf.

2. Open the Cascade model picker or Windsurf's model settings.

3. Look for an option such as Add custom model, Custom Provider, or OpenAI Compatible.

4. If your Windsurf version provides a custom OpenAI-compatible provider, configure its base URL as:
   
   ```text
   http://localhost:7788/v1
   ```

5. Enter the API key required by your existing AI provider configuration. Keep your actual key private; do not put it in this guide or commit it.

6. Select a model supported by your provider and save the configuration.

7. Start a new Cascade conversation and send a simple test prompt.

Note: Windsurf's available custom-provider options can vary by version and plan. If your version does not expose a configurable custom base URL, its built-in Cascade cannot be pointed directly at Omna through this method. Do not enter the proxy URL into an unrelated API-key field.

## 3. Verify that masking works

Use only a fake test secret:

```text
Please check this test key: AKIAIOSFODNN7EXAMPLE
```

Check the request received by the AI provider or the local Omna receipt/log. The provider should see a masked placeholder such as:

```text
[SECRET_AWS_KEY_1]
```

It must not receive the original test value.

You can also inspect the local receipt log:

```sh
omna log
```

Never use a real API key, password, email address, or personal information for this test.

## 4. Troubleshooting

- Check whether Omna is running:
  
  ```sh
  omna status
  ```

- Restart the proxy:
  
  ```sh
  omna stop
  omna start -d
  ```

- Check whether port 7788 is already in use:
  
  ```sh
  lsof -i :7788
  ```
  
  On Linux, you can use:
  
  ```sh
  ss -ltnp | grep 7788
  ```

- Check the configured base URL: Use "http://localhost:7788/v1" for an OpenAI-compatible provider. Do not append "/chat/completions" unless the provider specifically asks for a full endpoint.

- Still not working? Confirm that your Windsurf version supports custom base URLs, that the selected model is supported by your provider, and that Omna is running before retrying.
