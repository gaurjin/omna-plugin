# Cline setup with Omna

Follow these steps to configure Cline to use Omna as its local proxy. Once configured, Cline sends API requests through Omna, which masks sensitive information before forwarding the requests to your API provider.

The request flow looks like this:

`Cline → Omna local proxy → API provider`

If you haven't installed Omna yet, follow the installation instructions in the [README](../README.md).

## 1. Start Omna

1. Open a terminal.
2. Start Omna:

   ```bash
   omna start -d
   ```

3. Check that Omna is running:

   ```bash
   omna status
   ```

   If Omna is stopped or paused, start it again before continuing.

## 2. Open Cline settings

1. Open Visual Studio Code.
2. Open the Cline extension from the Activity Bar.
3. Click the settings (gear) icon in the Cline interface.

## 3. Select the API provider

1. Find the **API Provider** setting.
2. Select **OpenAI Compatible**.

   This option allows Cline to connect to an API that uses the OpenAI-compatible request format. It does not mean you must use OpenAI as your API provider.

## 4. Configure the Base URL

1. Find the **Base URL** field.
2. Enter the following URL:

   ```text
   http://127.0.0.1:7788/v1
   ```

   This is Omna's local OpenAI-compatible endpoint. Make sure to include `/v1` at the end.

## 5. Enter your API key

1. Find the **API Key** field.
2. Enter your API provider's API key.

   Omna does not require a separate API key for this configuration. It forwards the provider key supplied in Cline to the API provider.

   Keep your API key private. Do not include it in screenshots, logs shared publicly, or issue comments.

## 6. Select a model

1. Find the **Model** or **Model ID** field.
2. Enter a model ID supported by your API provider and available to your API key.

   The model ID depends on the provider you use. Check your provider's documentation if you are unsure which model ID to enter.

## 7. Save and verify the configuration

1. Save your Cline settings, if prompted.
2. Send a test prompt through Cline.
3. Check Omna's latest log entry:

   ```bash
   omna log -n 1
   ```

   A new request entry indicates that Cline is communicating through the local Omna proxy.

## Troubleshooting

- **Connection error:** Check that Omna is running with `omna status` and that the Base URL is exactly `http://127.0.0.1:7788/v1`.
- **Authentication error:** Check that the API key is valid and belongs to the selected API provider.
- **Model error:** Verify that the model ID is supported by your provider and accessible with your API key.
- **No new log entry:** Confirm that Cline is using the OpenAI Compatible provider and that the Base URL is correct.