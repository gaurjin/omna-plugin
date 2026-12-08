# OpenAI SDK app through Omna

A tiny Python app that sends one chat prompt with the official `openai` SDK. The request goes to the local Omna proxy first, so the model gets tokens instead of the email and the key in the prompt. Every value in this folder is fake.

## Run it

1. Start Omna and check that it is up (install steps are in the [main README](../../README.md)):

   ```sh
   omna start -d
   omna status
   ```

   The first line of `omna status` should start with `Omna is on` or `Omna is running`. If it says `Omna is OFF` or `Omna is paused`, nothing is masked yet. Run `omna start -d` again.

2. Go to this folder and copy the example settings:

   ```sh
   cd examples/openai-sdk
   cp .env.example .env
   ```

   Open `.env` and replace the fake `OPENAI_API_KEY` with your own key. Leave `OPENAI_BASE_URL=http://127.0.0.1:7788/v1` as it is. That line is what sends the SDK to Omna, and the `/v1` at the end is required. `.env` is ignored by git in this folder.

3. Install the SDK:

   ```sh
   pip install openai
   ```

4. Run the app:

   ```sh
   python app.py
   ```

5. See what Omna masked:

   ```sh
   omna log -n 1
   ```

## What you should see

The prompt holds an invented email, `jane.doe@example.com`, and the example AWS key from the AWS docs, `AKIAIOSFODNN7EXAMPLE`. Omna swaps them for tokens such as `[EMAIL_1]` and `[SECRET_AWS_KEY_1]` before the request leaves your machine. It puts the real values back in the reply text you read. The app prints something like this (the model's wording will differ):

```text
Sending one prompt through http://127.0.0.1:7788/v1/
email jane.doe@example.com, key AKIAIOSFODNN7EXAMPLE
This line has a contact email and an access key.
```

`omna log -n 1` shows one receipt for the request, something like this:

```text
time                 route                         st     ms  masked
2026-01-15 10:30:00  /v1/chat/completions         200    850  EMAIL×1 SECRET_AWS_KEY×1
```

The names in the `masked` column can differ on your machine. What matters is that the line is there and the column is not `-`.

You can see the tokens without calling a model at all:

```sh
omna mask "email jane.doe@example.com, key AKIAIOSFODNN7EXAMPLE"
```

## How it works

- The SDK reads `OPENAI_BASE_URL` and sends `POST /v1/chat/completions` to `127.0.0.1:7788` instead of `api.openai.com`.
- Omna masks the message text, then forwards the request to OpenAI with your own `Authorization` header. Your API key is passed on unchanged. Omna does not need a key of its own.
- `app.py` loads `.env` with a few lines of standard library code, so `openai` is the only package to install. Variables you already exported win over `.env`.

## If it does not work

- **Connection error:** Omna is not running. Run `omna start -d`, then `omna status`.
- **401 from OpenAI:** `.env` still has the fake key. Put your own key in it.
- **No new line in `omna log`:** the request did not go through Omna. Check that `OPENAI_BASE_URL` ends in `/v1` and that the port is 7788.
- **Different model:** set `OPENAI_MODEL` in `.env`.
