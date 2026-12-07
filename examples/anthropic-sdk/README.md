# Anthropic SDK app through Omna

A minimal Python app that calls Claude through the local Omna proxy. It uses fake values only.

## Run it

1. Install and start Omna (see the [quickstart](../../README.md)):

   ```sh
   omna start -d
   omna status
   ```

2. Install the SDK:

   ```sh
   pip install anthropic python-dotenv
   ```

3. Copy `.env.example` to `.env` and put your own Anthropic key in it. The file ships with a fake key. `ANTHROPIC_BASE_URL=http://127.0.0.1:7788` is what sends the SDK's requests through Omna.

4. Run the app:

   ```sh
   python app.py
   ```

## What to expect

The prompt contains a made-up address, `jane.doe@example.com`. Omna replaces it with a token such as `[EMAIL_1]` before the request leaves your machine, so the model never sees it, and puts it back in the reply you read. Check that the request was masked with:

```sh
omna log
```

You can change the model with `ANTHROPIC_MODEL` in `.env`.
