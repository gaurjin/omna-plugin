# Example: Redacted Log Line (Before and After Masking)

## Before masking

```text
2026-12-10T14:22:01Z INFO auth_service user=alice.example@example.com api_key=demo_api_key_9988776655 status=200
```

## After masking

```text
2026-12-10T14:22:01Z INFO auth_service user=<EMAIL_1> api_key=<API_KEY_1> status=200
```

## What changed and why

The email address (`alice.example@example.com`) and API key (`demo_api_key_9988776655`) were replaced with reversible tokens (`<EMAIL_1>` and `<API_KEY_1>`) so sensitive values never leave your machine while keeping the log structure intact.
