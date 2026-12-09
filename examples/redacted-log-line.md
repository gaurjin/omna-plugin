# Example: Before and After Masking

All values below are invented test values — never real secrets, keys, emails, or personal data.

**Before (what you or your tool typed):**

```text
POST /v1/chat user=alice.fake@example.com token=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789
```

**After (what Omna sends to the AI):**

```text
POST /v1/chat user=[EMAIL_1] token=[REDACTED:GITHUB_TOKEN]
```

Omna replaced the email address with a reversible stand-in token (`[EMAIL_1]`) so replies can restore it, and redacted the API key (`[REDACTED:GITHUB_TOKEN]`) for good so the real secret never leaves your machine.
