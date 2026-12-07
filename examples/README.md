# Example Rulesets

## `ruleset-fintech-strict.json`

Strict sample `~/.omna/ruleset.json` for fintech and regulated financial teams.

### When to use it

Use this ruleset when you want zero exemptions and strict masking from day one:

- `allowlist` is empty (`[]`) — even loopback addresses such as `127.0.0.1` or `localhost` are masked instead of passed through.
- `disabled_categories` is empty (`[]`) — all built-in detectors stay active (API keys and tokens, passwords, credit/debit card numbers, bank account details/IBAN, Aadhaar and PAN numbers, email addresses, phone numbers, and IP addresses).
- `custom_rules` adds strict fintech identifiers such as Indian IFSC codes (`IFSC_CODE`, e.g. invented `FAKE0123456`) and internal account references (`BANK_ACCOUNT_REF`, e.g. invented `ACCT-00001234`).

### Usage

Copy the file to `~/.omna/ruleset.json` (with `0600` permissions) and restart the proxy:

```sh
cp examples/ruleset-fintech-strict.json ~/.omna/ruleset.json
chmod 600 ~/.omna/ruleset.json
omna stop && omna start -d
```

All example values in this document (such as `FAKE0123456`, `ACCT-00001234`, and `alice.fake@example.com`) are invented test values.
