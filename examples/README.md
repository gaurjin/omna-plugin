# Example Rulesets

## `ruleset-customer-id.json`

Sample `~/.omna/ruleset.json` using the README custom rule pattern `ACME-\d{6}` labelled `CUSTOMER_ID`.

- Any matching value (such as the invented ID `ACME-123456`) is masked as `[CUSTOMER_ID_1]`.
- Keep loopback addresses in `allowlist` (`127.0.0.1`, `0.0.0.0`, `::1`, `localhost`) if local URLs should pass through.
- **Note:** An allowlist **pattern** never spares a secret — only an entry naming one exact value does (for example via `omna allow`), and a pattern matching everything (`.+`) is refused.

### Usage

Copy the file to `~/.omna/ruleset.json` (with `0600` permissions) and restart the proxy:

```sh
cp examples/ruleset-customer-id.json ~/.omna/ruleset.json
chmod 600 ~/.omna/ruleset.json
omna stop && omna start -d
```

All example values (`ACME-123456`) are invented test values.
