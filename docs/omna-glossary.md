# Omna glossary

## Tokenization

Omna replaces a private value with a stand-in called a token before sending your message to the AI. The real value stays on your machine.

Example (made up): `FAKE-SECRET-FOR-DEMO` becomes `[SECRET_API_KEY_1]` (a stand-in shows the kind of value and a number, never the value).

## Redaction

Removing a value permanently instead of swapping it for a reversible token. A redacted value is never restored in the AI's reply.

## Restore on reply

An optional setting (off by default) that brings back all real values in the text you read, secrets included. Only an agent's tool calls keep secrets hidden unless you explicitly opt in.

## Allowlist

A list of exact values that Omna should leave unmasked (for example via `omna allow`). Allowed values are still recorded in receipts.

## Ruleset

Your `ruleset.json` file, which holds your allowlist and custom rules deciding what Omna masks. Its fingerprint appears on every receipt.

## Receipt

One hash-chained entry in `receipts.jsonl` recording what a request contained (kind, layer, action, and a keyed fingerprint) without storing the actual private value.

## Fingerprint

A short label Omna computes from a value (machine-keyed) or from `ruleset.json` so it can count repeat occurrences and note rule changes without saving the original value.

## Registry

The temporary `registry.json` mapping tokens back to real personal-data values for the current session (encrypted at rest when a Keychain is available). Secrets are never stored in it.
