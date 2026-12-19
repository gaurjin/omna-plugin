# What a refused request looks like

Omna lets a request it cannot read go as it is, and the receipt says so. There is one case where it
refuses instead: the request cannot be read, but Omna can still see a **secret** in it. It answers
`400 omna_refused`, the request is never forwarded, and the receipt records the refusal.

This page shows one refusal from start to finish. Every value is invented: the key is a fake in
GitHub's shape, and `example-model` is not a model.

## The request

The body below is not valid JSON (it is cut off in the middle of the message, before the closing quote and brackets) and it carries a fake key. A
truncated tool call from an agent can look like this.

```sh
curl -sS http://127.0.0.1:7788/v1/messages \
  -H 'content-type: application/json' \
  -d '{"model":"example-model","messages":[{"role":"user","content":"deploy with ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5'
```

## The answer

```json
{"type":"error","error":{"type":"omna_refused","message":"omna found a secret in this request but could not hide it; refused rather than sent"}}
```

- `"type": "error"`: the answer has the shape the AI tool already knows how to print.
- `"type": "omna_refused"`: Omna answered this itself, so the request never left your computer.
- `"message"`: it says why. Omna found a secret and could not hide it, so it refused rather than send it.

## The receipt

`omna log` shows the record Omna wrote for that request:

```text
time                 route                         st     ms  masked
2026-12-18 10:40:02  /v1/messages                 400      1  -
```

- `route` and `time`: which request it was and when.
- `st: 400`: Omna's own answer. Nothing came back from the provider.
- `ms`: how long the check took.
- `masked: -`: nothing was rewritten, because nothing was sent.

The same record in `omna log --json` carries the reason in its `note` field (shortened here to the fields that matter):

```json
{"door": "api", "route": "/v1/messages", "status": 400, "note": "secret-not-hidden", "bytes_in": 115, "ms": 1, "tokens": [], "masked": {}}
```

- `note: secret-not-hidden`: a secret was readable in the request and could not be hidden.
- `tokens` and `masked` are empty: nothing was masked, because the request was refused instead.
- `bytes_in`: how much was refused.

That is the whole refusal: a `400 omna_refused` answer, one receipt with the reason on it, and
nothing sent. If a request cannot be read and holds no secret, it goes as it is and the receipt says
`file-not-masked:could-not-read` instead; the [README](../README.md#what-it-refuses) explains both.
