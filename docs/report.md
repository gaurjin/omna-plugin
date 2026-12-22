# Read your first Omna report

`omna report` is the readable summary of the receipts Omna keeps on this computer. It is
generated locally from the receipt file; `omna report` does not upload the report. The numbers
are counts-only: they say how many requests were checked, what kinds of values were hidden and
where traffic went, but they never include your prompt text or the real values behind the
tokens. The footer does print the local receipts path, which can contain your username; the
`--export` copy omits it (see Step 5).

All example data on this page is invented. The destinations `api.example-ai.test` and
`chat.example-ai.test` are reserved example domains, `Acme Examples Ltd`, `Support`,
`Example Code CLI` and `Example Browser` are made up, and the receipts, counts and identifiers
are fake. The outputs were produced by omna-plugin 1.9 with engine 9.9.9 and a temporary demo
home (`.oss-forge/demo`) holding six invented receipts. Your numbers, dates and time zone will
be your own.

## Before you start

- Omna must be installed and running (`omna status` says it is on).
- At least one AI request must have gone through Omna in the period. With no receipts, the
  report still runs, but every number is zero and the last line says `no requests`.
- If **Keep Local Reports** is off, or masking was paused, the report has nothing or has gaps.
  A pause is shown in the report's `PROTECTION OFF` line, and the report page lists every pause with when it began, when it ended and how long it lasted.

## Step 1 — Run `omna report`

```sh
omna report
```

```text
Omna report  ·  Last 7 days (since 2026-12-04)  ·  generated 2026-12-10 16:11 UTC

Fields masked 6  ·  Uploads protected 0  ·  Sent as-is 1

PROTECT   6 AI requests enabled, 0 blocked  ·  0 refused (unparseable)  ·  1 provider errors (provider rate limit ×1)
          1 secret hidden  ·  5 personal values masked  ·  4 requests had at least one catch
          by kind: EMAIL ×2, PERSON ×2, PHONE ×1, SECRET_GENERIC_SECRET ×1
          SENT UNREAD: 1 request carried something Omna could not read — a PDF ×1
          rules: one ruleset in force the whole period (fingerprint demo-rules-1)
          masking was never paused or stopped in this period
          masking used: smart (rules + the on-device model) ×3 · fast (rules only) ×3
SCAN      2 AI destination(s): api.example-ai.test (4), chat.example-ai.test (2)  ·  0 Claude Code session(s)
          apps: Example Code CLI 4 · Example Browser 2  ·  no refusals
PROVE     receipt chain INTACT (6 receipts, chain intact)
TRUST     masked requests only, to the AI provider you were already using; nothing to Omna
COST      masking took 10 ms per request on average, before the request leaves this computer (the first request after a start also loads the masking model, so it is slower); the AI provider then took 738 ms on average to answer

by day:   2026-12-04: 1, 2026-12-05: 1, 2026-12-07: 1, 2026-12-08: 1, 2026-12-09: 1, 2026-12-10: 1
by door:  coding tools (api) 4 · browsers and desktop apps (system) 2 · apps that ignore the proxy (deep) 0
engine 9.9.9  ·  receipts in .oss-forge\demo
```

The last line in a real run points at your own receipt directory, normally `~/.omna` (the
file inside it is `receipts.jsonl`). The demo used a temporary `OMNA_HOME`, which is why it shows
`.oss-forge\demo` here.

## Step 2 — Ask for the week explicitly

`omna report` already defaults to seven days. `omna report --days 7` makes that choice explicit
and prints the same numbers; only the `generated` minute differs. Use `--days N` for another
window, for example `--days 30` for a month.

```sh
omna report --days 7
```

```text
Omna report  ·  Last 7 days (since 2026-12-04)  ·  generated 2026-12-10 16:12 UTC

Fields masked 6  ·  Uploads protected 0  ·  Sent as-is 1

PROTECT   6 AI requests enabled, 0 blocked  ·  0 refused (unparseable)  ·  1 provider errors (provider rate limit ×1)
          1 secret hidden  ·  5 personal values masked  ·  4 requests had at least one catch
          by kind: EMAIL ×2, PERSON ×2, PHONE ×1, SECRET_GENERIC_SECRET ×1
          SENT UNREAD: 1 request carried something Omna could not read — a PDF ×1
          rules: one ruleset in force the whole period (fingerprint demo-rules-1)
          masking was never paused or stopped in this period
          masking used: smart (rules + the on-device model) ×3 · fast (rules only) ×3
SCAN      2 AI destination(s): api.example-ai.test (4), chat.example-ai.test (2)  ·  0 Claude Code session(s)
          apps: Example Code CLI 4 · Example Browser 2  ·  no refusals
PROVE     receipt chain INTACT (6 receipts, chain intact)
TRUST     masked requests only, to the AI provider you were already using; nothing to Omna
COST      masking took 10 ms per request on average, before the request leaves this computer (the first request after a start also loads the masking model, so it is slower); the AI provider then took 738 ms on average to answer

by day:   2026-12-04: 1, 2026-12-05: 1, 2026-12-07: 1, 2026-12-08: 1, 2026-12-09: 1, 2026-12-10: 1
by door:  coding tools (api) 4 · browsers and desktop apps (system) 2 · apps that ignore the proxy (deep) 0
engine 9.9.9  ·  receipts in .oss-forge\demo
```

The window covers N whole local calendar dates — starting at local midnight on `since`
(`N - 1` days before today, so 1-, 7- and 30-day windows cover 1, 7 and 30 local dates
including today) through the moment shown on the first line — matching `omna log --since <since>`
and showing up to N whole days in `by day`. A request older than that is not in these numbers.
If you need older proof, ask for a longer window. The receipts themselves stay on this computer
until you remove them. To shrink the live file on macOS, `omna log --archive YYYY-MM-DD` moves receipts older
than that local date into `receipts-<date>.jsonl` beside the live file and saves the chain anchor, so
the live chain still verifies; you can keep the archive or delete it.
The report counts only the live file, so archived receipts are no longer in it. Archiving is macOS only, because
the anchor is kept in the Keychain.

## Step 3 — Read each section

### The first line and `PROTECT`

The first line says how many whole local calendar days are covered, the first day (`since`,
starting at local midnight) and when the report was generated. `PROTECT` answers **how many
requests were checked and what was caught**:

| Part of the line | What it means in this report |
|---|---|
| `6 AI requests enabled` | Six receipts fall inside the window. This is requests, not messages typed: one chat turn can be several requests. |
| `0 blocked` | Omna did not block a request. In this version this number is always zero; blocking is not what the proxy does. Look at the numbers after it. |
| `0 refused (unparseable)` | Requests the report marks as unparseable or mask-failed. Treat a non-zero value as something to investigate; it is not the same as a file Omna could not read. |
| `1 provider errors (provider rate limit ×1)` | The provider or network failed once. The reason in brackets is a plain-language translation of the status, for example a rate limit, a sign-in refusal or a 5xx. The request is still in the receipts. |
| `1 secret hidden` | How many times you sent a secret. The same key in two messages is 2. What an AI tool sends again by itself (the chat's history) is hidden too, but not counted. |
| `5 personal values masked` | The same count for personal values: an email written twice in one message is 2. |
| `4 requests had at least one catch` | Four of the six requests carried something Omna masked. The other two matched nothing, or could not be read. |
| `by kind: ...` | The same catches broken down by kind. |
| `SENT UNREAD: ...` | The honest gap. Something went out exactly as it was because Omna could not read it: a PDF, a picture, an unsupported archive, or a request that is not a prompt. The one-line reason is shown after the dash. `nothing was sent unread` is the clean case. |
| `rules: ...` | The fingerprint of the masking rules (your allowlist and custom patterns) that was in force. One fingerprint is the calm case. `RULES CHANGED` means more than one ruleset was used in the window, so someone changed what is *not* masked; `omna log --json` shows which request used which. |
| `masking was never paused or stopped` | The clean case. If protection was off, the report prints `PROTECTION OFF` with the number of pauses and the total time. In that time, traffic went to the AI unmasked; that is why the line exists. |
| `masking used: ...` | Which masking path ran: `smart` (rules plus the on-device model) or `fast` (rules and checksums only). A `FAST ONLY` note means smart masking was on but its model had not arrived yet. |

`SECRET_GENERIC_SECRET` is the engine's fallback name for a secret it recognised but could not
classify more precisely. It is still a masked value, not a secret printed in the report.

### `SCAN` — where the traffic went

`SCAN` answers **which AI tools and destinations were used**:

- `2 AI destination(s)` lists the hostnames seen in the window and how many requests went to
  each. In this demo they are fake. On your machine they are your real providers or gateways.
- `0 Claude Code session(s)` counts distinct Claude Code session ids. Some API-door receipts
  have no session id, so zero does not mean "no API traffic".
- `apps:` names the applications Omna saw. `(bypassed)` appears next to an app you chose to
  tunnel untouched.
- `no refusals` means no app rejected Omna's local certificate. If an app pins its own
  certificate, the report names it as `app → host ×N` and the request is never forwarded
  unmasked. That is the app refusing Omna, not Omna blocking the app.

### `PROVE` — the receipt chain

`PROVE` answers **can the local record file be trusted to be unchanged**:

```text
PROVE     receipt chain INTACT (6 receipts, chain intact)
```

`INTACT` means every receipt's `prev` matches the hash of the record before it, and every
`hash` matches its own contents. `BROKEN` means a line was edited, deleted, reordered or
truncated. Do not rely on a broken report; run `omna log --verify` to find the first bad
line, or `omna log --verify --json` to list every bad line (see Step 4).

The chain is evidence of internal consistency, not a signature by a third party. See
[what one record proves](#step-4--read-one-example-record) below.

### `TRUST` and `COST`

`TRUST` is a statement of design, not a measurement: masked requests went only to the AI
provider you were already using; nothing went to Omna.

`COST` gives two averages measured on different clocks:

- `masking took 10 ms per request on average` — time spent on this computer before the request
  left. The first request after a start is slower because the local model is loaded.
- `the AI provider then took 738 ms on average to answer` — the provider's own time, after
  masking. A quick provider error can make this number look very small.

These are averages over the window, not a benchmark. A period with no receipts prints `0 ms`.

### The bottom lines

- `by day:` one count per day, useful for spotting a gap or a sudden change.
- `by door:` how requests entered Omna: the coding-tool API door, the system proxy for browsers
  and desktop apps, or deep capture for an app that ignores the proxy. `deep 0` is normal if
  you never used deep capture.
- `engine 9.9.9 · receipts in ...` is the masking engine version and the local file the numbers
  came from. The report reads receipts only; it does not include crashes, settings or prompts.

### The HTML edition

The plain-text report gives totals and the chain line. The HTML edition adds the same report as
a self-contained page (inline CSS, no internet requests) with the sections from
`tests/test_report_like_sample.py`:

| HTML section | What it shows |
|---|---|
| Top counters | AI messages checked, details hidden, uploads protected, sent as-is, record chain. |
| **AI tools used** | One row per tool, how it was inspected (API, system or deep), messages, catches and status. |
| **Catches by kind** | Every copy you sent, labelled `SECRET` or `PERSONAL`. The same numbers as the text `by kind` line. |
| **Sent unread** | What Omna could not read and had to send as-is, with its status. |
| **One example record** | The record shown in the next step. |
| Callout notes | The rules, pause, masking, trust, cost and error lines in prose, plus any health or bypass/refusal note. |

## Step 4 — Read one example record

The text report does not print a full record. Ask for the HTML edition and open the file in a
browser:

```sh
omna report --html report.html
```

```text
omna: report written to report.html
```

Under **One example record** the page shows a record like this one. It is the most recent
record in the window that contained a catch:

```json
{
 "app": "Example Code CLI",
 "door": "api",
 "finds": [
  {
   "action": "tokenized",
   "entity": "SECRET_GENERIC_SECRET",
   "fp": [
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
   ],
   "layer": "L2",
   "n": 1,
   "risk": "credential"
  },
  {
   "action": "tokenized",
   "entity": "EMAIL",
   "fp": [
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
   ],
   "layer": "L1",
   "n": 1,
   "risk": "direct_identifier"
  },
  {
   "action": "tokenized",
   "entity": "PERSON",
   "fp": [
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
   ],
   "layer": "L3",
   "n": 1,
   "risk": "quasi_identifier"
  }
 ],
 "hash": "a83f2d23a9e313c43211524c8c6c62d5f5659846b7eb0a9bd265a7254b818ddf",
 "host": "api.example-ai.test",
 "masked": {
  "EMAIL": 1,
  "PERSON": 1,
  "SECRET_GENERIC_SECRET": 1
 },
 "pii": 2,
 "prev": "99b55b50e73245a78175ea18dc62d46d1bd5a83fcf31af4824548f28eb557b58",
 "route": "/v1/messages",
 "secrets": 1,
 "status": 200,
 "ts": "2026-12-10T15:11:19+0000"
}
```

### What each field means

| Field | Meaning |
|---|---|
| `ts` | When the request was recorded, with the machine's UTC offset. |
| `door` | How it entered: `api` (coding tools), `system` (browsers and desktop apps) or `deep`. |
| `app`, `host`, `route` | The application, destination host and path. These are metadata, not prompt text. In this guide they are invented. |
| `status` | The provider's HTTP status. `200` means it answered; it says nothing about the answer's content. |
| `masked` | How many values of each kind were hidden in this one request. |
| `secrets`, `pii` | Totals for this request: one secret and two personal values. |
| `finds` | The evidence for the counts. One item per kind, layer, risk and action. |
| `finds[].entity` | The kind of value: a secret family, `EMAIL`, `PERSON`, and so on. |
| `finds[].layer` | Which detector found it: `L1` rules and checksums, `L2` secret rules, `L3` the on-device smart model. |
| `finds[].risk` | The engine's label for the kind of risk. It is not a confidence percentage. |
| `finds[].action` | What was done. `tokenized` means replaced by a numbered stand-in before the request left. |
| `finds[].n` | How many times this kind/action was found in this request. |
| `finds[].fp` | A keyed fingerprint of the value. The value itself is not stored. The same value in another record gets the same fingerprint, which is how "different values" can be counted without keeping the value. |
| `prev`, `hash` | The chain link. `prev` is the previous record's hash; `hash` covers this record (including `prev`, excluding `hash`). |

### What this one record proves

- A request went through the `api` door at that time, to that route on that host, and the
  provider answered `200`.
- Omna's detectors recorded one secret, one email and one person in that request, and the
  counts in `masked`, `secrets`, `pii` and `finds` agree.
- The action was `tokenized`: the provider received a stand-in, not the values, for those
  finds. The record contains counts and fingerprints, not the values or the prompt.
- The same fingerprint appearing in another record means "the same value", without either
  record containing the value.
- The line is linked to the one before it. With the chain `INTACT`, the file has not been
  casually edited, truncated or reordered since it was written.
- You can check the whole file yourself:

```sh
omna log --verify
```

```text
OK: 6 receipts, chain intact
```

### One day, or every bad line

`omna log` on its own shows the last 20 receipts. To look at particular days instead of
guessing `-n`, give a date window:

```sh
omna log --since 2026-12-10 --until 2026-12-12
```

That lists every receipt from the start of 2026-12-10 to the end of 2026-12-12. The dates
are local dates, the same ones written in the receipts, and both ends are whole days,
included. `--since 2026-12-11` on its own means from then until now; `--until 2026-12-11`
on its own means everything up to the end of that day. A window is not capped at 20
receipts; add `-n N` if you only want the last N inside the window, and add `--json` to
print one JSON receipt per line instead of the table. A window with nothing in it prints
`no receipts in that window`.

The text form of `--verify` stops at the first bad line. To paste a broken chain into a
report, ask for every bad receipt at once:

```sh
omna log --verify --json
```

```json
{"ok": false, "total": 42, "bad": [{"line": 7, "ts": "2026-12-12T09:14:02+0530"}]}
```

`total` is every receipt in the file, and `bad` lists each line that does not check out,
with its timestamp. An intact chain prints `{"ok": true, "total": 42, "bad": []}`. The
exit code is the same as the text form: `0` when the chain is intact, `1` when it is not.
The text form itself is unchanged. `--verify` always checks the whole file; a date window
does not narrow it.

### What this one record does not prove

- **That the match was correct.** Rules and models can produce a false positive. A value that
  is not private can be allowed with `omna allow`, and a match is evidence of a detector
  firing, not proof that the value was sensitive.
- **That everything was caught.** `SENT UNREAD` and `not_masked` exist because some files and
  requests cannot be read. A clean example record says nothing about a PDF that went as-is in
  another record.
- **Anything outside the conversation.** By design Omna checks only the chat: your messages, the
  files you add and the earlier turns. The app's own parts of an API request — its instructions
  (`system` and system/developer messages), the notes Claude Code adds such as your CLAUDE.md, its tool
  list, `metadata`, settings — go exactly as they came and are not counted
  in `SENT UNREAD`. Keep keys and client data out of instruction files and system prompts.
- **That the provider never saw a value.** The record covers Omna's handling of this request.
  A bypassed app, a paused window or an unread file is recorded separately; read the door,
  the note and the `SENT UNREAD` line together.
- **What was said or who said it.** By design there is no prompt text, no token list, no
  username and no file path in the record. It cannot tell you the content of the request.
- **What the provider did afterwards.** A `200` does not say whether the provider logged,
  retained or trained on what it received. Omna can only prove what left this computer.
- **Compliance.** This is a local, technical record. It does not make an organisation
  compliant with a law or a contract, and it is not a third-party audit.
- **That the file is signed by Omna.** The hash chain is tamper-evident: it catches an edit
  that does not recompute the later hashes. It is not a signature, so someone who can rewrite
  the whole file and recompute the whole chain can make a new consistent chain. Keep the file
  on a machine you trust, and use the chain as evidence of consistency, not of authorship.

## Step 5 — Share the counts-only copy

The normal report is for you: it can show destinations, app names and an example record. The
`--export` copy is the one to hand to someone else. It is built from an allowlist of number
fields plus your local org/department tags, so a new field added to the report later cannot
quietly ride along.

If your company asked for tags, set them first. This only writes to this machine's local
policy; nothing is sent anywhere:

```sh
omna enroll --org "Acme Examples Ltd" --dept "Support"
```

```text
omna: enrolled as Acme Examples Ltd / Support (device 03c70e12268e7d7f).
  Nothing is sent anywhere. `omna report --export FILE` writes a counts-only file you can hand in.
```

Now write the copy:

```sh
omna report --export machine.json
```

```text
omna: counts-only export written to machine.json
```

`machine.json` looks like this (the same six fake receipts, same fake tags):

```json
{
  "period_days": 7,
  "since": "2026-12-04",
  "engine": "9.9.9",
  "requests": 6,
  "requests_ok": 5,
  "requests_refused": 0,
  "requests_failed": 1,
  "requests_with_catch": 4,
  "requests_not_masked": 1,
  "not_masked": {
    "pdf": 1
  },
  "protection_off_times": 0,
  "protection_off_seconds": 0,
  "by_masking": {
    "smart": 3,
    "fast": 3
  },
  "sessions": 0,
  "secrets_caught": 1,
  "pii_caught": 5,
  "distinct_secrets": 1,
  "distinct_pii": 3,
  "avg_mask_ms": 10,
  "avg_ms": 738,
  "by_kind": {
    "EMAIL": 2,
    "PERSON": 2,
    "PHONE": 1,
    "SECRET_GENERIC_SECRET": 1
  },
  "by_day": {
    "2026-12-04": 1,
    "2026-12-05": 1,
    "2026-12-07": 1,
    "2026-12-08": 1,
    "2026-12-09": 1,
    "2026-12-10": 1
  },
  "by_door": {
    "api": 4,
    "system": 2,
    "deep": 0
  },
  "bypassed": 0,
  "org": "Acme Examples Ltd",
  "dept": "Support",
  "device_id": "03c70e12268e7d7f",
  "generated": "2026-12-10 16:14 UTC",
  "generated_at": "2026-12-10T16:14:08.123456Z",
  "format": "omna-share-1"
}
```

### What the export contains

| Group | Keys | Meaning |
|---|---|---|
| Window | `period_days`, `since`, `generated`, `generated_at`, `engine`, `format` | Which days, exact UTC export instant, which engine and which export format. |
| Volume | `requests`, `requests_ok`, `requests_refused`, `requests_failed`, `requests_with_catch` | How many requests, how many succeeded or failed, how many had a catch. |
| Gaps | `requests_not_masked`, `not_masked` | What Omna could not read, by kind (not by file name). |
| Protection | `protection_off_times`, `protection_off_seconds`, `by_masking` | Pauses/stops and whether smart or fast masking ran. |
| Catches | `secrets_caught`, `pii_caught`, `distinct_secrets`, `distinct_pii`, `by_kind` | Every copy you sent (`secrets_caught`, `pii_caught`, `by_kind`), and how many different values that was (`distinct_…`). What an AI tool sends again by itself is hidden too, but not counted. |
| Shape | `by_day`, `by_door`, `sessions`, `bypassed` | Daily counts, door counts, session count, bypass count. |
| Timing | `avg_mask_ms`, `avg_ms` | The same two averages as `COST`. |
| Tags | `org`, `dept`, `device_id` | The local tags, and the random device id used to tell two files apart and spot a duplicate. |

### What it never contains

The export deliberately omits everything that is not in that allowlist. It has:

- no prompt text, message content or file contents;
- no real values and no stand-ins/tokens;
- no hostnames, routes or URLs;
- no app names, file names or file paths;
- no username, home directory or machine name;
- no example record and no receipt hash chain;
- no ruleset fingerprint and no refused app/host table.

### Merge three exports from two machines

Suppose Support sends an updated file after you already collected the first one. Which
total should you use? For each nonempty `device_id`, Omna keeps the export with the latest
generation instant (`generated_at`, falling back to `generated` for older exports). The newer
file replaces the older one in full. Identical duplicate exports are dropped automatically; if
two differing exports for the same device share an identical timestamp, `--merge` fails with an
ambiguity error instead of guessing from file order. Use the same reporting period across
machines so the totals are comparable. Exports made before Omna 1.21 also counted what an AI
tool sent again by itself, so make new exports on every machine after updating.

Try these shortened, invented exports in an empty directory. For a real collection, use
`omna report --export FILE` on each machine. A local `omna report --json` report can include
destinations and app names, and `--merge` rejects it.

```sh
cat > support-new.json <<'JSON'
{"format":"omna-share-1","org":"Example Co","dept":"Support",
 "device_id":"demo-a","generated":"2026-12-10 15:00 IST","requests":6}
JSON
cat > support-old.json <<'JSON'
{"format":"omna-share-1","org":"Example Co","dept":"Support",
 "device_id":"demo-a","generated":"2026-12-10 09:00 IST","requests":3}
JSON
cat > sales.json <<'JSON'
{"format":"omna-share-1","org":"Example Co","dept":"Sales",
 "device_id":"demo-b","generated":"2026-12-10 15:00 IST","requests":4}
JSON
omna report --merge support-new.json support-old.json sales.json
```

The report shows **2 machines reporting** and **1 duplicate file ignored**. Support has
6 requests and Sales has 4, so the company total is **10**. The older Support file adds
nothing even though it comes second. Append `--json` to the merge command to check
`files_read` (3), `duplicates_dropped` (1) and `company.requests` (10).

**Missing device ID?** Omna counts every file with a missing or empty ID separately.
If both Support files lacked an ID, the total would be 13. Collect only one export per
unenrolled machine for the period. The ID is random and local. `omna enroll --forget`
clears it along with the tags.

### Who is it safe to share with?

Give it to the person who runs your organisation's rollup: a company admin, IT, security or an
auditor acting under your organisation's policy. That is the audience the format is designed
for, and it is safe in the sense that it contains counts and tags, not content or identifiers.

It is **not** anonymous. It still shows your org/department tags, a random device id, the days
you were active and how much you used AI. Do not post it publicly, attach it to a support
ticket, or send it to a client unless your organisation has decided that those activity counts
are theirs to see. If you would not share your calendar, do not publish the export either.

## Quick checklist

- `SENT UNREAD` above zero: read what could not be read, and the limits in the
  [main README](../README.md#where-masking-stops).
- `RULES CHANGED`: check that the allowlist or custom rules changed when you expected it.
- `PROTECTION OFF`: some traffic went unmasked during the pause or stop. The line says how long.
- `BROKEN`: do not trust the report; run `omna log --verify` to find the first bad line, or
  `omna log --verify --json` to list every bad line.
- `refused` or a pinned app: the app rejected Omna's certificate and was not forwarded. Use the
  app's bypass only if you accept that its traffic will not be masked.
- Sharing: send `machine.json`, never the full text/HTML report, when the audience only needs
  counts.

The report is built from local receipts and is counts-only. It never contains prompt text or
real values. The text and HTML editions print the local receipts path in the footer, which may
include your username; the `--export` copy never does. The text report can show destinations and
app names; the export cannot.
