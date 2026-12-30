# FAQ

## Does Omna work offline, and is any data sent anywhere?

Omna runs as a small local proxy on your own machine (`127.0.0.1`, port 7788), and the masking happens there, so it does not need a cloud service to work. It masks secrets and personal data in your prompt before the prompt goes to the AI, so the AI never sees the real values. Nothing you type is sent to Omna: there is no Omna cloud collecting your prompts, and your requests go only to the provider you were already using, so the AI call itself still needs a connection. Omna sends only small counts (install, uninstall, and daily use with a random id, version, and per-kind counts — turn off with `OMNA_NO_TELEMETRY=1` or `DO_NOT_TRACK=1`), a daily read-only version check, a 32-byte code to DigiCert's public time-stamping service once a day and for each report saved from the menu bar, so your records carry an outside date (off with the same two settings), and optional masked crash reports (off by default). If a computer joined a company with `omna enroll --key`, it also sends its name, system, Omna version, team, and signed hourly counts (with the names of the AI apps used) to Omna's company service (`omna enroll --forget` stops it). See [what Omna sends and to whom](../README.md#what-omna-sends-and-to-whom). To get started, follow the [quickstart in the README](../README.md).

## What happens while masking is paused?

Omna keeps running but masking is disabled, so secrets and personal data are NOT masked before being sent to the AI. The AI may see the raw values. Pausing is temporary — masking resumes when you unpause (or automatically after 15 minutes). While paused, a `paused.json` file is created (permissions 0600) to record when the pause started.

## What exactly gets masked?

Fast masking catches 700 kinds of secrets (API keys, tokens, passwords), emails, phone numbers, card and bank numbers, government IDs (including Indian Aadhaar, PAN, GSTIN, UPI IDs, and US SSNs), and full names from public lists, while smart masking also detects names and addresses written in sentences. Supported text, code, `.docx`, `.xlsx`, `.odt`, `.ods`, and `.rtf` attachments are masked inside the file, and on macOS images and PDFs have sensitive lines or pages blacked out. See [What is covered](../README.md#what-is-covered) and [Where masking stops](../README.md#where-masking-stops).

## Does Omna work on Windows?

Not natively yet — there is no native Windows engine wheel in v1, so Omna currently supports macOS 13 or newer (Apple Silicon) and Linux (`x86_64`/`aarch64`, Ubuntu 24.04 or newer). On Windows, you can run Omna inside **WSL** (Windows Subsystem for Linux) for CLI and SDK workflows. See [Install](../README.md#install-macos-apple-silicon-linux-x86_64aarch64) and [Honest limits (v1)](../README.md#honest-limits-v1).

## Where are mappings and secrets stored, and how are they protected?

Secrets live strictly in the running proxy's memory and are never written to disk. Reversible personal-data mappings are stored locally in `~/.omna/registry.json` (sealed with AES-256-GCM using a key in macOS Keychain when available) for the current session only, and deleted when you quit Omna or run `omna forget`. See [What is stored on your machine](../README.md#what-is-stored-on-your-machine) and [Where the real values live, and what protects them](../README.md#where-the-real-values-live-and-what-protects-them).

## Why do secret tokens like `[SECRET_AWS_KEY_1]` stay inside agent tool calls?

Omna puts real values back only when **Restore on reply** is on (it is off by default). Even then, secrets come back only in the text you read, not inside commands an agent runs or files it writes, so a prompt-injected web page or file cannot trick the model into leaking your real key. Reference environment variables (such as `$GITHUB_TOKEN`) in commands, or opt in with `omna tool-calls secrets on` if you accept the risk. See [Omna — Mask it. Prove it.](../README.md#omna--mask-it-prove-it) and [Commands](../README.md#commands).

## Why does an answer say `[EMAIL_1]` instead of the email address?

Because Omna masked the address on the way out and did not put it back on the way in. Putting values back is the **Restore on reply** switch, and it is off by default. Turn it on in the menu bar (**Settings…** → **Restore on reply**), or read the value in `omna mappings`. When a stand-in stays even with the switch on, the reason is one of four cases, all covered in [A stand-in came back in the AI's answer](token-in-reply.md).
