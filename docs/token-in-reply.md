# A stand-in came back in the AI's answer

You paste a client email into Claude and ask for a reply draft. The answer comes back with
"Sent them the revised quote at `[EMAIL_1]`" where the address should be.

Nothing is broken. `[EMAIL_1]` is Omna's stand-in for `alex@example.com`: the model never saw the
address, and Omna did not put it back in the answer.

This page uses invented values only (`alex@example.com`, `[EMAIL_1]`).

## Why a stand-in can come back

Omna masks a value before a request leaves your machine. Putting the real value back into the
reply is a separate switch, **Restore on reply**, and it is off by default. With it off you read
the stand-in everywhere, which is the safe default: an answer you can read is also one a screen
share, a screenshot or a support bundle can show without your client's address in it.

Turn it on in the menu bar: **Settings…** (⌘,) → **Show real details in AI replies (browsers)**.
It is one switch for every app. In Omna for Chrome the same setting is **Restore on reply (shield
mode)**.

At the API and deep doors the text of a reply is always put back, because a stand-in there reaches
the tool as text and breaks it. What goes back into a tool's commands and files is a separate
rule, below.

## When a stand-in stays even with Restore on

- **You typed the stand-in yourself.** Omna puts back only a stand-in it minted from a real value
  in that same request. A token you paste in is not a value it ever held, so it earns nothing
  back. That is deliberate: otherwise any local program could ask an echoing model for
  `[EMAIL_1]` and read your address out of the reply.
- **Omna no longer knows that stand-in.** `omna forget` clears the token registry, and another
  machine or another `OMNA_HOME` has a different one. An unknown token stays as text.
- **It is a secret inside a tool call.** Secrets stay stand-ins in an agent's commands and files
  by default, even with Restore on; personal data does come back. `omna tool-calls` shows the
  rule, and `omna tool-calls secrets on` changes it. Know what that means before you do: a secret
  in a command a poisoned page talked the model into would go to a stranger.
- **The answer never went through Omna.** A desktop app that ignores the system proxy, a site that
  is not on the AI hostname list, or a tool's own cloud feature (tab completion, for example)
  never reaches the proxy, so nothing was masked and nothing is restored.

## What to do about it

1. **Get the value back in the next answer.** Turn on **Restore on reply** (above) and send the
   message again. The stand-in is replaced in the new answer.
2. **Read the value without sending anything again.** Open `omna mappings`. Every stand-in is
   listed with the value behind it once you reveal it. The page is served on `127.0.0.1` only and
   sits behind the dashboard token.
3. **Find out which of the four cases you are in.**

   ```sh
   omna status --details
   omna log
   ```

   `omna status --details` says whether the proxy is running and which doors are open. `omna log`
   shows whether the request reached Omna at all. No line there means it never did, and then the
   stand-in was not made by this Omna.

## What this page does not claim

Omna restores only what it masked and still knows. It does not translate a stand-in from another
machine, from a conversation before `omna forget`, or from a stand-in you wrote yourself.

Related pages: [Not masked](troubleshooting-not-masked.md), [Custom AI hosts](custom-ai-hosts.md),
[Troubleshooting](troubleshooting.md).
