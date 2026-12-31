# Worked example: `omna allow` for a false positive

Sometimes Omna masks a value that is not private. That is a false positive. `omna allow VALUE` tells Omna to leave one exact value alone.

All values on this page are made up. `ourshop.example` is not a real domain.

## The false positive

Your shop has a shared support inbox, `support@ourshop.example`. It is printed on your public website, so it is not personal data. Omna sees an email address and masks it anyway.

Check what Omna does with it:

```sh
omna mask "Contact support@ourshop.example for help"
```

```text
Contact [EMAIL_1] for help
```

The AI now reads `[EMAIL_1]` where you wanted it to read the support address.

## Allow the exact value

```sh
omna allow support@ourshop.example
```

```text
  ✓ "support@ourshop.example" is on your Never hide list
      Omna leaves it visible, starting with your next message.

      Your list is in the O menu, under Settings.
      Is it a key or a password? Then the AI will see it too. All other
      secrets stay hidden.
```

The value is saved in `~/.omna/ruleset.json`, in the `allowlist` list. Omna escapes it first, so the dot is stored as `\.` and the entry matches this one value only:

```json
{
  "allowlist": [
    "127\\.0\\.0\\.1",
    "0\\.0\\.0\\.0",
    "::1",
    "localhost",
    "support@ourshop\\.example"
  ],
  "custom_rules": []
}
```

The first four entries are the loopback addresses every install starts with.

## Check it worked

Run the same command again:

```sh
omna mask "Contact support@ourshop.example for help"
```

```text
Contact support@ourshop.example for help
```

`omna mask` reads the ruleset each time it runs, so it shows the change at once. A running Omna uses it from your next message.

`omna status --details` lists what you have allowed:

```text
  Your lists
      Never hide         support@ourshop.example.  Add:  omna allow "WORD"
```

Other email addresses are still masked. Only this one is spared.

## Undo it

On a Mac, the easy way: click the Omna icon in the menu bar, open Settings, then Never hide, and press Remove next to the value. On any platform (macOS or Linux), you can also open `omna mappings` and click **Hide again** next to the word under **Never hide**. There is no CLI command for it. By hand: open `~/.omna/ruleset.json`, delete the `"support@ourshop\\.example"` line from `allowlist` (and the comma before it), save. The value is masked again from the next message.

## Exact value or pattern

An allowlist entry is one of two things.

| | Exact value | Pattern |
| --- | --- | --- |
| How you add it | `omna allow VALUE` | You write a regular expression by hand in the `allowlist` list of `ruleset.json` |
| What it matches | That one value | Every value the expression matches |
| Can it spare a secret (API key, token, password)? | Yes, that one value | No, never |

A pattern is useful for a whole family of safe values. For example, `.*@ourshop\\.example` in `allowlist` leaves every address at your shop's domain unmasked.

A pattern never spares a secret. If you write `ghp_.*` hoping to let tokens through, the tokens are still masked. A pattern that matches everything, such as `.+`, is refused, and `omna status --details` names it as an ignored entry.

Only an entry that names one exact value can spare a secret. Use `omna allow VALUE` for that, for example with a vendor's published example key, and only when you are sure the value is not a real secret.

## What stays on the record

`ruleset.json` decides what is not masked, so a change to it is not silent. The file's fingerprint is on every receipt. After you allow a value, `omna report` shows that the rules changed.
