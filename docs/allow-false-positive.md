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
omna: added 'support@ourshop.example' to Never hide — Omna leaves it visible from now on (ruleset /Users/alex/.omna/ruleset.json). It applies from the next message.
```

The path in that line is your own `ruleset.json`. The value is saved there, in the `allowlist` list. Omna escapes it first, so the dot is stored as `\.` and the entry matches this one value only:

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

`omna mask` reads the ruleset each time it runs, so it shows the change at once. A proxy that is already running needs a restart, as the `omna allow` line says:

```sh
omna stop
omna start -d
```

`omna status --details` lists what you have allowed:

```text
              Never hide:  support@ourshop.example
```

Other email addresses are still masked. Only this one is spared.

## Undo it

On a Mac, the easy way: click the Omna icon in the menu bar, open Settings, then Never hide, and press Remove next to the value. There is no command for it. By hand: open `~/.omna/ruleset.json`, delete the `"support@ourshop\\.example"` line from `allowlist` (and the comma before it), save. The value is masked again from the next message.

## Only in one app

A value can be fine in one app and private in another. The Mappings screen (`omna mappings`) lists every value Omna has masked, with the apps it was sent from. Next to each row, **never hide…** offers:

- **everywhere**, the same as `omna allow`
- **only in** an app the value was sent from, for example `only in Google Chrome`

An app-only entry is saved under its own key in `ruleset.json`, next to `allowlist`:

```json
{
  "allowlist": ["127\\.0\\.0\\.1", "0\\.0\\.0\\.0", "::1", "localhost"],
  "custom_rules": [],
  "never_hide_in_apps": {
    "Google Chrome": ["support@ourshop\\.example"]
  }
}
```

The value is then left visible in what that app sends and masked everywhere else. The same rules hold as for `allowlist`: a pattern never spares a secret, and a pattern that matches everything is refused.

The app is known for traffic through the system door (the Mac-wide proxy). Claude Code and the other tools wired to the API door are not named per request, so for them only the everywhere list applies.

`omna status --details` lists app-only entries on their own line:

```text
              Never hide in Google Chrome only:  support@ourshop.example
```

To undo it, press **hide again** on the same row. Removing the value from Never hide in the menu bar also removes it from every app.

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
