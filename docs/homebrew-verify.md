# Verify a Homebrew install, step by step

This page is for someone who installed Omna with Homebrew, or is about to, and wants to check
that the program on their Mac is the one we published. It takes about five minutes.

It follows [homebrew.md](homebrew.md) (how the cask is built) and [signing.md](signing.md) (what
is signed). Every value in the example output below is invented. The real Developer ID name and
Team ID are in [signing.md](signing.md), and the real checksum is in
[`Casks/omna.rb`](../Casks/omna.rb).

## What you are checking

| Check | What it proves | Step |
|---|---|---|
| SHA-256 of the download | The zip is byte for byte the one the cask names | 1, 2, 3 |
| Apple code signature | The program was not changed after we signed it | 4 |
| Developer ID and Team ID | It was signed by us and not by someone else | 5 |
| Gatekeeper (notarization) | Apple scanned this build and your Mac accepts it | 6 |

There is no GPG, minisign or cosign signature to check. The release has a checksum file and an
Apple signature, and that is all. See "What is not signed, and why" in [signing.md](signing.md).

The cask is Apple Silicon only and needs macOS Ventura or later.

## 1. Let Homebrew check the download

```sh
brew tap gaurjin/omna https://github.com/gaurjin/omna-plugin
brew install --cask omna
```

Homebrew downloads the release zip and compares its SHA-256 with the `sha256` line in the cask
before it installs anything. You do not have to ask for this.

Good:

```text
==> Downloading https://github.com/gaurjin/omna-plugin/releases/download/v9.9.9/omna-9.9.9-macos-arm64.zip
==> Installing Cask omna
==> Linking Binary 'omna' to '/opt/homebrew/bin/omna'
omna was successfully installed!
```

Bad: Homebrew stops with a SHA-256 mismatch error and shows the hash it expected and the hash it
got. Nothing is installed. Run `brew update` and try once more, because an old copy of the cask
can name an old checksum. If it still fails, do not work around it. Go to
[If a check fails](#if-a-check-fails).

## 2. Check the same checksum yourself (optional)

Do this if you want to see the numbers with your own eyes, or before you install.

First read the version and checksum the cask expects:

```sh
grep -E '^  (version|sha256)' "$(brew --repository gaurjin/omna)/Casks/omna.rb"
```

```text
  version "9.9.9"
  sha256 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

Then download that version into an empty folder and hash it. Put the version you just read in
place of `9.9.9`.

```sh
mkdir omna-check && cd omna-check
VERSION=9.9.9
curl -fsSLO "https://github.com/gaurjin/omna-plugin/releases/download/v${VERSION}/omna-${VERSION}-macos-arm64.zip"
shasum -a 256 "omna-${VERSION}-macos-arm64.zip"
```

Good: the 64 characters match the `sha256` line exactly.

```text
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  omna-9.9.9-macos-arm64.zip
```

Bad: even one character is different. Download once more in case the file was cut short. If it
is still different, do not unzip or run it.

## 3. Check it against the release's checksum file (optional)

Every release also carries `SHA256SUMS.txt`. In the same folder:

```sh
curl -fsSLO "https://github.com/gaurjin/omna-plugin/releases/download/v${VERSION}/SHA256SUMS.txt"
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

Good:

```text
omna-9.9.9-macos-arm64.zip: OK
```

Bad: `FAILED`, or a warning that a computed checksum did not match. The zip and the release do
not agree. Do not use the zip.

Steps 2 and 3 compare the zip with two files that both live on GitHub. They catch a broken or
swapped download. Steps 4 to 6 are the stronger checks, because the signature comes from Apple
and not from this repo.

## 4. Check the code signature

Homebrew links `omna` into its bin folder. `readlink -f` follows the link to the real file.

```sh
codesign --verify --strict --verbose=2 $(readlink -f $(which omna))
```

Good:

```text
/opt/homebrew/Caskroom/omna/9.9.9/omna/omna: valid on disk
/opt/homebrew/Caskroom/omna/9.9.9/omna/omna: satisfies its Designated Requirement
```

Bad: any other message, for example `code object is not signed at all` or
`a sealed resource is missing or invalid`. The file is unsigned or was changed after signing.
Stop using it and go to [If a check fails](#if-a-check-fails).

If `which omna` prints nothing, the install did not finish or your PATH does not include the
Homebrew bin folder. See
[troubleshooting-command-not-found.md](troubleshooting-command-not-found.md).

## 5. Check who signed it

A valid signature is not enough. Anyone with an Apple developer account can make one. This step
checks that the signature is ours.

```sh
codesign -dv --verbose=4 $(readlink -f $(which omna)) 2>&1 | grep Authority
```

Good: three lines. The first one names the Developer ID and, in brackets, the Team ID.

```text
Authority=Developer ID Application: Example Developer (TEAMID1234)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
```

Compare the first line with the `Authority=Developer ID Application` line in
[signing.md](signing.md). The name and the ten character Team ID must both match what is written
there. The last line must be `Authority=Apple Root CA`.

Bad: a different name, a different Team ID, or no `Authority` lines at all. It is not our build.
Go to [If a check fails](#if-a-check-fails).

## 6. Check that your Mac accepts it

Apple notarizes each build. Your Mac checks that with Apple when it runs the program. So the
plain test is to run it:

```sh
omna version
```

Good: it prints the version, with no warning dialog.

```text
omna-plugin 9.9.9 (engine 9.9.9)
```

Bad: a dialog that says the developer cannot be verified, or that Apple could not check it for
malicious software. Do not click through it. Check that you are online, since this check needs
the network, and try once more. If the dialog comes back, go to
[If a check fails](#if-a-check-fails).

### Two results that look bad and are not

`omna` is a command-line program, not an `.app` bundle. Two common Apple checks do not fit it.

- `spctl --assess --type execute` on `omna` reports "the code is valid but does not seem to be
  an app". That is expected. `spctl` is assessing it as an app, and it is not one. Step 4 is the
  right check.
- `stapler validate` finds no ticket, and stapling fails with `Error 73`. That is expected too.
  Apple staples tickets only into `.app`, `.pkg` and `.dmg` files. For a bare program, Gatekeeper
  looks the ticket up online instead.

Both are explained in [homebrew.md](homebrew.md) and [signing.md](signing.md).

## If a check fails

1. Stop. Do not run `omna init`, and do not type your password for it.
2. If Omna is already set up, run `omna uninstall` first, then `brew uninstall omna`. The order
   matters. See [uninstall.md](uninstall.md).
3. Keep the output of the step that failed.
4. Report it as a security issue, not as a normal bug. See [SECURITY.md](../SECURITY.md).

Before you paste any output anywhere, read it for your user name and folder names, and remove
them.
