cask "omna" do
  version "1.25"
  sha256 "4471e0c9775ec27148bf8d3ccfb0e5f0d744a1921ce7d88d39f7b5fa86a8cf00"

  url "https://github.com/gaurjin/omna-plugin/releases/download/v#{version}/omna-#{version}-macos-arm64.zip",
      verified: "github.com/gaurjin/omna-plugin/"
  name "Omna"
  desc "Masks secrets and PII before your prompt leaves the machine"
  homepage "https://omna.dev/"

  # Apple Silicon only, for the same reason the engine has no source
  # distribution: it ships as an architecture-specific compiled wheel.
  depends_on arch: :arm64
  depends_on macos: ">= :ventura"

  binary "omna/omna"

  caveats <<~EOS
    Wire up your tools (Claude Code, aider, Codex CLI, VS Code, Continue) and,
    on a Mac, the system proxy + local certificate:

      omna init
      omna start -d
      omna status

    "omna init" asks for your password once, and prints every command it will
    run as administrator before running it.

    To remove Omna completely, run this FIRST:

      omna uninstall

    It un-wires your tools, removes the certificate and system proxy, and
    deletes the key of your hidden-values list from your Keychain. One key
    stays there, so your records continue if you install Omna again.
    "brew uninstall" alone does none of this.
  EOS

  # Everything Omna writes on disk lives in one directory. Verified 2026-09-20:
  # `brew uninstall --zap` does remove it — but it canNOT touch the Keychain,
  # because a zap stanza only trashes files. Hence the caveat above telling
  # people to run `omna uninstall` first. That removes the registry key; the
  # receipts key stays on purpose, so the record chain continues.
  zap trash: [
    "~/.omna",
  ]
end
