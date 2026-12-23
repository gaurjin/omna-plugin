#!/bin/bash
# Build, sign, notarize and staple a self-contained `omna` for Homebrew (#133).
#
# Why a prebuilt binary rather than a Homebrew formula: our masking engine is an
# architecture-specific binary wheel with no source distribution (the kernel is
# closed, deliberately), and Homebrew's Python formula model builds from source.
# So we ship a notarized binary and let Homebrew just download it.
#
# Requires: the `omna-notarize` keychain profile (already set up on this Mac —
# see native/install/build-pkg.sh in omna-workspace for how it was created).
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION=$(.venv/bin/python -c "import tomllib,pathlib;print(tomllib.loads(pathlib.Path('pyproject.toml').read_text())['project']['version'])")
# The curl command and its masking engine move together: an older engine here would ship silently.
ENGINE=$(.venv/bin/python -c "import importlib.metadata as m;print(m.version('omna-pii-mask'))")
case "$ENGINE" in "$VERSION".*) ;; *) echo "FAILED: .venv has masking engine $ENGINE, this is omna $VERSION"; exit 1 ;; esac
IDENTITY="Developer ID Application: Gaurav Jindal (HGVZ7MLM7N)"
ARCH=$(uname -m)
OUT="dist/omna-${VERSION}-macos-${ARCH}.zip"

echo "==> PyInstaller (self-contained: Python + deps + the compiled engine)"
# PyInstaller is a build tool, deliberately NOT in pyproject/uv.lock (make-sbom.py
# lists everything in uv.lock as shipped). So any `uv sync` removes it from .venv;
# put it back here instead of failing.
[ -x .venv/bin/pyinstaller ] || uv pip install --python .venv/bin/python "pyinstaller>=6.22"
.venv/bin/pyinstaller omna.spec --noconfirm --log-level ERROR

echo "==> smoke test the bundle BEFORE signing it"
# In a throwaway folder: `omna mask` saves what it masked, and without this it
# wrote the test email into the builder's real ~/.omna registry (2026-10-25).
SMOKE_HOME=$(mktemp -d)
OMNA_HOME="$SMOKE_HOME" OMNA_REGISTRY_ENCRYPTION=off ./dist/omna/omna version
OMNA_HOME="$SMOKE_HOME" OMNA_REGISTRY_ENCRYPTION=off ./dist/omna/omna mask "x jane.doe@example.com" | grep -q "EMAIL_" \
  || { echo "FAILED: the bundled engine did not mask"; exit 1; }
rm -rf "$SMOKE_HOME"

echo "==> codesign --options runtime (hardened runtime, required for notarization)"
# Sign every nested binary first, then the launcher. --deep is deprecated and
# unreliable for this layout, so the inner Mach-O files are done explicitly.
find dist/omna/_internal -type f \( -name "*.so" -o -name "*.dylib" \) -print0 \
  | xargs -0 -I{} codesign --force --timestamp --options runtime --sign "$IDENTITY" {}
codesign --force --timestamp --options runtime --sign "$IDENTITY" dist/omna/omna

echo "==> verify the signature"
codesign --verify --strict --verbose=2 dist/omna/omna

echo "==> zip for notarization"
rm -f "$OUT"
ditto -c -k --keepParent dist/omna "$OUT"

echo "==> notarytool submit --wait (typically 5-30 min)"
xcrun notarytool submit "$OUT" --keychain-profile "omna-notarize" --wait

# No staple step: Apple staples only .app/.pkg/.dmg, never a bare command-line
# program (stapler exits 73). Gatekeeper checks a notarized CLI online instead,
# so the zip that was just accepted is the one we ship.

echo "==> Gatekeeper check (what a user's Mac will do)"
spctl --assess --type execute --verbose dist/omna/omna || true

SHA=$(shasum -a 256 "$OUT" | cut -d' ' -f1)
echo
echo "built:  $OUT"
echo "sha256: $SHA"
echo
echo "Next: attach it to the GitHub release, then update Casks/omna.rb with"
echo "that version and sha256."
