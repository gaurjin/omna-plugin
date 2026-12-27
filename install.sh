#!/bin/sh
# Omna plugin installer — macOS (Apple Silicon) and Linux (x86_64 / aarch64).
#   curl -fsSL https://omna.dev/cli/install.sh | bash
# What it does: installs uv if missing, installs the `omna` command with uv,
# wires Claude Code (ANTHROPIC_BASE_URL + a SessionStart hook), starts the proxy.
# Nothing is sent to Omna. Set OMNA_SOURCE to install from a git URL or a local path.
#
# Company rollout: an IT admin can tag every machine at install time, so the
# per-machine reports can later be grouped by department. This only writes the
# two names into the local policy file — it does not send anything anywhere.
#   curl -fsSL https://omna.dev/cli/install.sh | bash -s -- --org "Acme Inc" --dept engineering
# A company's own line from omna.dev/console (--key, --team, --service,
# --service-key) joins this computer to that company: src/omna_plugin/company.py
# says what is sent.
#
# Two safety properties (architecture review, MASTER #178):
# - Everything is inside `main`, called on the very last line, so a download
#   cut off half-way runs nothing at all instead of half an installer.
# - What it installs is pinned: this release of the curl command (bumped at
#   every release; a test fails if it does not match pyproject.toml) and a
#   fixed version of uv's own installer.
set -eu
OMNA_VERSION="1.23"
UV_VERSION="0.11.7"

main() {
  ORG=""
  DEPT=""
  KEY="" TEAM="" SERVICE="" SERVICE_KEY=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --org)  ORG="${2:-}";  shift 2 ;;
      --dept) DEPT="${2:-}"; shift 2 ;;
      --org=*)  ORG="${1#*=}";  shift ;;
      --dept=*) DEPT="${1#*=}"; shift ;;
      --key)  KEY="${2:-}";  shift 2 ;;
      --team) TEAM="${2:-}"; shift 2 ;;
      --service)     SERVICE="${2:-}";     shift 2 ;;
      --service-key) SERVICE_KEY="${2:-}"; shift 2 ;;
      *) echo "omna: unknown option: $1" >&2; exit 2 ;;
    esac
  done

  check_system

  # OMNA_SOURCE overrides the pinned release with a git URL or a local path,
  # which is how we test an unreleased commit.
  SOURCE="${OMNA_SOURCE:-omna-plugin==$OMNA_VERSION}"

  # Issue 19 (2026-12-08): the install printed ~40 technical lines. They now go
  # to ~/.omna/install.log (shown only if something fails); the screen gets a
  # short plain welcome.
  mkdir -p "$HOME/.omna"
  FIRST_PATH="$PATH"      # what the person's own Terminal window can find
  LOG="$HOME/.omna/install.log"
  : > "$LOG"
  echo "Installing Omna..."

  if ! command -v uv >/dev/null 2>&1; then
    curl -LsSf "https://astral.sh/uv/${UV_VERSION}/install.sh" | sh >>"$LOG" 2>&1 || fail "could not install uv"
    export PATH="$HOME/.local/bin:$PATH"
    command -v uv >/dev/null 2>&1 || fail "could not install uv"      # no internet: `sh` got nothing, and ended well
  fi

  # Only uv's own Python: one the Mac already has (python.org, Homebrew) starts
  # another program in its place, and macOS then shows no menu bar icon.
  export UV_PYTHON_PREFERENCE=only-managed
  # --refresh-package: uv keeps the list of versions for 10 minutes, and would
  # say a release that just came out does not exist.
  uv tool install --force --python 3.12 --refresh-package omna-plugin --refresh-package omna-pii-mask \
    "$SOURCE" >>"$LOG" 2>&1 || fail "could not install the omna command"
  export PATH="$HOME/.local/bin:$PATH"

  if [ -n "$ORG" ] || [ -n "$DEPT" ]; then
    omna enroll ${ORG:+--org "$ORG"} ${DEPT:+--dept "$DEPT"} >>"$LOG" 2>&1 || fail "could not save the company tags"
  fi

  # Linux has no password step and no system-wide setup: say only what is true there (B26).
  if [ "$(uname -s)" = "Darwin" ]; then
    SAYS_THIS="this Mac"
  else
    SAYS_THIS="this computer"
  fi
  WELCOME=""
  if [ "${OMNA_NO_INIT:-}" = "" ]; then
    if [ "$SAYS_THIS" = "this Mac" ]; then
      echo "Your Mac will ask for your password once, so Omna can check what this Mac sends to AI apps."
    fi
    echo "(The exact steps are written to $LOG.)"
    INIT_OUT="$HOME/.omna/init.out"
    if omna init >"$INIT_OUT" 2>&1; then INIT_RC=0; else INIT_RC=1; fi
    cat "$INIT_OUT" >>"$LOG"
    # Row 37: what `omna init` asks the person to do and its warnings stay on
    # the screen. "Reopen Chrome" and "restart Claude Code" are said by the
    # welcome screen below, under "to do once", only when init asked for them.
    SAY=$(grep -E 'WARNING|NOT |Restart your|reopen|Terminal' "$INIT_OUT" || true)
    rm -f "$INIT_OUT"
    if [ "$INIT_RC" != 0 ]; then
      [ -n "$SAY" ] || fail "setup did not finish"
      echo "$SAY" >&2
      echo "If that does not help, write to us at omna.dev/feedback." >&2
      exit 1
    fi
    case "$SAY" in *reopen*) WELCOME="$WELCOME --chrome" ;; esac
    case "$SAY" in *"Restart your"*) WELCOME="$WELCOME --claude-code" ;; esac
    SAY=$(printf '%s\n' "$SAY" | grep -vE 'Restart your|reopen' || true)
    [ -z "$SAY" ] || echo "$SAY"
    omna ensure >>"$LOG" 2>&1 || true
  fi
  if ! (PATH="$FIRST_PATH"; command -v omna) >/dev/null 2>&1; then
    uv tool update-shell >>"$LOG" 2>&1 || true
    WELCOME="$WELCOME --new-window"
  fi
  # A company's install line (omna.dev/console). A wrong key never undoes the
  # install: Omna works, and the screen says why this computer did not join.
  if [ -n "$KEY" ]; then
    omna enroll --key "$KEY" --team "$TEAM" --service "$SERVICE" --service-key "$SERVICE_KEY" || true
  fi
  # The welcome screen (owner approved 2026-12-25): printed by the program, so
  # its 9 commands are the same list `omna help` prints. Colours and moving
  # numbers on a screen; plain text when the output is saved or piped.
  # shellcheck disable=SC2086
  omna welcome $WELCOME || echo "Omna is installed. All commands: omna help"
}

# Item 69: on an older system Omna installs and then cannot start, so say it before
# anything is installed. A version that cannot be read never stops the install.
check_system() {
  case "$(uname -s)" in
    Darwin)
      # In a Terminal opened with Rosetta an Apple Silicon Mac answers x86_64 too.
      if [ "$(uname -m)" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" != 1 ]; then
        unsupported "this Mac has an Intel processor, and Omna needs Apple Silicon (M1 or newer)."
      fi
      HAVE=$(sw_vers -productVersion 2>/dev/null) || HAVE=""
      [ "$HAVE" != 10.16 ] || HAVE=""       # what a newer macOS tells old programs
      if older "$HAVE" 13 0; then unsupported "this Mac has macOS $HAVE, which is too old for Omna."; fi ;;
    Linux)
      HAVE=$(getconf GNU_LIBC_VERSION 2>/dev/null) || HAVE=""       # "glibc 2.39"
      case "$HAVE" in
        "glibc "*) HAVE=${HAVE#glibc } ;;
        *) SAID=$(ldd --version 2>&1) || true       # "ldd (Ubuntu GLIBC 2.39-0ubuntu8) 2.39"
           case "$SAID" in *musl*) unsupported "this Linux uses musl (as Alpine does), and Omna needs glibc." ;; esac
           HAVE=$(printf '%s\n' "$SAID" | sed -n '1s/^ldd (.*) \([0-9][0-9.]*\)$/\1/p') ;;
      esac
      if older "$HAVE" 2 38; then unsupported "this Linux is too old for Omna (it has glibc $HAVE)."; fi ;;
    MINGW*|MSYS*|CYGWIN*) unsupported "Omna does not run on Windows itself, only inside WSL." ;;
  esac
}

# older 2.35 2 38: is the version in $1 older than 2.38? No when it is not a plain version number.
older() {
  case "$1" in ""|.*|*..*|*[!0-9.]*) return 1 ;; esac
  MAJOR=${1%%.*}
  MINOR=${1#"$MAJOR"}; MINOR=${MINOR#.}; MINOR=${MINOR%%.*}
  [ "$MAJOR" -lt "$2" ] || { [ "$MAJOR" -eq "$2" ] && [ "${MINOR:-0}" -lt "$3" ]; }
}

unsupported() {
  echo "omna: $1 Nothing was changed." >&2
  echo "Omna works on an Apple Silicon Mac with macOS 13 or newer, on Ubuntu 24.04 or newer (any Linux with glibc 2.38 or newer), and on Windows inside WSL." >&2
  exit 1
}

fail() {
  echo "omna: $1. What happened, from $LOG:" >&2
  tail -n 15 "$LOG" >&2
  echo "Run the install line again, or write to us at omna.dev/feedback." >&2
  exit 1
}

main "$@"
