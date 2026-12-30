"""Smart masking: which on-device model reads a text — chosen automatically.

Owner, 2026-11-01: people never pick a model; they only turn smart masking on
or off (`omna smart on|off`; OFF by default since 1.18, owner 2026-12-15: on
coding work nearly every smart catch was a code word, not a name).

- The compact model (open source, Apache-2.0, ~64 MB, ~300 MB of memory):
  fast (~15 ms a message); strong on ID numbers, addresses and links.
- The OpenAI privacy filter (~809 MB, ~2 GB of memory while running): best at
  names and anything written as a sentence; ~0.3–0.45 s a typed message.

Which run (``models_here()``):

- Every Mac/PC with smart masking on gets the compact model.
- The OpenAI privacy filter is OFF by default (owner 2026-11-22: speed and
  leaks are the two winning metrics; long pastes took 1.5–14 s with it and one
  long text pushed the service to 9.5 GB, #24). It is kept, never deleted:
  ``omna privacy-filter on`` turns it back on, and then it joins on machines
  with at least ``FULL_MODEL_MIN_RAM_GB`` of memory; there both read every
  text and their finds are merged (they leak less together — measured
  2026-11-01, numbers private, MASTER #141).
- Both download in the BACKGROUND (``start_downloads``): starting Omna never
  waits on a download. Until a model has arrived and passed its pinned-hash
  check it is not used — text gets fast masking (L1/L2) meanwhile.
- **Omna for Chrome** (``/omna/detect-l3``, it waits at send): both up to
  ``BOTH_UP_TO_CHARS``, the compact model alone above (64 KB ~2.5 s).
- **The curl command**: the same rule, on the WHOLE request (``request``).
  Found 2026-11-15: Claude Code's first request is ~100 pieces of text (its
  instructions, its tool list, the person's instruction files), and the
  OpenAI privacy filter costs ~80 ms a piece however short — 22.7 s with both
  models, 1.8 s with the compact model alone; Claude Code looked stuck. A
  short request (a chat message from a desktop app) still gets both.
"""

from __future__ import annotations

import contextlib
import contextvars
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import omna_pii_mask

from . import filecheck, receipts

# Omna for Chrome only: texts up to this many characters are read by both
# models, longer ones by the compact model alone. Measured 2026-11-01 (4 cores, real
# text): 8 KB = ~1.5 s with both; 64 KB = ~2.5 s with the compact model.
BOTH_UP_TO_CHARS = 8 * 1024

# The OpenAI privacy filter needs ~2 GB while running; below this much memory
# it would squeeze everything else on the machine.
FULL_MODEL_MIN_RAM_GB = 16

BOTH = "both"
COMPACT = "compact"
PRIVACY_FILTER = "privacy-filter"
# What a user reads (`omna verify-model`): each model by its publisher.
SHOWN_AS = {PRIVACY_FILTER: "openai-privacy-filter", COMPACT: "compact"}


# Set by ``request`` while one request is masked: True = a long request,
# read by the compact model alone.
_long_request: contextvars.ContextVar[bool] = contextvars.ContextVar("omna_long_request", default=False)


@contextlib.contextmanager
def request(chars: int):
    """While masking one request of ``chars`` characters of text: the
    compact model alone above ``BOTH_UP_TO_CHARS`` (see the top of this file)."""
    token = _long_request.set(chars > BOTH_UP_TO_CHARS)
    try:
        yield
    finally:
        _long_request.reset(token)


# Set by ``rules_only``: no smart model, fast masking (L1 + L2) only.
_rules_only: contextvars.ContextVar[bool] = contextvars.ContextVar("omna_rules_only", default=False)


@contextlib.contextmanager
def rules_only():
    """While masking text Omna cannot tell apart from the app's own notes:
    fast masking only (owner 2026-11-15)."""
    token = _rules_only.set(True)
    try:
        yield
    finally:
        _rules_only.reset(token)


# The longest text of a file for both models, and for the compact model.
FILE_BOTH_UP_TO_CHARS = 70_000
FILE_SMART_UP_TO_CHARS = 700_000


def for_text(text: str):
    """While masking ``text``. In a file, the models never use up the file's time (filecheck.py):
    a longer text gets the compact model alone or fast masking, and so does the rest of a
    file that already took a third of its time."""
    late = filecheck.late()
    if late is None or not late and len(text) <= FILE_BOTH_UP_TO_CHARS:
        return contextlib.nullcontext()
    return rules_only() if late or len(text) > FILE_SMART_UP_TO_CHARS else request(len(text))


_ready = {"compact": threading.Event(), "privacy-filter": threading.Event()}
_failed: dict[str, str] = {}


def ram_gb() -> float:
    """This machine's memory in GB (``OMNA_RAM_GB`` overrides, for tests)."""
    if os.environ.get("OMNA_RAM_GB"):
        return float(os.environ["OMNA_RAM_GB"])
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=5)
            return int(out.stdout.strip()) / 2**30
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30
    except Exception:
        return 0.0


_PF_SEEN: list = [None, False]   # (settings file date, privacy filter on?)


def privacy_filter_on() -> bool:
    """Has the person turned the OpenAI privacy filter on (``omna
    privacy-filter on``)? Off by default. Re-read only when the settings file
    changes: this runs for every message."""
    from . import config
    from .policy import Policy

    try:
        stamp = config.policy_path().stat().st_mtime_ns
    except OSError:
        stamp = 0
    if _PF_SEEN[0] != (str(config.policy_path()), stamp):
        _PF_SEEN[:] = [(str(config.policy_path()), stamp), Policy.load().privacy_filter == "on"]
    return _PF_SEEN[1]


def full_model_fits() -> bool:
    """Does the OpenAI privacy filter join on this machine?"""
    return ram_gb() >= FULL_MODEL_MIN_RAM_GB


def models_here() -> list[str]:
    """The smart models this machine runs, in download order (compact first)."""
    return [COMPACT, PRIVACY_FILTER] if privacy_filter_on() and full_model_fits() else [COMPACT]


def ready_models() -> list[str]:
    """The models downloaded and hash-checked so far, this run."""
    return [m for m in models_here() if _ready[m].is_set()]


def failed_models() -> dict[str, str]:
    """Models whose download failed this run and are still not ready, by their
    shown name → the reason (Muse QA B4: status used to say "on" regardless)."""
    return {SHOWN_AS[m]: e for m, e in _failed.items() if not _ready[m].is_set()}


def _choice(chrome_text: str | None = None) -> str | None:
    """The engine's smart_model value for a text, or None = no model ready yet."""
    ready = ready_models()
    if not ready or (chrome_text is None and _rules_only.get()):
        return None
    if ready == [COMPACT]:
        return COMPACT
    if PRIVACY_FILTER in ready and COMPACT not in ready:
        return PRIVACY_FILTER
    if chrome_text is not None and len(chrome_text) > BOTH_UP_TO_CHARS:
        return COMPACT
    if chrome_text is None and _long_request.get():
        return COMPACT
    return BOTH


def mode(smart: bool) -> str:
    """Which masking a request really gets right now, for the record:
    "smart" (rules + an on-device model), "fast" (rules only, by choice) or
    "fast-smart-not-ready" (smart is on, but its model has not arrived yet,
    so the rules ran alone — this used to happen without a word anywhere:
    security review 2026-11-11)."""
    if not smart:
        return "fast"
    return "smart" if _choice() is not None else "fast-smart-not-ready"


def model_now(smart: bool) -> str | None:
    """Which smart model ``mask`` would use right now (None = rules only):
    part of a cached answer's key, so a long request's compact-only answer is
    never reused for a short one."""
    return _choice() if smart else None


class EngineCrashed(ValueError):
    """The masking engine itself crashed. Its crash arrives as pyo3's
    ``PanicException`` — a ``BaseException``, so ``except Exception`` misses
    it and mitmproxy forwarded the ORIGINAL request (security review
    2026-11-06). Raised as a ``ValueError`` so every refusal path catches it:
    refused, never sent unmasked."""


def _guard(call):
    try:
        return call()
    except BaseException as e:  # noqa: BLE001 — only the engine's own crash is converted
        if type(e).__name__ == "PanicException":
            # No message and no chained cause: a Rust panic message can quote
            # the text being masked ("…out of bounds of `<text>`"), and the
            # refusal path logs the error — never put user text in a log.
            raise EngineCrashed("masking engine crashed") from None
        raise


_FINGERPRINT: list[str] = []


def engine_fingerprint() -> str:
    """The masking engine's (omna-pii-mask) build fingerprint, for records."""
    if not _FINGERPRINT:
        try:
            _FINGERPRINT.append(str(_guard(lambda: omna_pii_mask.mask("omna"))["engine_fingerprint"]))
        except (KeyError, TypeError, RuntimeError, ValueError):
            _FINGERPRINT.append(omna_pii_mask.version())
    return _FINGERPRINT[0]


def model_for_chrome(text: str) -> str | None:
    """Omna for Chrome: both models for a short text, the compact model for a long one."""
    return _choice(text)


# Owner item 48 (2026-12-09): everything Omna makes lives in ONE folder,
# config.home() (~/.omna). The masking engine (omna-pii-mask) keeps its smart
# models in the Mac's cache folder unless told otherwise; it reads these two
# settings each time it loads a model (omna-core-py lib.rs ``model_dir``).
MODEL_VARS = {"OMNA_KIJI_MODEL_DIR": "kiji-pii", "OMNA_MODEL_DIR": "privacy-filter"}
_SET_BY_US: dict[str, str] = {}
_FOLDER_DONE: list[str] = []
_FOLDER_LOCK = threading.Lock()


def old_model_caches() -> list[Path]:
    """Where the masking engine put the models before (macOS, then Linux)."""
    xdg = os.environ.get("XDG_CACHE_HOME")
    return [Path.home() / "Library" / "Caches" / "omna", (Path(xdg) if xdg else Path.home() / ".cache") / "omna"]


def models_dir() -> Path:
    from . import config
    return config.home() / "models"


def use_omna_folder() -> None:
    """Point the masking engine at ~/.omna/models/{kiji-pii,privacy-filter},
    before it first loads a model, in every process that masks. A model
    already downloaded to the old cache folder is MOVED there once — never
    downloaded again. A folder the person set themselves is left alone."""
    home = str(models_dir())
    if _FOLDER_DONE == [home]:
        return
    with _FOLDER_LOCK:
        if _FOLDER_DONE != [home]:
            _use_folder(home)


def _use_folder(home: str) -> None:
    for var, name in MODEL_VARS.items():
        current = os.environ.get(var)
        if current and _SET_BY_US.get(var) != current:
            continue                                  # the person's own choice
        new = models_dir() / name
        if not new.exists():
            for old in old_model_caches():
                if (old / name).is_dir():
                    try:
                        new.parent.mkdir(parents=True, exist_ok=True)
                        shutil.move(str(old / name), str(new))
                    except OSError:
                        pass                          # the engine downloads it again; masking never waits
                    break
        os.environ[var] = str(new)
        _SET_BY_US[var] = str(new)
    for old in old_model_caches():
        try:
            old.rmdir()                               # only when nothing else is left in it
        except OSError:
            pass
    _FOLDER_DONE[:] = [home]


def mask(text: str, smart: bool, ruleset: str | None = None) -> dict:
    """omna_pii_mask.mask for the curl command's doors, with this machine's models."""
    use_omna_folder()
    which = _choice() if smart else None
    key = receipts.fingerprint_key()
    if which is None:
        return _guard(lambda: omna_pii_mask.mask(text, model=False, ruleset=ruleset, audit_key=key))
    return _guard(lambda: omna_pii_mask.mask(text, model=True, ruleset=ruleset, smart_model=which, audit_key=key))


CAN_DETECT_FOR_CHROME = hasattr(omna_pii_mask, "detect_for_chrome")


def detect_for_chrome(text: str, ruleset: str) -> str:
    return _guard(lambda: omna_pii_mask.detect_for_chrome(text, ruleset, receipts.fingerprint_key()))


def detect(text: str, smart: bool, ruleset: str | None = None, for_chrome: bool = False) -> list[dict]:
    """omna_pii_mask.detect with this machine's models; ``for_chrome`` uses
    the size rule (the compact model alone above BOTH_UP_TO_CHARS)."""
    use_omna_folder()
    which = (_choice(text) if for_chrome else _choice()) if smart else None
    key = receipts.fingerprint_key()
    if which is None:
        return _guard(lambda: omna_pii_mask.detect(text, model=False, ruleset=ruleset, audit_key=key))
    return _guard(lambda: omna_pii_mask.detect(text, model=True, ruleset=ruleset, smart_model=which, audit_key=key))


def download_models() -> None:
    """Fetch this machine's smart models now, compact first. Each file is
    checked against its pinned fingerprint; a model counts as ready only after."""
    use_omna_folder()
    for name in models_here():
        try:
            omna_pii_mask.download_model(smart_model=name)
            _ready[name].set()
            _failed.pop(name, None)
        except Exception as e:  # offline, disk full, hash mismatch: stay on what is ready
            _failed[name] = str(e)
            print(f"omna: smart model {SHOWN_AS[name]} not available yet ({e}); "
                  "masking continues without it", file=sys.stderr, flush=True)


def start_downloads() -> threading.Thread:
    """``download_models`` in the background: starting Omna never waits on it."""
    t = threading.Thread(target=download_models, name="omna-smart-models", daemon=True)
    t.start()
    return t


def verify_models() -> list[dict]:
    """Every smart-model file re-hashed against its pinned fingerprint, both models."""
    use_omna_folder()
    rows = []
    for name in (PRIVACY_FILTER, COMPACT):
        for r in omna_pii_mask.verify_model(smart_model=name):
            rows.append({**r, "model": SHOWN_AS[name]})
    return rows
