"""One safety rule for every file, whatever its format (owner 2026-12-30): a file Omna
cannot check (too big, too slow, an error, a format it does not know) goes as it is, the
record says so, and Omna keeps working. The only exception is the constitution's: a file
in which Omna already read a SECRET is refused, never sent.

For files only, never for a typed message or an agent's conversation."""

from __future__ import annotations

import contextvars
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from types import CodeType, FunctionType, ModuleType
from typing import TypeVar

T = TypeVar("T")

MAX_BYTES = 100 * 1024 * 1024       # a file of any kind without a smaller limit of its own
MAX_OPENED = 200 * 1024 * 1024      # an office file once it is unzipped
MAX_PIXELS = 200_000_000            # a picture once it is opened (4 bytes each); the biggest phone photo fits
SECONDS = 60.0        # owner 2026-12-30


class TooBig(Exception):
    """Over one of the limits: not read."""


class TooSlow(Exception):
    """Not finished in SECONDS."""


@dataclass
class _Check:
    start: float
    until: float
    secret: bool = False            # a secret was read in this file
    done: object = None             # the finished answer, when only the look at what is left can be late


_now: contextvars.ContextVar[_Check | None] = contextvars.ContextVar("omna_file_check", default=None)


def step(secret: bool = False) -> None:
    """Between two pieces of work on a file: note a secret, and stop when the time is up."""
    check = _now.get()
    if check is None:
        return
    check.secret = check.secret or secret
    if time.monotonic() > check.until:
        raise TooSlow


def keep(answer: object) -> None:
    """The file is ready to go: when the time runs out from here on, this is the answer."""
    check = _now.get()
    if check is not None:
        check.done = answer


def late() -> bool | None:
    """Is a third of this file's time gone? None = not in a file."""
    check = _now.get()
    return None if check is None else time.monotonic() > check.start + (check.until - check.start) / 3


def run(work: Callable[[], T], seconds: float | None = None) -> tuple[T | None, Exception | None, bool]:
    """(answer, None, _), or (None, what went wrong, was a secret read). The work has a thread
    of its own: a file that hangs inside a system library then holds up nobody. An
    abandoned thread stops by itself at its next ``step``."""
    seconds = SECONDS if seconds is None else seconds
    now = time.monotonic()
    check = _Check(now, now + seconds)
    box: list = []

    def job() -> None:
        _now.set(check)
        try:
            box.append((work(), None))
        except Exception as e:  # noqa: BLE001 - every failure is the caller's to judge
            box.append((None, e))
    t = threading.Thread(target=contextvars.copy_context().run, args=(job,), daemon=True, name="omna-file")
    t.start()
    t.join(seconds + 1)
    out, error = box[0] if box else (None, TooSlow())
    if check.done is not None and isinstance(error, TooSlow):
        return check.done, None, check.secret       # type: ignore[return-value]
    return out, error, check.secret


def load_names(module: ModuleType) -> None:
    """Look up, once and now, every macOS name the functions of ``module`` use. PyObjC finds a
    name at its first use, and two threads asking for the same one at that moment get an error."""
    frameworks = [sys.modules[n] for n in ("Quartz", "Vision") if n in sys.modules]
    for f in list(vars(module).values()):
        if isinstance(f, FunctionType) and f.__module__ == module.__name__:
            codes = [f.__code__]
            for code in codes:
                codes += [c for c in code.co_consts if isinstance(c, CodeType)]
                for name in code.co_names:
                    if name.lstrip("k").startswith(("CG", "PDF", "VN")):
                        for framework in frameworks:
                            getattr(framework, name, None)
