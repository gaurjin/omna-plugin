"""The look of every screen `omna` prints (owner 2026-12-25: every command as
easy to read as the welcome screen).

One block per topic with an empty line between them, a coloured mark in front
of what is true now, plain words under it, and every command to type in blue.
Colours only on a real screen: saved to a file or piped it is plain text
(``PLAIN=1`` forces that). Nothing is wider than 80 characters.

In the text, a command goes between backticks: `omna status`. They are not
printed; the command gets its colour and is never cut across two lines.
"""

from __future__ import annotations

import os
import re
import sys
import textwrap

WIDTH = 80
_COMMAND = re.compile(r"`([^`\n]+)`")
_HARD = "\x00"          # stands in for a space that must not become a line break


def fancy(out) -> bool:
    return out.isatty() and not os.environ.get("PLAIN")


def colours(on: bool) -> tuple[str, ...]:
    """bold, green, cyan, yellow, red, underline, dim, back to normal."""
    return (("\033[1m", "\033[32m", "\033[36m", "\033[33m", "\033[31m", "\033[4m", "\033[2m", "\033[0m")
            if on else ("",) * 8)


class Screen:
    """Collects the blocks of one screen; ``show`` prints them."""

    def __init__(self, out=None, wrap: bool = True) -> None:
        self.out = out or sys.stdout
        self.fancy = fancy(self.out)
        self.wrap = wrap                # False: one fact stays one line (the install script picks lines out)
        (self.B, self.G, self.C, self.Y, self.X, self.U, self.D, self.R) = colours(self.fancy)
        self.lines: list[str] = []

    # ---- one line of text

    def _paint(self, text: str) -> str:
        return _COMMAND.sub(lambda m: f"{self.C}{m[1]}{self.R}", text).replace(_HARD, " ")

    def _put(self, text: str, indent: int, first: str = "") -> None:
        """``text`` after ``first`` (already ``indent`` wide), wrapped under itself."""
        text = _COMMAND.sub(lambda m: "`" + m[1].replace(" ", _HARD) + "`", str(text))
        if self.wrap:
            rows = textwrap.wrap(text, WIDTH - indent, break_long_words=False, break_on_hyphens=False) or [""]
        else:
            rows = [text]
        for i, row in enumerate(rows):
            lead = first if first and i == 0 else " " * indent
            self.lines.append((lead + self._paint(row)).rstrip())

    # ---- blocks

    def gap(self) -> "Screen":
        if self.lines and self.lines[-1]:
            self.lines.append("")
        return self

    def _block(self, mark: str, colour: str, title: str, under: tuple) -> "Screen":
        self.gap()
        first, indent = (f"  {colour}{mark}{self.R} ", 4) if mark else ("  ", 2)
        rows = textwrap.wrap(title, WIDTH - indent, break_long_words=False, break_on_hyphens=False) if self.wrap else [title]
        for i, row in enumerate(rows):
            self.lines.append(f"{first if i == 0 else ' ' * indent}{self.B}{row}{self.R}")
        return self.under(*under)

    def ok(self, title: str, *under: str) -> "Screen":
        return self._block("✓", self.G, title, under)

    def off(self, title: str, *under: str) -> "Screen":
        return self._block("○", self.D, title, under)

    def bad(self, title: str, *under: str) -> "Screen":
        return self._block("✗", self.X, title, under)

    def note(self, title: str, *under: str) -> "Screen":
        return self._block("!", self.Y, title, under)

    def topic(self, title: str, *under: str) -> "Screen":
        return self._block("", "", title, under)

    def alarm(self, title: str, more: str = "") -> "Screen":
        """The first line when masking is off: red, then plain."""
        self.gap()
        self.lines.append(f"  {self.X}{self.B}{title}{self.R}" + (f" {self.B}{more}{self.R}" if more else ""))
        return self

    def say(self, *text: str) -> "Screen":
        """A block of plain sentences."""
        self.gap()
        for t in text:
            self._put(t, 2)
        return self

    def under(self, *text: str) -> "Screen":
        """Lines under a title. Extra spaces in front of one push it in further."""
        for t in text:
            if not t:
                self.lines.append("")
                continue
            body = t.lstrip(" ")
            self._put(body, 6 + len(t) - len(body))
        return self

    def rows(self, pairs, width: int = 0, indent: int = 6, mark: str = "") -> "Screen":
        """Two columns; the second one wraps under itself (a new line in it starts a new row there)."""
        pairs = [(str(a), str(b)) for a, b in pairs]
        plain = [_COMMAND.sub(r"\1", a) for a, _ in pairs]
        width = max([width] + [len(p) + 2 for p in plain])
        for (a, b), p in zip(pairs, plain):
            first = " " * indent + (mark + " " if mark else "") + self._paint(a) + " " * (width - len(p))
            for part in b.split("\n"):
                self._put(part, indent + width + (2 if mark else 0), first)
                first = ""
        return self

    def columns(self, cells: list[str], last: str, colour: str = "") -> "Screen":
        """One line of a table: fixed cells, then a last one that wraps under itself."""
        lead = "  " + "".join(cells)
        at = len(self.lines)
        self._put(last, len(lead), lead)
        if colour:
            self.lines[at:] = [ln[:len(lead)] + colour + ln[len(lead):] + self.R for ln in self.lines[at:]]
        return self

    def commands(self, pairs, width: int = 25, indent: int = 6) -> "Screen":
        return self.rows([(f"`{c}`", what) for c, what in pairs], width, indent)

    def link(self, url: str) -> "Screen":
        """A link on its own line, never cut."""
        self.gap()
        self.lines.append(f"  {self.C}{self.U}{url}{self.R}")
        return self

    def grid(self, cells: list[str], columns: int = 3, indent: int = 10) -> "Screen":
        """Short facts side by side."""
        width = max((len(c) for c in cells), default=0) + 3
        columns = max(1, min(columns, (WIDTH - indent) // width))
        for i in range(0, len(cells), columns):
            self.lines.append((" " * indent + "".join(c.ljust(width) for c in cells[i:i + columns])).rstrip())
        return self

    def text(self) -> str:
        return "\n".join(["", *self.lines, ""]) if self.lines else ""

    def show(self) -> None:
        print(self.text(), file=self.out)
