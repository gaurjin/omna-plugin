"""Values written in a disguise: one character at a time, backwards, as hex.

Found 2026-11-15 (Claude Code 2.1.325 through the curl command 0.6.21): the
agent saw an email's stand-in in a file, decided something was hiding it, and read
the file again with ``od -c`` — one character at a time::

    0000000   C   U   S   T   O   M   E   R   _   E   M   A   I   L   =   j
    0000020   a   n   e   .   d   o   e   @   e   x   a   m   p   l   e   .

Masking reads words, so ``j a n e . d o e @ …`` was not an email, and the
real email and password went to the AI. An agent can be talked into the same
thing by a poisoned file. Two steps close it:

1. **Learn.** Text that looks like a character dump or a hex dump is turned
   back into plain text and masked (``views``), so whatever it hides becomes a
   value Omna knows.
2. **Find.** Every value Omna knows is looked for in the text in each
   disguise — spread out (spaces, line breaks, dump offsets between its
   characters), backwards, as hex, web-encoded — and replaced by its stand-in
   (``find``).

What this does NOT catch: a disguise Omna has no reader for (a cipher, a
value split by the agent's own code in some other way), base64 shorter than
the blob size ``body.py`` already opens, and ``od -x`` (bytes printed in
swapped pairs: the values it hides are learned, but that form is not
rewritten). That limit is stated in the
README, not hidden.
"""

from __future__ import annotations

import binascii
import functools
import re
from itertools import islice
from urllib.parse import quote

MIN_LEN = 6   # shorter values ("Ann", "212") would match by chance

# Between two characters of a spread-out value: spaces, a line break, and the
# offset a dump prints at the start of each line ("0000020", "00000010:").
# The gap is required: a value written normally is the masking engine's
# business, and it may have been left on purpose (``omna allow``, a category
# switched off).
_SEP = r"(?:[ \t]*\r?\n[ \t]*(?:[0-9a-fA-F]{6,8}:?)?[ \t]*|[ \t]+)"
# Between two hex pairs of a hex dump: the same, plus the text column xxd and
# hexdump -C print at the end of each line ("  # Settings for t", "|he bil|").
_HEX_SEP = r"(?:[ \t]*(?:(?:[ \t]{2}[^\n]{1,24})?\r?\n[ \t]*(?:[0-9a-fA-F]{6,8}:?)?)?[ \t]*)"
_OFFSET_LINE = re.compile(r"(?m)^[0-9a-fA-F]{6,8}:?")
_WS = re.compile(r"\s+")
_URL_CODE = re.compile(r"%[0-9A-Fa-f]{2}")
_HEX_RUN = re.compile(r"[0-9a-f]{%d,}" % (2 * MIN_LEN))


def _heads_in(text: str, heads: set[str], size: int) -> set[str]:
    """Which of ``heads`` (each ``size`` long) are in ``text``: one walk over the text, however many heads."""
    return heads.intersection(text[i:i + size] for i in range(len(text) - size + 1))

# A character dump: most whitespace-separated items are single characters
# (od -c prints "\n" for a line break, so two-character escapes count too).
_ITEM = re.compile(r"\S+")
_ESCAPES = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\0": ""}
# A hex dump line: an offset, then groups of hex digits (xxd, od -x, hexdump).
_ROW = re.compile(r"[ \t]*[0-9a-fA-F]{6,8}:?((?:[ \t]+[0-9a-fA-F]{2,8})+)")
_HEX_LINE = re.compile(r"(?m)^(?:[0-9a-fA-F]{6,8}:?)?((?:[ \t]+[0-9a-fA-F]{2,8}){4,})")


# Cheap gates, run before any per-value search. Ordinary prose and code have
# neither, so the slow searches only run on a dump (speed check 2026-11-15:
# 600 known values against a 73 KB Claude Code request took seconds without
# them).
_SPREAD_GATE = re.compile(r"(?<!\S)\S(?:" + _SEP + r"\S(?!\S)){5}")


def _char_dump(text: str) -> str | None:
    body = _OFFSET_LINE.sub("", text)
    items = _ITEM.findall(body)
    if len(items) < 24:
        return None
    single = sum(1 for it in items if len(it) == 1 or it in _ESCAPES)
    if single < 0.8 * len(items):
        return None
    # od -c marks a space with a wider gap: three or more spaces between two
    # items where one character sits in four columns. Keep it as one space.
    out = []
    for line in body.splitlines():
        for gap, item in re.findall(r"([ \t]*)(\S+)", line):
            if len(gap) >= 7:
                out.append(" ")
            out.append(_ESCAPES.get(item, item if len(item) == 1 else " " + item + " "))
    return "".join(out)


def _hex_dump(text: str) -> str | None:
    rows = []
    for line in text.splitlines():
        m = _ROW.match(line)
        if not m:
            continue
        digits = ""
        for g in m.group(1).split():          # at most 16 bytes a line: the
            if len(digits) + len(g) > 32:     # text column is never read as hex
                break
            digits += g
        if digits:
            rows.append((m.group(1), digits))
    if sum(1 for _, d in rows if len(d) >= 8) < 2:
        return None
    digits = "".join(d for _, d in rows)
    if len(digits) % 2:
        digits = digits[:-1]
    try:
        raw = binascii.unhexlify(digits)
    except (binascii.Error, ValueError):
        return None
    # od -x and plain hexdump print 2-byte words in this Mac's (little-endian)
    # order: 4-digit groups and no ":" after the offset. xxd also prints
    # 4-digit groups, but in file order, with "offset:".
    words = all(len(g) == 4 for r, _ in rows for g in r.split()[:8])
    if words and not re.search(r"(?m)^[0-9a-fA-F]{6,8}:", text):
        raw = b"".join(raw[i:i + 2][::-1] for i in range(0, len(raw), 2))
    return raw.decode("utf-8", "ignore")


# One line of a hex dump (xxd, hexdump -C, od -x, hexdump): an offset, groups
# of hex digits, maybe the text column. The last line may hold only an offset.
_DUMP_LINE = re.compile(r"[0-9a-fA-F]{6,8}:?(?:[ \t]+[0-9a-fA-F]{2,8})+(?:[ \t]{2,}[^\n]*)?[ \t]*|[0-9a-fA-F]{6,8}:?[ \t]*")
_HEX_GROUP = re.compile(r"[ \t][0-9a-fA-F]{2,8}(?=[ \t]|$)")
NOTE = "(Omna: this hex dump held private values, so it is shown as its text, masked.)\n"


def dump_blocks(text: str) -> list[tuple[int, int]]:
    """Where hex dumps sit in ``text``: runs of dump lines, at least two of
    them full (four groups or more)."""
    blocks, run, full, pos = [], None, 0, 0
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        if _DUMP_LINE.fullmatch(body):
            if run is None:
                run, full = [pos, pos + len(line)], 0
            run[1] = pos + len(line)
            full += len(_HEX_GROUP.findall(body)) >= 4
        else:
            if run is not None and full >= 2:
                blocks.append(tuple(run))
            run = None
        pos += len(line)
    if run is not None and full >= 2:
        blocks.append(tuple(run))
    return blocks


def rewrite_dumps(text: str, mask) -> tuple[str, list]:
    """Each hex dump that hides a private value becomes its own text, masked.

    A hex dump repeats the bytes as text in a side column, cut every 16 bytes,
    so a value shows there in pieces no search can name, and the masking
    engine reads runs of hex digits as bank and phone numbers (2026-11-15,
    live: xxd and hexdump -C of config.txt). The decoded text is masked
    whole instead. A dump with nothing private is left exactly as it is.
    ``mask(text)`` returns a MaskResult; the results used are returned."""
    used = []
    for start, end in reversed(dump_blocks(text)):
        plain = _hex_dump(text[start:end])
        if not plain or not plain.strip():
            continue
        r = mask(plain)
        if r.masked == plain:
            continue
        used.append(r)
        tail = "\n" if text[start:end].endswith("\n") else ""
        text = text[:start] + NOTE + r.masked.rstrip("\n") + tail + text[end:]
    return text, used


def views(text: str) -> list[str]:
    """Plain-text readings of a dump in ``text``, for masking to learn from."""
    if not _SPREAD_GATE.search(text) and len(_HEX_LINE.findall(text)) < 2:
        return []
    out = []
    for read in (_char_dump, _hex_dump):
        v = read(text)
        if v and v.strip():
            out.append(v)
    return out


def _spread(chars: list[str]) -> str:
    return _SEP.join(chars)




class _Entry:
    """Short strings only — no compiled patterns (issue 2, see ``_rx``)."""
    __slots__ = ("stand_in", "size", "core", "back", "enc", "enc_bits", "hex_plain")

    def __init__(self, value: str, stand_in: str) -> None:
        core = _WS.sub("", value)
        self.stand_in = stand_in
        self.size = len(value)
        self.core = core
        self.back = core[::-1]
        enc = quote(value, safe="")
        self.enc = (enc, enc.lower()) if enc != value else ()
        at = max(0, enc.find("%") - 3)
        self.enc_bits = tuple(x[at:at + MIN_LEN] for x in self.enc)     # the piece around its first %XX
        self.hex_plain = value.encode("utf-8").hex()


# ---------------------------------------------------------------- memory (issue 2)
# Until 2026-12-06 every known value kept three compiled patterns (~49 KB) for
# as long as Omna ran: 3,000 values = 147 MB, and the service grew all day
# (518 -> 1,181 MB in 2 hours of real use). Now a value keeps short strings;
# its pattern is built only when a text could really hold it in disguise, and
# only the last few patterns are kept (``_rx``).
#
# "Could really hold it" is EXACT, never a guess (#24 try 2 guessed and
# leaked): a spread-out value is its characters with one ``_SEP`` between each
# two, so every two neighbouring characters must appear in the text with one
# ``_SEP`` between them. ``_spread_pairs`` lists every such pair the text has
# (every way ``_SEP`` can match), so a value missing one pair cannot match its
# pattern. The same for hex: every two neighbouring bytes of the value must
# appear as hex pairs joined by one ``_HEX_SEP`` (``_hex_pairs``). When all
# pairs are there, the same pattern as before decides.

_BLANK = " \t"
_HEXCH = frozenset("0123456789abcdefABCDEF")
_GAP = re.compile(r"[ \t\r\n]+")


@functools.lru_cache(maxsize=96)
def _rx(kind: str, key: str) -> "re.Pattern[str]":
    if kind == "spread":
        chars = [re.escape(c) for c in key]
        return re.compile(f"{_spread(chars)}|{_spread(chars[::-1])}")
    pairs = [f"(?i:{key[i:i + 2]})" for i in range(0, len(key), 2)]
    return re.compile((r"\s*" if kind == "hex_run" else _HEX_SEP).join(pairs))


def _skip_blank(text: str, k: int) -> int:
    n = len(text)
    while k < n and text[k] in _BLANK:
        k += 1
    return k


def _after_newline(text: str, nl: int) -> list[int]:
    """Where the next item can start after the line break at ``nl``: blanks,
    an optional dump offset (6-8 hex digits, optional ":"), blanks."""
    p = _skip_blank(text, nl + 1)
    out = [p]
    k, n = p, len(text)
    while k < n and k - p < 8 and text[k] in _HEXCH:
        k += 1
    for e in range(p + 6, k + 1):
        out.append(_skip_blank(text, e))
        if e < n and text[e] == ":":
            out.append(_skip_blank(text, e + 1))
    return out


def _spread_pairs(text: str) -> tuple[set[str], set[str]]:
    """Every two characters the text has with exactly one ``_SEP`` between them
    (and every four in a row: see ``_grams``)."""
    links: list[tuple[int, int]] = []
    n = len(text)
    for m in _GAP.finditer(text):
        e = m.start()
        if e == 0:
            continue
        a = text[e - 1]
        k = _skip_blank(text, e)
        if e < k < n:                              # [ \t]+
            links.append((e - 1, k))
        if k < n and text[k] == "\r":
            k += 1
        if k < n and text[k] == "\n":              # [ \t]*\r?\n[ \t]*(offset)?[ \t]*
            for j in _after_newline(text, k):
                if j < n:
                    links.append((e - 1, j))
    return _grams(links, lambda i: text[i])


def _to_newline_ok(text: str, e: int, nl: int) -> bool:
    """Does ``text[e:nl]`` fully match ``[ \\t]*(?:[ \\t]{2}[^\\n]{1,24})?\\r?``?"""
    lead = _skip_blank(text, e) - e
    ends = (nl, nl - 1) if nl - 1 >= e and text[nl - 1] == "\r" else (nl,)
    for end in ends:
        size = end - e
        if lead >= size or (lead >= 2 and size - lead <= 24):
            return True
    return False


def _hex_pairs(text: str) -> tuple[set[str], set[str]]:
    """Every two hex pairs (lower case) with exactly one ``_HEX_SEP`` between them
    (and every four in a row: see ``_grams``)."""
    links: list[tuple[int, int]] = []
    n = len(text)
    after_nl: dict[int, list[int]] = {}
    for i in range(n - 1):
        if text[i] not in _HEXCH or text[i + 1] not in _HEXCH:
            continue
        a = text[i:i + 2].lower()
        e = i + 2
        starts = [_skip_blank(text, e)]
        nl = text.find("\n", e)
        if nl != -1 and _to_newline_ok(text, e, nl):
            if nl not in after_nl:
                after_nl[nl] = _after_newline(text, nl)
            starts += after_nl[nl]
        for j in starts:
            if j + 1 < n and text[j] in _HEXCH and text[j + 1] in _HEXCH:
                links.append((i, j))
    return _grams(links, lambda i: text[i:i + 2].lower())


_NO_GRAMS: tuple[set[str], set[str]] = (set(), set())


def _grams(links: list[tuple[int, int]], item) -> tuple[set[str], set[str]]:
    """From "the item at position i can be followed by the item at j": every
    two items that can follow each other, and every four. A match is a chain
    of such links, so a value whose pairs (or fours) are not all here is not
    in the text. Pairs alone said "maybe" for nearly every value next to a
    big hex dump of ordinary text, and each "maybe" builds a pattern
    (reviewer 2026-12-06: 100 values in a dump took 4 s)."""
    after: dict[int, list[int]] = {}
    for i, j in links:
        after.setdefault(i, []).append(j)
    pairs = {item(i) + item(j) for i, j in links}
    fours = {item(i) + item(j) + item(k) + item(m)
             for i, js in after.items() for j in js for k in after.get(j, ()) for m in after.get(k, ())}
    return pairs, fours


def _all_in(grams: tuple[set[str], set[str]], s: str, step: int) -> bool:
    """Every two neighbouring items of ``s`` (items ``step`` long) are in the
    pairs, and every four in a row in the fours."""
    pairs, fours = grams
    return (all(s[i:i + 2 * step] in pairs for i in range(0, len(s) - step, step))
            and all(s[i:i + 4 * step] in fours for i in range(0, len(s) - 3 * step, step)))


class Finder:
    """Every known value's disguises. Keeps short strings per value only."""

    def __init__(self) -> None:
        self._key: tuple[int, int, int] | None = None
        self._known: dict[str, str] | None = None
        self._read = 0          # how many of ``_known`` are in ``_entries``
        # (entries, first characters backwards, first characters as hex, web-encoded pieces).
        # Always replaced in one go: another thread may be searching (``find``).
        self._book: tuple[dict[str, _Entry], set[str], set[str], set[str]] = ({}, set(), set(), set())

    def compile(self, known: dict[str, str], version: tuple[int, int, int]) -> None:
        """``known``: real value -> its stand-in. The same dict again = only new values
        at its end (``MaskingSession._spreading``), so only those are read."""
        if version == self._key:
            return
        old, same = self._book[0], known is self._known
        entries, backs, hexes, encs = book = self._book if same else ({}, set(), set(), set())
        for v in reversed(list(islice(reversed(known), len(known) - (self._read if same else 0)))):
            if len(_WS.sub("", v)) >= MIN_LEN:
                e = entries[v] = old.get(v) or _Entry(v, known[v])
                backs.add(e.back[:MIN_LEN])
                hexes.add(e.hex_plain[:2 * MIN_LEN])
                encs.update(e.enc_bits)
        self._book = book
        self._known, self._read, self._key = known, len(known), version

    def find(self, text: str, own=None) -> tuple[str, list[str]]:
        """``text`` with every disguised known value replaced; the stand-ins used.

        ``own(text, s)``: True when ``s`` is, in ``text``, a value of its own that
        the masking engine finds (review 2026-12-12 B02: 219099999 and its
        reverse 999990912 are two people's numbers, not one number written
        backwards). Only asked for the backwards form, only when it is there."""
        entries, all_backs, all_hexes, all_encs = self._book
        if not entries or len(text) < MIN_LEN:
            return text, []

        def hexes_in(flat: str) -> set[str]:
            return set().union(*(_heads_in(m.group(0), all_hexes, 2 * MIN_LEN) for m in _HEX_RUN.finditer(flat)))

        used: list[str] = []
        url = _URL_CODE.search(text) is not None
        spread = _SPREAD_GATE.search(text) is not None
        dump = len(_HEX_LINE.findall(text)) >= 2
        flat = _WS.sub("", text).lower()
        # A value whose first characters are nowhere in the text cannot be in it. Asked once
        # for all values, not once per value: a big table has thousands.
        backs, hexes = _heads_in(text, all_backs, MIN_LEN), set() if dump else hexes_in(flat)
        encs = _heads_in(text, all_encs, MIN_LEN) if url else set()
        if not (backs or hexes or encs or spread or dump):
            return text, []
        sp = _spread_pairs(text) if spread else _NO_GRAMS
        hp = _hex_pairs(text) if dump else _NO_GRAMS
        stale = False                           # lists made before the last change
        # Longest first, so a value that contains another is replaced whole.
        for e in sorted(list(entries.values()), key=lambda e: -e.size):
            before = text
            if e.hex_plain[:2 * MIN_LEN] in hexes and e.hex_plain in flat:       # hex in one run (xxd -p wraps lines)
                text, n = _rx("hex_run", e.hex_plain).subn(e.stand_in, text)
                used += [e.stand_in] * n
                flat = _WS.sub("", text).lower()
                hexes = hexes_in(flat)
            if text is not before:
                backs, encs = _heads_in(text, all_backs, MIN_LEN), _heads_in(text, all_encs, MIN_LEN)
            if e.back[:MIN_LEN] in backs and e.back in text and e.back != e.core and not (own and own(text, e.back)):
                used += [e.stand_in] * text.count(e.back)
                text = text.replace(e.back, e.stand_in)
            if encs:
                for enc, bit in zip(e.enc, e.enc_bits):
                    if bit in encs and enc in text:
                        used += [e.stand_in] * text.count(enc)
                        text = text.replace(enc, e.stand_in)
            if text is not before:                     # changed: lists may be out of date
                stale, backs, encs = True, _heads_in(text, all_backs, MIN_LEN), _heads_in(text, all_encs, MIN_LEN)
            if spread and stale and not (_all_in(sp, e.core, 1) or _all_in(sp, e.back, 1)):
                sp, hp, stale = _spread_pairs(text), (_hex_pairs(text) if dump else _NO_GRAMS), False
            if spread and (_all_in(sp, e.core, 1) or _all_in(sp, e.back, 1)):
                text, n = _rx("spread", e.core).subn(e.stand_in, text)
                used += [e.stand_in] * n
                if n:
                    stale, backs, encs = True, _heads_in(text, all_backs, MIN_LEN), _heads_in(text, all_encs, MIN_LEN)
            if dump and stale and not _all_in(hp, e.hex_plain.lower(), 2):
                sp, hp, stale = (_spread_pairs(text) if spread else _NO_GRAMS), _hex_pairs(text), False
            if dump and _all_in(hp, e.hex_plain.lower(), 2):
                text, n = _rx("hexed", e.hex_plain).subn(e.stand_in, text)
                used += [e.stand_in] * n
                if n:
                    stale, backs, encs = True, _heads_in(text, all_backs, MIN_LEN), _heads_in(text, all_encs, MIN_LEN)
        return text, used
