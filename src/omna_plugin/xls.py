"""Mask an old Excel file (.xls) or a binary Excel file (.xlsb) and keep it that file.

Both hold a workbook as a list of records: a kind, a length, the bytes. Only
the records with text a person wrote (cells, comments, text boxes, page
headers) or with a number that is a private value are written again; every
other record is copied as it was. ``office.py`` is the way in and handles the
.xlsb file's zip; the .xls file's own container is handled here.
"""

from __future__ import annotations

import bisect
import re
import struct
from itertools import accumulate, pairwise
from typing import Callable, Iterator

from .office import _HIDDEN_SCAN_CHARS, Mask, SizeChanged, _left_behind_in, _mask_units, _spread, Row, titled_values

# What a damaged file raises while it is read (LookupError: a list ran out, an unknown code page).
_BAD = (ValueError, LookupError, OverflowError, struct.error)
_Build = Callable[[list[str]], bytes]


# --- the .xls container: sectors, linked in chains ---------------------------
_FREE, _END, _FAT_SECTOR = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
_LAST_SECTOR = 0xFFFFFFFA                # numbers from here up are marks, not sectors
_SMALL = 4096                            # a shorter stream sits in 64-byte pieces


class _Entry:
    def __init__(self, raw: bytes, at: int):
        length, self.type = struct.unpack_from("<HB", raw, 64)
        self.name = raw[:max(0, min(length, 64) - 2)].decode("utf-16-le", "replace").lower()
        self.left, self.right, self.child = struct.unpack_from("<3I", raw, 68)
        self.start, self.size = struct.unpack_from("<2I", raw, 116)
        self.at = at


class Compound:
    """The streams of an .xls file. A sector belongs to one chain only: a loop
    or a shared sector is a damaged file."""

    def __init__(self, data: bytes):
        self.buf = bytearray(data)
        shift, small = struct.unpack_from("<2H", data, 30)
        if shift not in (9, 12) or small != 6:
            raise ValueError("not a known sector size")
        self.sector = 1 << shift
        self.buf.extend(bytes(-len(data) % self.sector))
        self.count = len(self.buf) // self.sector - 1
        self.used: set[int] = set()
        self.small_used: set[int] = set()
        self.chains: dict[int, list[int]] = {}
        self.search = 0                                         # sectors before this one are taken

        self.slots = list(range(76, 512, 4))                    # where the numbers of the FAT's sectors are kept
        more, = struct.unpack_from("<I", data, 68)
        while more < _LAST_SECTOR:
            at = self._take(more)
            self.slots.extend(range(at, at + self.sector - 4, 4))
            more, = struct.unpack_from("<I", self.buf, at + self.sector - 4)
        fat_count, first_dir, first_small = struct.unpack_from("<2I8xI", data, 44)
        if fat_count > len(self.slots):
            raise ValueError("the sector table is cut off")
        self.fat_places = [self._take(struct.unpack_from("<I", self.buf, slot)[0]) for slot in self.slots[:fat_count]]
        self.fat = self._numbers(self.fat_places)
        self.small_places = [self._at(s) for s in self._chain(first_small, self.fat, self.used)]
        self.small_fat = self._numbers(self.small_places)
        self.entries = [_Entry(self.buf[at:at + 128], at)
                        for s in self._chain(first_dir, self.fat, self.used)
                        for at in range(self._at(s), self._at(s) + self.sector, 128)]
        self.root = self.entries[0]
        self.root_places = [self._at(s) for s in self._chain(self.root.start, self.fat, self.used)]

    def _at(self, sector: int) -> int:
        if sector >= self.count:
            raise ValueError("a sector past the end of the file")
        return (sector + 1) * self.sector

    def _take(self, sector: int) -> int:
        if sector in self.used:
            raise ValueError("a sector used twice")
        self.used.add(sector)
        return self._at(sector)

    def _numbers(self, places: list[int]) -> list[int]:
        return [n for at in places for n in struct.unpack_from(f"<{self.sector // 4}I", self.buf, at)]

    def _chain(self, sector: int, table: list[int], used: set[int]) -> list[int]:
        out = []
        while sector < _LAST_SECTOR:
            if sector in used:
                raise ValueError("a sector used twice")
            used.add(sector)
            out.append(sector)
            sector = table[sector]
        return out

    def children(self, parent: _Entry) -> dict[str, _Entry]:
        out: dict[str, _Entry] = {}
        todo, seen = [parent.child], set()
        while todo:
            i = todo.pop()
            if i >= _LAST_SECTOR or i in seen:
                continue
            seen.add(i)
            e = self.entries[i]
            out[e.name] = e
            todo += [e.left, e.right]
        return out

    def _places(self, e: _Entry) -> tuple[list[int], int]:
        """Where each piece of a stream sits in the file, and how long a piece is."""
        small = e.size < _SMALL
        table, used = (self.small_fat, self.small_used) if small else (self.fat, self.used)
        if e.at not in self.chains:
            self.chains[e.at] = self._chain(e.start, table, used) if e.size else []
        chain = self.chains[e.at]
        if small:
            return [self._small_at(n) for n in chain], 64
        return [self._at(s) for s in chain], self.sector

    def _small_at(self, n: int) -> int:
        return self.root_places[n * 64 // self.sector] + n * 64 % self.sector

    def read(self, e: _Entry) -> bytes:
        places, unit = self._places(e)
        if len(places) * unit < e.size:
            raise ValueError("a stream is cut off")
        return b"".join(self.buf[at:at + unit] for at in places)[:e.size]

    def write(self, e: _Entry, data: bytes) -> None:
        """Put ``data`` where the stream was; a shorter one is filled up with
        zeros (readers stop at the last record), a longer one gets more sectors."""
        places, unit = self._places(e)
        chain = self.chains[e.at]
        data = data.ljust(e.size, b"\0")
        if unit == 64 and len(data) > min(len(places) * 64, _SMALL - 1):
            for n, at in zip(chain, places):                   # outgrew the small pieces: move out
                self.buf[at:at + 64] = bytes(64)
                self.small_fat[n] = _FREE
            data = data.ljust(_SMALL, b"\0")
            places, unit, chain = [], self.sector, []
        while len(places) * unit < len(data):
            new = self._new_sector()
            if chain:
                self.fat[chain[-1]] = new
            else:
                e.start = new
            self.fat[new] = _END
            chain.append(new)
            places.append(self._at(new))
        e.size, self.chains[e.at] = len(data), chain
        struct.pack_into("<2I", self.buf, e.at + 116, e.start, e.size)
        data = data.ljust(len(places) * unit, b"\0")
        for i, at in enumerate(places):
            self.buf[at:at + unit] = data[i * unit:(i + 1) * unit]

    def _new_sector(self) -> int:
        new = next((i for i in range(self.search, len(self.fat)) if self.fat[i] == _FREE and i not in self.used), None)
        if new is None:                                         # the table is full: one more sector of it
            table = len(self.fat)
            slot = self.slots[len(self.fat_places)]             # LookupError when there is no room to name it
            self.fat += [_FREE] * (self.sector // 4)
            self.fat[table] = _FAT_SECTOR
            self._grow_to(table)
            self.fat_places.append(self._take(table))
            struct.pack_into("<I", self.buf, slot, table)
            struct.pack_into("<I", self.buf, 44, len(self.fat_places))
            new = table + 1
        self._grow_to(new)
        self.used.add(new)
        self.search = new + 1
        return new

    def _grow_to(self, sector: int) -> None:
        if sector >= self.count:
            self.buf.extend(bytes((sector + 1 - self.count) * self.sector))
            self.count = sector + 1

    def finish(self) -> bytes:
        """The file. Sectors no stream uses can hold an older copy of the text: emptied."""
        for table, places in ((self.fat, self.fat_places), (self.small_fat, self.small_places)):
            for i, at in enumerate(places):
                n = self.sector // 4
                struct.pack_into(f"<{n}I", self.buf, at, *table[i * n:(i + 1) * n])
        starts = {e.start for e in self.entries if e.type}      # a stream's last piece can be marked free by mistake
        held = self.used.union(self.fat, starts)
        for s, n in enumerate(self.fat[:self.count]):
            if n == _FREE and s not in held:
                self.buf[self._at(s):self._at(s) + self.sector] = bytes(self.sector)
        held = {e.start for e in self.entries if e.type == 2 and e.size < _SMALL}.union(self.small_fat)
        for s, n in enumerate(self.small_fat[:len(self.root_places) * self.sector // 64]):
            if n == _FREE and s not in held:
                at = self._small_at(s)
                self.buf[at:at + 64] = bytes(64)
        return bytes(self.buf)


def is_workbook(data: bytes) -> bool:
    """An .xls file of Excel 97 or later. One that (also) holds the older
    Excel 5 / 95 workbook is not: that copy cannot be read here."""
    try:
        c = Compound(data)
        names = c.children(c.root)
    except _BAD:
        return False
    return "workbook" in names and "book" not in names


# --- text, in both formats ----------------------------------------------------
def _text(chars: bytes) -> str:
    return chars.decode("utf-16-le", "replace")


def _chars(text: str) -> bytes:
    return text.encode("utf-16-le", "replace")


def _moved_runs(chars: bytes, runs: bytes, new: str) -> bytes:
    """Font changes inside a text (position, font) after the text changed."""
    old = list(struct.iter_unpack("<2H", runs))
    size = len(chars) // 2
    cuts = [0, *accumulate((min(at, size) for at, _ in old), max), size]
    pieces = _spread([_text(chars[2 * a:2 * b]) for a, b in pairwise(cuts)], new)
    ends = list(accumulate(len(_chars(p)) // 2 for p in pieces))
    kept = {at: font for at, (_, font) in zip(ends, old) if at < ends[-1]}      # two at one place: the last one
    return b"".join(struct.pack("<2H", at, font) for at, font in kept.items())


def _number_text(value: float) -> str:
    """A phone number or an ID is a whole number. One with a fraction is an
    amount or a time, and its digits only look like one: never a value ("")."""
    return str(int(value)) if value.is_integer() and abs(value) < 1e16 else ""


def _rk(raw: int) -> float:
    """Excel's short form of a number (4 bytes)."""
    value = float((raw - (1 << 32) if raw >> 31 else raw) >> 2) if raw & 2 else \
        struct.unpack("<d", struct.pack("<Q", (raw & 0xFFFFFFFC) << 32))[0]
    return value / 100 if raw & 1 else value


# Page headers mix the text with codes: &L (left), &"Arial,Bold", &10, &P …
_HEADER_CODE_RE = re.compile(r'(&(?:"[^"]*"|K[0-9A-Fa-f]{2}[0-9A-Fa-f+\-]{4}|\d+|.))', re.S)


Titled = tuple[dict[str, str], dict[str, str]]


class _Edits:
    """The records of one stream that may change: where, their texts, and how
    to write them with new texts."""

    def __init__(self) -> None:
        self.texts: list[tuple[int, int, list[str], _Build]] = []
        self.numbers: list[tuple[int, int, list[str], _Build]] = []
        # For the titles above a sheet's columns (office.titled_values): each sheet's rows, every cell
        # as its text, or its place in ``strings`` / ``numbers`` until the whole file is read.
        self.sheets: list[dict[int, dict[int, tuple[str | int, str]]]] = []
        self.strings: list[str] = []

    def cell(self, row: int, col: int, text: str | int, at: str = "") -> None:
        if self.sheets and text != "" and row < 1 << 20 and col < 1 << 14:       # as far as Excel goes
            self.sheets[-1].setdefault(row, {})[col + 1] = (text, at)

    def titled(self, mask: Mask) -> Titled:
        texts, numbers = {}, {}
        for sheet in self.sheets:
            rows: list[Row] = []
            for r in sorted(sheet):
                if rows and r - 1 not in sheet:
                    rows.append({})
                cells = {c: (t if isinstance(t, str) else self.strings[t] if t < len(self.strings) else "", at)
                         for c, (t, at) in sheet[r].items()}
                rows.append({c: x for c, x in cells.items() if x[0].strip()})
            more = titled_values(rows, mask)
            texts.update(more[0])
            numbers.update(more[1])
        return texts, numbers

    def masked(self, mask: Mask, titled: Titled | None = None) -> list[tuple[int, int, bytes]]:
        out = []
        known, numbers = titled or self.titled(mask)
        for found in (self.texts, self.numbers):
            at = [f"{n}.{i}" for n, (_, _, texts, _) in enumerate(found) for i in range(len(texts))] if found is self.numbers else []
            units = [t for _, _, texts, _ in found for t in texts]
            rest = iter(_mask_units([t for t, a in zip(units, at) if a not in numbers] if at else units, mask, None if at else known))
            new = (numbers[a] if a in numbers else next(rest) for a in at) if at else rest
            for start, end, texts, build in found:
                after = [next(new) for _ in texts]
                if after != texts:
                    try:
                        out.append((start, end, build(after)))
                    except _BAD as e:
                        raise SizeChanged(str(e)) from None
        return sorted(out, key=lambda e: e[0])


def _splice(stream: bytes, edits: list[tuple[int, int, bytes]]) -> bytes:
    out, at = [], 0
    for start, end, new in edits:
        out += [stream[at:start], new]
        at = end
    return b"".join([*out, stream[at:]])


# --- .xls records ---------------------------------------------------------------
_MAX_RECORD = 8224                       # longer ones go on in CONTINUE records
_CONTINUE, _BOF, _EOF, _FILEPASS, _BOUNDSHEET = 0x3C, 0x809, 0x0A, 0x2F, 0x85
_SST, _LABEL, _RSTRING, _NUMBER, _RK_CELL, _MULRK, _TXO, _LABELSST = 0xFC, 0x204, 0xD6, 0x203, 0x27E, 0xBD, 0x1B6, 0xFD
_HEADER, _FOOTER, _WRITEACCESS, _FORMULA, _DRAWINGS = 0x14, 0x15, 0x5C, 0x06, 0xEB
_LOOKUPS = frozenset({0x20B, 0xD7, 0xFF})        # INDEX, DBCELL, EXTSST: optional shortcuts to places that move
_WORKSHEET = 0x10
# Records with one text: (bytes before it, bytes of its length).
_ONE_TEXT = {_LABEL: (6, 2), _RSTRING: (6, 2), 0x207: (0, 2), 0x1C: (8, 2), _HEADER: (0, 2), _FOOTER: (0, 2),
             _WRITEACCESS: (0, 2), 0x100D: (2, 1)}      # 0x207 a formula's text, 0x1C a comment's author, 0x100D a chart's


def _records(stream: bytes) -> Iterator[tuple[int, int, int, list[bytes]]]:
    """(kind, start, end, [the bytes, then those of each CONTINUE])."""
    at, last = 0, None
    while at + 4 <= len(stream):
        kind, size = struct.unpack_from("<2H", stream, at)
        if at + 4 + size > len(stream) or (kind == 0 and last == _EOF):
            break
        start, pieces = at, [stream[at + 4:at + 4 + size]]
        at += 4 + size
        while stream[at:at + 2] == b"\x3c\0" and at + 4 <= len(stream):
            size, = struct.unpack_from("<H", stream, at + 2)
            if at + 4 + size > len(stream):
                raise ValueError("a record is cut off")
            pieces.append(stream[at + 4:at + 4 + size])
            at += 4 + size
        yield kind, start, at, pieces
        last = kind
    if last != _EOF:                                           # after the last sheet only filling is left
        raise ValueError("a record is cut off")


def _record(kind: int, pieces: list[bytes]) -> bytes:
    if any(len(p) > _MAX_RECORD for p in pieces):
        raise ValueError("a record is too long")
    return b"".join(struct.pack("<2H", _CONTINUE if i else kind, len(p)) + p for i, p in enumerate(pieces))


class _Reader:
    def __init__(self, pieces: list[bytes]):
        self.pieces, self.i, self.at = pieces, 0, 0

    def take(self, n: int) -> bytes:
        out = []
        while n:
            part = self.pieces[self.i][self.at:self.at + n]
            if part:
                out.append(part)
                n -= len(part)
                self.at += len(part)
            else:
                self.i, self.at = self.i + 1, 0
        return b"".join(out)

    def text(self, count: int, wide: int) -> bytes:
        """``count`` characters as UTF-16; each next piece says again how wide its characters are."""
        out = []
        while count:
            piece = self.pieces[self.i]
            n = min(count, (len(piece) - self.at) >> wide)
            if n <= 0:
                self.i, self.at = self.i + 1, 1
                wide = self.pieces[self.i][0] & 1
                continue
            raw = piece[self.at:self.at + (n << wide)]
            out.append(raw if wide else raw.decode("latin-1").encode("utf-16-le"))
            self.at += n << wide
            count -= n
        return b"".join(out)


def _packed(chars: bytes) -> tuple[bytes, int]:
    """One byte per character when they all fit, else two."""
    return (chars, 1) if any(chars[1::2]) else (chars[::2], 0)


class _Writer:
    def __init__(self) -> None:
        self.pieces = [bytearray()]

    def whole(self, data: bytes) -> None:
        """Bytes that stay together (when a record can hold them at all)."""
        if len(self.pieces[-1]) + len(data) > _MAX_RECORD and self.pieces[-1]:
            self.pieces.append(bytearray())
        for i in range(0, len(data), _MAX_RECORD):
            if i:
                self.pieces.append(bytearray())
            self.pieces[-1] += data[i:i + _MAX_RECORD]

    def text(self, head: bytes, chars: bytes, wide: int) -> None:
        self.whole(head + chars[:1 << wide])                    # the head never stands alone at the end of a piece
        at = 1 << wide
        while at < len(chars):
            room = (_MAX_RECORD - len(self.pieces[-1])) >> wide << wide
            if not room:
                self.pieces.append(bytearray([wide]))
                continue
            self.pieces[-1] += chars[at:at + room]
            at += room


def _read_strings(pieces: list[bytes]) -> tuple[bytes, list[tuple[bytes, bytes, bytes]]]:
    """The shared strings: (the counts, [(characters, font changes, phonetic guide)])."""
    r = _Reader(pieces)
    head = r.take(8)
    out = []
    for _ in range(struct.unpack_from("<I", head, 4)[0]):
        count, flags = struct.unpack("<HB", r.take(3))
        runs = struct.unpack("<H", r.take(2))[0] if flags & 8 else 0
        extra = struct.unpack("<I", r.take(4))[0] if flags & 4 else 0
        chars = r.text(count, flags & 1)
        out.append((chars, r.take(4 * runs), r.take(extra)))
    return head, out


def _write_strings(head: bytes, strings: list[tuple[bytes, bytes, bytes]], new: list[str]) -> bytes:
    w = _Writer()
    w.whole(head)
    for (chars, runs, extra), text in zip(strings, new):
        if text != _text(chars):
            # The phonetic guide spells out the value that was hidden: it goes too.
            chars, runs, extra = _chars(text), _moved_runs(chars, runs, text), b""
        if len(chars) > 2 * 32767:
            raise ValueError("a cell is too long")
        packed, wide = _packed(chars)
        w.text(struct.pack("<HB", len(chars) // 2, wide | (8 if runs else 0) | (4 if extra else 0))
               + (struct.pack("<H", len(runs) // 4) if runs else b"")
               + (struct.pack("<I", len(extra)) if extra else b""), packed, wide)
        for i in range(0, len(runs), 4):
            w.whole(runs[i:i + 4])
        w.whole(extra)
    return _record(_SST, [bytes(p) for p in w.pieces])


def _label(row: int, col: int, style: int, text: str) -> bytes:
    packed, wide = _packed(_chars(text))
    return _record(_LABEL, [struct.pack("<4HB", row, col, style, len(packed) >> wide, wide) + packed])


def _one_text(kind: int, pieces: list[bytes]) -> tuple[list[str], _Build] | None:
    before, length = _ONE_TEXT[kind]
    if len(pieces[0]) < before + length + 1:                    # an empty header has no bytes at all
        return None
    r = _Reader(pieces)
    head = r.take(before)
    count = int.from_bytes(r.take(length), "little")
    flags = r.take(1)[0]
    if flags & 0xFE:
        if kind == _WRITEACCESS:                               # some programs write the name another way
            return None
        raise ValueError("not a plain text")
    chars = r.text(count, flags)
    rest = pieces[r.i][r.at:]
    in_header = kind in (_HEADER, _FOOTER)
    parts = _HEADER_CODE_RE.split(_text(chars)) if in_header else [_text(chars)]

    def build(new: list[str]) -> bytes:
        if in_header:
            parts[::2] = new
        text = _chars("".join(parts) if in_header else new[0])
        packed, wide = _packed(text)
        if kind != 0x207 and len(text) > max(2 * 255, len(chars)):
            raise ValueError("a text is too long")
        w = _Writer()
        w.text(head + (len(text) // 2).to_bytes(length, "little") + bytes([wide]), packed, wide)
        if kind == _WRITEACCESS:                               # a fixed size, filled up with spaces
            return _record(kind, [bytes(w.pieces[0]).ljust(len(pieces[0]))])
        if kind != _RSTRING:
            w.whole(rest)
        return _record(_LABEL if kind == _RSTRING else kind, [bytes(p) for p in w.pieces])

    return parts[::2], build


def _text_box(pieces: list[bytes]) -> tuple[list[str], _Build] | None:
    """A comment's or a text box's text: its characters, then its font changes, in CONTINUE records."""
    count, run_bytes = struct.unpack_from("<2H", pieces[0], 10)
    if not count or len(pieces) < 2:
        return None
    r = _Reader(pieces[1:])
    chars = r.text(count, r.take(1)[0] & 1)
    r.i, r.at = r.i + 1, 0
    runs = r.take(run_bytes)
    rest = pieces[1 + r.i + (r.at > 0):]

    def build(new: list[str]) -> bytes:
        text = _chars(new[0])
        fonts = b"".join(runs[i:i + 4] for i in range(0, len(runs) - 8, 8))     # the last one only marks the end
        moved = _moved_runs(chars, fonts, new[0])
        fonts = b"".join(moved[i:i + 4] + bytes(4) for i in range(0, len(moved), 4))
        fonts += struct.pack("<H", len(text) // 2) + runs[-6:] if runs else b""
        packed, wide = _packed(text)
        w = _Writer()
        w.text(bytes([wide]), packed, wide)
        head = pieces[0][:10] + struct.pack("<2H", len(text) // 2, len(fonts)) + pieces[0][14:]
        return _record(_TXO, [head, *(bytes(p) for p in w.pieces),
                              *(fonts[i:i + _MAX_RECORD] for i in range(0, len(fonts), _MAX_RECORD)), *rest])

    return [_text(chars)], build


def _numbers_in(kind: int, body: bytes) -> tuple[list[str], _Build]:
    row, col = struct.unpack_from("<2H", body)
    if kind == _NUMBER:
        cells = [(struct.unpack_from("<H", body, 4)[0], None, struct.unpack_from("<d", body, 6)[0])]
    else:                                                       # one short number, or a row of them
        cells = [(style, raw, _rk(raw)) for style, raw in
                 struct.iter_unpack("<HI", body[4:10] if kind == _RK_CELL else body[4:-2])]
    texts = [_number_text(value) for _, _, value in cells]

    def build(new: list[str]) -> bytes:
        return b"".join(
            _label(row, col + i, style, text) if text != old else
            _record(_RK_CELL, [struct.pack("<3HI", row, col + i, style, raw)])
            for i, ((style, raw, _), old, text) in enumerate(zip(cells, texts, new)))

    return texts, build


def _mask_workbook(stream: bytes) -> Callable[[Mask], bytes]:
    """Read every record now; the function returned masks and writes them."""
    edits, lookups, sheets, places = _Edits(), [], [], set()
    parts: list[int] = []                                       # the kinds of the parts we are inside of
    for kind, start, end, pieces in _records(stream):
        body = pieces[0]
        if kind == _BOF:
            version, part = struct.unpack_from("<2H", body)
            if version != 0x600:
                raise ValueError("an older Excel's workbook")
            places.add(start)
            parts.append(part)
            if part == _WORKSHEET:
                edits.sheets.append({})
        elif not parts or kind == _FILEPASS:
            raise ValueError("locked with a password, or not a workbook")
        elif kind == _EOF:
            parts.pop()
        elif kind in _LOOKUPS:
            lookups.append((start, end, b""))
        elif kind == _BOUNDSHEET:
            sheets.append((start + 4, struct.unpack_from("<I", body)[0]))
        elif kind == _SST:
            head, strings = _read_strings(pieces)
            edits.strings = [_text(s[0]) for s in strings]
            edits.texts.append((start, end, [_text(s[0]) for s in strings],
                                lambda new, head=head, strings=strings: _write_strings(head, strings, new)))
        elif kind == _LABELSST:
            row, col, _, nth = struct.unpack_from("<3HI", body)
            edits.cell(row, col, nth)
        elif kind in (_NUMBER, _RK_CELL, _MULRK):
            if parts[-1] == _WORKSHEET:                         # a chart's own numbers stay numbers
                texts, build = _numbers_in(kind, body)
                row, col = struct.unpack_from("<2H", body)
                for i, text in enumerate(texts):
                    edits.cell(row, col + i, text, f"{len(edits.numbers)}.{i}")
                if any(texts):
                    edits.numbers.append((start, end, texts, build))
        elif kind in _ONE_TEXT or kind == _TXO:
            found = _text_box(pieces) if kind == _TXO else _one_text(kind, pieces)
            if found and kind in (_LABEL, _RSTRING) and parts[-1:] == [_WORKSHEET]:     # not a chart's
                edits.cell(*struct.unpack_from("<2H", body), found[0][0])
            if found:
                edits.texts.append((start, end, *found))
    if parts or any(at not in places for _, at in sheets):
        raise ValueError("a sheet is not where the workbook says")

    def write(mask: Mask) -> bytes:
        changed = edits.masked(mask)
        if not changed:
            return stream
        changed = sorted(changed + lookups, key=lambda e: e[0])
        ends = [end for _, end, _ in changed]
        moved = [0, *accumulate(len(new) - (end - start) for start, end, new in changed)]
        out = bytearray(_splice(stream, changed))
        for field, at in sheets:
            struct.pack_into("<I", out, field + moved[bisect.bisect_right(ends, field)],
                             at + moved[bisect.bisect_right(ends, at)])
        return bytes(out)

    return write


# --- .xls document properties (author, title, company …) -----------------------
_PROPERTIES = {"\x05summaryinformation": {2, 3, 4, 5, 6, 8}, "\x05documentsummaryinformation": {14, 15}}
_PREVIEW = 17                            # a picture of the first page, as it was before masking


def _mask_properties(raw: bytes, ids: set[int], mask: Mask, drop_preview: bool) -> bytes:
    """``raw`` itself when nothing in it changed."""
    count, = struct.unpack_from("<I", raw, 24)
    if raw[:2] != b"\xfe\xff" or count > 2:
        raise ValueError("not document properties")
    out, changed = [], False
    for i in range(count):
        kind, at = struct.unpack_from("<16sI", raw, 28 + 20 * i)
        size, n = struct.unpack_from("<2I", raw, at)
        table = [struct.unpack_from("<2I", raw, at + 8 + 8 * k) for k in range(n)]
        values = {a: raw[at + a:at + b] for a, b in pairwise([*sorted({o for _, o in table}), size])}
        page = next((struct.unpack_from("<H", values[o], 4)[0] for p, o in table if p == 1), 1252)
        codec = {1200: "utf-16-le", 65001: "utf-8", 10000: "mac_roman"}.get(page, f"cp{page}")
        for p, o in table if i == 0 else ():
            form, length = struct.unpack_from("<2I", values[o].ljust(8, b"\0"))
            if p not in ids or form not in (0x1E, 0x1F):
                continue
            enc, wide = ("utf-16-le", 2) if form == 0x1F else (codec, 1)
            text = values[o][8:8 + length * wide].decode(enc, "replace").split("\0")[0]
            new = mask(text) if text.strip() else text
            if new != text:
                changed = True
                data = (new + "\0").encode(enc, "replace")
                values[o] = struct.pack("<2I", form, len(data) // wide) + data + bytes(-len(data) % 4)
        if drop_preview and any(p == _PREVIEW for p, _ in table):
            changed = True
            table = [(p, o) for p, o in table if p != _PREVIEW]
        body, places = b"", {}
        for o in dict.fromkeys(sorted(o for _, o in table)):
            places[o] = 8 + 8 * len(table) + len(body)
            body += values[o]
        out.append((kind, struct.pack("<2I", 8 + 8 * len(table) + len(body), len(table))
                    + b"".join(struct.pack("<2I", p, places[o]) for p, o in table) + body))
    if not changed:
        return raw
    at, head = 28 + 20 * count, raw[:28]
    for kind, body in out:
        head += struct.pack("<16sI", kind, at)
        at += len(body)
    return head + b"".join(body for _, body in out)


def mask_xls(data: bytes, mask: Mask, same_size: bool = False) -> bytes | None:
    """``office.mask_office`` for an .xls file: the same answers."""
    try:
        c = Compound(data)
        names = c.children(c.root)
        book = names["workbook"]
        stream = c.read(book)
        write = _mask_workbook(stream)
        properties = {name: c.read(names[name]) for name in _PROPERTIES if name in names}
    except _BAD:
        return None                                             # locked, damaged, or an older Excel's
    new = write(mask)
    changed = [(book, new)] if new is not stream else []
    for name, raw in properties.items():
        try:
            after = _mask_properties(raw, _PROPERTIES[name], mask, bool(changed))
        except _BAD:
            continue                                            # not_read() looks for what is left in them
        if after is not raw:
            changed.append((names[name], after))
    if not changed:
        return data
    try:
        for e, raw in changed:
            c.write(e, raw)
        out = c.finish()
    except _BAD as e:
        raise SizeChanged(str(e)) from None
    if same_size and len(out) != len(data):
        raise SizeChanged(f"masked {len(out)} bytes, original {len(data)}")
    return out


# --- .xlsb records ----------------------------------------------------------------
# Records with one text and records with a text that can carry fonts: bytes before the text.
_BIN_TEXT = {6: 8, 17: 4, 8: 8, 632: 0}                 # a text cell (two forms), a formula's text, a comment's author
_BIN_RICH = {19: 0, 62: 8, 637: 0}                      # a shared string, a text cell with fonts, a comment
_BIN_NUMBER = {2: (8, 6), 5: (8, 6), 13: (4, 17), 16: (4, 17)}     # a number cell: bytes before it, the text cell it becomes
_BIN_HEADERS, _BIN_FORMULA_NUMBER = 479, 9
_BIN_ROW, _BIN_SHARED, _BIN_TEXT_CELLS = 0, {7: 8, 18: 4}, frozenset({6, 17, 62})


def _bin_records(raw: bytes) -> Iterator[tuple[int, int, int, bytes]]:
    at = 0
    while at < len(raw):
        start, kind, size = at, raw[at] & 0x7F, 0
        if raw[at] & 0x80:
            at += 1
            kind |= (raw[at] & 0x7F) << 7
        for i in range(4):
            at += 1
            size |= (raw[at] & 0x7F) << 7 * i
            if not raw[at] & 0x80:
                break
        at += 1
        if at + size > len(raw):
            raise ValueError("a record is cut off")
        yield kind, start, at + size, raw[at:at + size]
        at += size


def _bin_record(kind: int, body: bytes) -> bytes:
    head = bytes([kind]) if kind < 0x80 else bytes([kind & 0x7F | 0x80, kind >> 7])
    size = len(body)
    while size > 0x7F:
        head += bytes([size & 0x7F | 0x80])
        size >>= 7
    return head + bytes([size]) + body


def _bin_text(body: bytes, at: int) -> tuple[bytes | None, int]:
    """(the characters, where they end); None for "no text"."""
    count, = struct.unpack_from("<I", body, at)
    if count == 0xFFFFFFFF:
        return None, at + 4
    if at + 4 + 2 * count > len(body):
        raise ValueError("a text is cut off")
    return body[at + 4:at + 4 + 2 * count], at + 4 + 2 * count


def _bin_packed(text: str) -> bytes:
    chars = _chars(text)
    if len(chars) > 2 * 32767:
        raise ValueError("a cell is too long")
    return struct.pack("<I", len(chars) // 2) + chars


def _bin_parts(kind: int, body: bytes) -> tuple[list[str], _Build] | None:
    if kind in _BIN_TEXT:
        before = _BIN_TEXT[kind]
        chars, end = _bin_text(body, before)
        return [_text(chars or b"")], lambda new: _bin_record(kind, body[:before] + _bin_packed(new[0]) + body[end:])
    if kind in _BIN_RICH:
        before = _BIN_RICH[kind]
        chars, end = _bin_text(body, before + 1)
        chars, runs = chars or b"", b""
        if body[before] & 1:
            count, = struct.unpack_from("<I", body, end)
            runs = body[end + 4:end + 4 + 4 * count]

        def rich(new: list[str]) -> bytes:                      # the phonetic guide spells the value out: it goes
            moved = _moved_runs(chars, runs, new[0])
            return _bin_record(kind, body[:before] + bytes([1 if moved else 0]) + _bin_packed(new[0])
                               + (struct.pack("<I", len(moved) // 4) + moved if moved else b""))
        return [_text(chars)], rich
    if kind == _BIN_HEADERS:
        at, texts = 2, []
        for _ in range(6):                                      # header and footer: odd, even, first page
            chars, at = _bin_text(body, at)
            texts.append(None if chars is None else _HEADER_CODE_RE.split(_text(chars)))

        def headers(new: list[str]) -> bytes:
            left, out = iter(new), body[:2]
            for parts in texts:
                if parts is None:
                    out += b"\xff" * 4
                    continue
                text = "".join(p if i % 2 else next(left) for i, p in enumerate(parts))
                if len(text) > 255:
                    raise ValueError("a page header is too long")
                out += _bin_packed(text)
            return _bin_record(kind, out + body[at:])
        return [p for parts in texts if parts for p in parts[::2]], headers
    return None


def _bin_edits(raw: bytes) -> _Edits:
    edits, row, col = _Edits(), 0, -1
    edits.sheets.append({})
    try:
        for kind, start, end, body in _bin_records(raw):
            if kind == _BIN_ROW:
                (row,), col = struct.unpack_from("<I", body), -1
            elif 1 <= kind <= 18 or kind == 62:                 # a cell; the short form (12 to 18) is the next column
                col = col + 1 if 12 <= kind <= 18 else struct.unpack_from("<I", body)[0]
            if kind in _BIN_SHARED:
                edits.cell(row, col, struct.unpack_from("<I", body, _BIN_SHARED[kind])[0])
            if kind in _BIN_NUMBER:
                before, cell = _BIN_NUMBER[kind]
                value = struct.unpack_from("<d", body, before)[0] if kind in (5, 16) else \
                    _rk(struct.unpack_from("<I", body, before)[0])
                if text := _number_text(value):
                    edits.cell(row, col, text, f"{len(edits.numbers)}.0")
                    edits.numbers.append((start, end, [text], lambda new, head=body[:before], cell=cell:
                                          _bin_record(cell, head + _bin_packed(new[0]))))
            elif found := _bin_parts(kind, body):
                edits.texts.append((start, end, *found))
                if kind in _BIN_TEXT_CELLS:
                    edits.cell(row, col, found[0][0])
    except _BAD as e:
        raise ValueError(str(e)) from None
    return edits


def bin_titled(sheets: dict[str, bytes], strings: bytes, mask: Mask) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """What the titles above the columns of an .xlsb file say: ({text: masked}, {sheet: its number cells})."""
    texts, numbers = {}, {}
    shared = [t for _, _, (t, *_), _ in _bin_edits(strings).texts] if strings else []
    for name, raw in sheets.items():
        edits = _bin_edits(raw)
        edits.strings = shared
        more, numbers[name] = edits.titled(mask)
        texts.update(more)
    return texts, numbers


def mask_bin(raw: bytes, mask: Mask, titled: Titled) -> bytes:
    """One part of an .xlsb file (a sheet, the shared strings, comments);
    ``raw`` itself when nothing in it changed. A damaged part raises ValueError."""
    changed = _bin_edits(raw).masked(mask, titled)
    return _splice(raw, changed) if changed else raw


# --- what is still in the file and was not read -------------------------------------
_RUN_RE = re.compile(rb"(?:[\x20-\x7e\xa0-\xff]\x00){6,}|[\x20-\x7e\xa0-\xff]{6,}")
_GAP = b"\0\0\0"                         # keeps the text of two records apart
_TYPED_RE = re.compile(rb"(\x17.[\0\1])|\x1f(.{8})", re.S)   # in a formula: the start of a text, or a number
_WIDE_RUN_RE = re.compile(rb"(?:[\x20-\x7e\xa0-\xff]\0){6,}")
# .xls: records that hold only numbers, or a picture; formulas (a cell's, a shared one, an array's, a name's).
_ONLY_NUMBERS = frozenset({_NUMBER, _RK_CELL, _MULRK, _LABELSST, 0xBE, 0x201, 0x205, 0x208, *_LOOKUPS})
_PICTURES = frozenset({_DRAWINGS, 0x866, 0xE9, 0x7F})
_FORMULAS = frozenset({_FORMULA, 0x4BC, 0x221, 0x18})
_PIVOT_NUMBER = 0xC9
# .xlsb: the same.
_BIN_ONLY_NUMBERS = frozenset({0, 1, 2, 3, 4, 5, 7, 12, 13, 14, 15, 16, 18})
_BIN_FORMULAS = frozenset({8, _BIN_FORMULA_NUMBER, 10, 11, 39, 426, 427})
_BIN_PIVOT_NUMBERS, _BIN_PIVOT_ROW, _BIN_SHEET_NAME = frozenset({21, 28}), 33, 156


def _typed(formula: bytes, numbers: list[float]) -> bytes:
    """The formula without the numbers typed in it; those long enough to be a phone number or an ID go to ``numbers``."""
    def take(m: re.Match) -> bytes:
        if m[1]:
            return m[1]
        n, = struct.unpack("<d", m[2])
        if 1e6 <= n < 1e16:
            numbers.append(n)
        return _GAP
    return _TYPED_RE.sub(take, formula)


def readable(raw: bytes, numbers: list[float], names: list[str] = []) -> str:
    """The text a reader could get out of records that are not taken apart here."""
    return "\n".join([m.replace(b"\0", b"").decode("latin-1") for m in _RUN_RE.findall(raw)]
                     + [_number_text(n) for n in numbers] + names)


def bin_readable(raw: bytes) -> str:
    texts, numbers, names = [], [], []
    try:
        for kind, _, _, body in _bin_records(raw):
            if kind in _BIN_ONLY_NUMBERS:
                continue
            if kind in _BIN_PIVOT_NUMBERS:
                numbers += struct.unpack_from("<d", body)
                continue
            if kind == _BIN_FORMULA_NUMBER:
                numbers += struct.unpack_from("<d", body, 8)
                body = body[16:]
            if kind in _BIN_FORMULAS:
                body = _typed(body, numbers)
            elif kind == _BIN_PIVOT_ROW:
                # shortcut: takes a row's text only; its columns are described in another part, read that for more.
                body = _GAP.join(_WIDE_RUN_RE.findall(body))
            elif kind == _BIN_SHEET_NAME:                       # in any alphabet
                names.append(_text(_bin_text(body, _bin_text(body, 8)[1])[0] or b""))
            texts.append(body)
    except _BAD:
        texts.append(raw)
    return readable(_GAP.join(texts), numbers, names)


def _xls_readable(stream: bytes) -> tuple[str, bool]:
    """``readable`` for a stream of .xls records, and whether it holds pictures."""
    texts, numbers, names, pictures = [], [], [], False
    parts: list[int] = []
    for kind, _, _, pieces in _records(stream):
        body = pieces[0]
        if kind == _BOF:
            parts.append(struct.unpack_from("<H", body, 2)[0])
        elif kind == _EOF and parts:
            parts.pop()
        elif kind in _PICTURES:                                 # their bytes can look like anything
            pictures = pictures or kind in (0xE9, 0x7F) or any(b"\x07\xf0" in p for p in pieces)
        elif kind == _PIVOT_NUMBER and not parts:
            numbers += struct.unpack_from("<d", body)
        elif kind in _ONLY_NUMBERS:
            if kind in (_NUMBER, _RK_CELL, _MULRK) and parts[-1:] != [_WORKSHEET]:      # a chart's; a sheet's were checked
                numbers += [float(t) for t in _numbers_in(kind, body)[0] if t]
        else:
            if kind == _FORMULA:
                if body[12:14] != b"\xff\xff":
                    numbers += struct.unpack_from("<d", body, 6)
                body = body[20:]
            if kind in _FORMULAS:
                body = _typed(body, numbers)
            elif kind == _BOUNDSHEET:                           # in any alphabet
                names.append(_text(_Reader([body[8:]]).text(body[6], body[7] & 1)))
            texts += [body, *pieces[1:]]
    return readable(_GAP.join(texts), numbers, names), pictures


def not_read(data: bytes, detect: Callable[[str], list]) -> list[str]:
    """``office.not_read`` for an .xls file: the same words."""
    out: list[str] = []
    try:
        c = Compound(data)
        scanned = 0
        for name, e in c.children(c.root).items():
            if e.type == 2:
                streams = [e]
            elif name == "_sx_db_cur":                          # the copy of the data behind pivot tables
                streams = [s for s in c.children(e).values() if s.type == 2]
            else:                                               # a folder: another file inside, a program
                if "office-embedded" not in out:
                    out.append("office-embedded")
                continue
            for s in streams:
                scanned += s.size
                if scanned > _HIDDEN_SCAN_CHARS:
                    if "office-unchecked" not in out:
                        out.append("office-unchecked")
                    break
                raw = c.read(s)
                text, pictures = _xls_readable(raw) if name in ("workbook", "_sx_db_cur") else (readable(raw, []), False)
                if pictures and "office-pictures" not in out:
                    out.append("office-pictures")
                if "office-hidden" not in out and _left_behind_in(text, detect):
                    out.append("office-hidden")
    except _BAD:
        return ["office-unchecked"]
    return out
