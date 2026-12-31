"""Mask a Word (.docx) or Excel (.xlsx, .xlsb, .xls) file and keep it that kind of file.

Word's and Excel's usual formats are a zip of XML parts (the records of .xls
and .xlsb: ``xls.py``). The text a person wrote sits in a few
known elements (Word: ``w:t`` inside ``w:p``; Excel: ``t`` inside a shared or
inline string, and the number in a value cell). Only the characters inside
those elements change; every other byte of every part, and every part that
holds no text (styles, images, settings), is copied as it was. The parts are
never parsed and re-written by an XML library: that drops namespace
declarations Word needs (``mc:Ignorable``) and Word then calls the file
corrupt.

A value can be split over several pieces of one paragraph (``<w:t>Ja</w:t>``
``<w:t>ne</w:t>`` when only half the name is bold), so the engine sees whole
paragraphs, and the masked paragraph is spread back over the pieces. Many
paragraphs are masked in one engine call, so neighbouring text gives context.

MASTER #160, option 2 ("original file, masked").
"""

from __future__ import annotations

import difflib
import html
import io
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Callable

from . import filecheck

Mask = Callable[[str], str]

_BATCH_CHARS = 50_000                  # text per engine call
_SEP = "\n\n"                          # between paragraphs in one engine call

_TAG_RE = re.compile(r"<(/?)([A-Za-z_][\w.\-]*:)?([A-Za-z_][\w.\-]*)((?:\s[^>]*?)?)(/?)>")
_SPACE_ATTR_RE = re.compile(r"\sxml:space\s*=")
_AUTHOR_RE = re.compile(r'(\sw:author=")([^"]*)(")')
_NUM_CELL_RE = re.compile(r"<c\b([^>]*?)>\s*<v>([^<]*)</v>\s*</c>")
# Words written straight into the cell: what many websites' Excel exports hold, and a formula's
# text result. Group 1 is the text shown; a formula before it stays as it is.
_TEXT_CELL_RE = re.compile(r"""<(?:\w+:)?c\b[^>]*\st\s*=\s*["']str["'][^>]*>\s*(?:<(?:\w+:)?f\b[^>]*?(?:/>|>[^<]*</(?:\w+:)?f>)\s*)?"""
                           r"<(?:\w+:)?v\b[^>]*>([^<]+)<")
_CELL_TYPE_RE = re.compile(r"""\st\s*=\s*["']([^"']*)["']""")


@dataclass
class _Part:
    """The text units of one XML part and where each piece of text sits."""
    xml: str
    # unit -> list of (start, end) offsets of the escaped text in ``xml``
    units: list[list[tuple[int, int]]] = field(default_factory=list)
    # (start, end) of each text element's opening tag, keyed by text start
    open_tags: dict[int, tuple[int, int]] = field(default_factory=dict)


# Which elements hold text in which part. "unit" elements group text into one
# piece the engine sees; "text" elements hold the characters; "split" elements
# (a tab, a line break) end a unit inside a paragraph; "skip" elements hide
# text that is not the person's (Excel's phonetic guide).
@dataclass(frozen=True)
class _Rules:
    unit: frozenset[str]
    text: frozenset[str]
    split: frozenset[str] = frozenset()
    skip: frozenset[str] = frozenset()
    # OpenDocument writes text straight into the paragraph (<text:p>Hi
    # <text:span>Ja</text:span>ne</text:p>), not into a text element: every
    # run of characters inside a unit is a piece.
    mixed: bool = False


_WORD = _Rules(unit=frozenset({"p"}), text=frozenset({"t", "delText", "instrText"}),
               split=frozenset({"tab", "br", "cr"}))
_EXCEL_STRINGS = _Rules(unit=frozenset({"si", "is", "text", "comment"}), text=frozenset({"t"}),
                        skip=frozenset({"rPh"}))
_EXCEL_THREADED = _Rules(unit=frozenset({"text"}), text=frozenset({"text"}))
_CHART = _Rules(unit=frozenset({"p", "pt"}), text=frozenset({"t", "v"}))
_ODF_TEXT = _Rules(unit=frozenset({"p", "h"}), text=frozenset(), split=frozenset({"tab", "line-break", "s"}),
                  skip=frozenset({"note-citation", "bookmark-ref", "reference-ref"}), mixed=True)
_ODF_META = _Rules(unit=frozenset({"creator", "initial-creator", "title", "subject", "description", "keyword"}),
                   text=frozenset({"creator", "initial-creator", "title", "subject", "description", "keyword"}))
_ODF_KINDS = {"application/vnd.oasis.opendocument.text": "odt",
              "application/vnd.oasis.opendocument.spreadsheet": "ods"}
_ODS_NUM_CELL_RE = re.compile(r"<table:table-cell\b([^>]*?\soffice:value=\"([^\"]*)\"[^>]*?)(/?)>")
_ODS_TYPE_RE = re.compile(r'\s(?:office|calcext):value-type="[^"]*"|\soffice:value="[^"]*"')
_DOC_PROPS = _Rules(unit=frozenset({"creator", "lastModifiedBy", "title", "subject", "description",
                                    "keywords", "Company", "Manager"}),
                    text=frozenset({"creator", "lastModifiedBy", "title", "subject", "description",
                                    "keywords", "Company", "Manager"}))


# What a damaged or unusual zip raises while it is read.
_BAD_ZIP = (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, ValueError, KeyError, OSError, EOFError, NotImplementedError)
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def kind(data: bytes) -> str | None:
    """"docx" / "xlsx" / "xlsb" / "xls" / "odt" / "ods" when the bytes are a
    Word, Excel or OpenDocument (LibreOffice) text / spreadsheet file, else None."""
    if data.startswith(_OLE_MAGIC):
        from . import xls
        return "xls" if xls.is_workbook(data) else None
    if not data.startswith(b"PK\x03\x04"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = set(z.namelist())
    except _BAD_ZIP:
        return None
    if "word/document.xml" in names:
        return "docx"
    if "xl/workbook.xml" in names:
        return "xlsx"
    if "xl/workbook.bin" in names:
        return "xlsb"
    if "mimetype" in names and "content.xml" in names:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                return _ODF_KINDS.get(z.read("mimetype").decode("ascii", "replace").strip())
        except _BAD_ZIP:
            return None
    return None


_UNMASKABLE_MAGIC = (
    (b"%PDF-", "pdf"),
    (_OLE_MAGIC, "old-office"),            # .doc / .ppt, or an .xls that kind() could not open
    (b"\x89PNG\r\n\x1a\n", "image"), (b"\xff\xd8\xff", "image"), (b"GIF8", "image"),
    (b"II*\x00", "image"), (b"MM\x00*", "image"),                  # TIFF (little / big endian)
    (b"\x00\x00\x01\x00", "image"),                                # ICO
)
_BMP_DIB_SIZES = (12, 40, 52, 56, 64, 108, 124)     # the header sizes a real BMP has


def _is_bmp(data: bytes) -> bool:
    """"BM" alone is two letters a text file can start with ("BMW parts list"):
    a real BMP also has four zero bytes at 6 and a known header size at 14."""
    return (data[:2] == b"BM" and len(data) >= 18 and data[6:10] == b"\x00\x00\x00\x00"
            and struct.unpack("<I", data[14:18])[0] in _BMP_DIB_SIZES)


def unmaskable_kind(data: bytes) -> str:
    """A file type the curl command recognises but cannot mask in place
    ("pdf", "old-office", "image", "pptx"), or "" for anything else. Such a
    file goes through as it is and its receipt says so."""
    for magic, name in _UNMASKABLE_MAGIC:
        if data.startswith(magic):
            return name
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" or _is_bmp(data) or data[4:12] in (
            b"ftypheic", b"ftypheix", b"ftypmif1", b"ftypheif", b"ftypavif", b"ftypavis", b"ftypmsf1"):
        return "image"
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
                if "ppt/presentation.xml" in names:
                    return "pptx"
                if "xl/workbook.bin" in names:
                    # An .xlsb that could not be opened: named as the Excel
                    # file it is, not "a zip" (owner item 43, 2026-12-09).
                    return "old-office"
        except _BAD_ZIP:
            return ""
    return ""


# --- what is NOT read (security review 2026-11-11, finding 7) ----------------
# A Word or Excel file keeps text in places this module does not mask: Excel
# formulas, sheet names, named ranges, data connections, page headers; custom
# properties, picture descriptions, links, customXml. Those places are not
# rewritten (a formula or a link with a stand-in in it breaks the file), so
# the file goes with them as they are — and the receipt must say so. Owner
# decision: never block, always leave a report line.
_PICTURE_EXT = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".emf", ".wmf", ".webp", ".heic", ".svg")
_TEXT_PART_EXT = (".xml", ".rels", ".vml", ".txt", ".json", ".csv", ".rdf")
_STRIP_RE = re.compile(r"<[^>]*>")
_ATTR_RE = re.compile(r"""=\s*(?:"([^"]{6,})"|'([^']{6,})')""")
_SCHEMA_ATTR_RE = re.compile(r"^(?:https?://(?:schemas\.|purl\.|www\.w3\.org)|urn:schemas)")
# Omna's own stand-ins (a name in square brackets ending in a number, or "REDACTED:" and a name):
# a value it already hid. "API key:" followed by one still reads as a key to the rules; it is
# not one left behind.
_STAND_IN_RE = re.compile(r"\[(?:REDACTED:[A-Z0-9_]+|[A-Z][A-Z0-9_]*?_\d+)\]")
_HIDDEN_SCAN_CHARS = 20_000_000     # scanned for left-over values; beyond this the note says "not checked"


def _left_over_text(xml: str) -> str:
    """Everything a reader could still get out of a part: the text between
    its tags and its attribute values (formulas, names, descriptions, links)."""
    attrs = [a or b for a, b in _ATTR_RE.findall(xml)]
    attrs = [html.unescape(a) for a in attrs if not _SCHEMA_ATTR_RE.match(a)]
    return html.unescape(_STRIP_RE.sub("\n", xml)) + "\n" + "\n".join(attrs)


def _left_behind(text: str, detect: Callable[[str], list]) -> bool:
    """A value found in ``text`` that Omna did not hide. A find that holds one
    of Omna's own stand-ins is a value it already hid (the words
    "API key:" before a stand-in still read as a key to the rules)."""
    raw = text.encode("utf-8")
    for hit in detect(text):
        a, b = hit.get("start"), hit.get("end")
        if not (isinstance(a, int) and isinstance(b, int)) or not _STAND_IN_RE.search(raw[a:b].decode("utf-8", "ignore")):
            return True
    return False


def _left_behind_in(text: str, detect: Callable[[str], list]) -> bool:
    # Overlap, so a value cut by the batch edge is still seen.
    return any(_left_behind(text[max(0, i - 200):i + _BATCH_CHARS], detect) for i in range(0, len(text), _BATCH_CHARS))


# The .xlsb parts that hold no sheet data: a program, a printer's settings, a file inside the file.
_OTHER_BIN_RE = re.compile(r"/embeddings/|/activex/|/ctrlprops/|/printersettings/|vbaproject")


def not_read(data: bytes, detect: Callable[[str], list]) -> list[str]:
    """What is still in this (already masked) Word / Excel / OpenDocument file
    that Omna did not read, as receipt words:

    * "office-hidden"   — a value was found in a place that is not masked
      (formula, sheet name, named range, connection, custom property, link …);
    * "office-pictures" — it holds pictures, and their pixels were not read;
    * "office-embedded" — it holds another file (a PDF, a slide deck, an old
      Word file) that was not opened;
    * "office-unchecked" — too big to check for left-over values.

    ``detect(text)`` returns the values found (never mints a stand-in)."""
    if data.startswith(_OLE_MAGIC):
        from . import xls
        return xls.not_read(data, detect)
    out: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            scanned = 0
            for info in z.infolist():
                name = info.filename.lower()
                if name.endswith("/"):
                    continue
                if name.endswith(_PICTURE_EXT):
                    if "office-pictures" not in out:
                        out.append("office-pictures")
                    continue
                records = name.startswith("xl/") and name.endswith(".bin") and not _OTHER_BIN_RE.search(name)
                if not records and not name.endswith(_TEXT_PART_EXT):
                    if "/embeddings/" in name and name.endswith((".xlsx", ".docx")) and z.open(info).read(2) == b"PK":
                        continue                    # masked as a file of its own (mask_office); a locked one is not a zip
                    if "office-embedded" not in out and name != "mimetype":
                        out.append("office-embedded")
                    continue
                if "office-hidden" in out:
                    continue
                if scanned + info.file_size > _HIDDEN_SCAN_CHARS:
                    if "office-unchecked" not in out:
                        out.append("office-unchecked")
                    continue
                scanned += info.file_size
                try:
                    if records:
                        from .xls import bin_readable
                        text = bin_readable(z.read(info))
                    else:
                        text = _left_over_text(z.read(info).decode("utf-8"))
                except UnicodeDecodeError:
                    if "office-unchecked" not in out:
                        out.append("office-unchecked")
                    continue
                if _left_behind_in(text, detect):
                    out.append("office-hidden")
    except (*_BAD_ZIP, RuntimeError):
        return ["office-unchecked"]
    return out


def _rules_for(name: str, doc: str) -> _Rules | None:
    if doc in ("odt", "ods"):
        if name == "meta.xml":
            return _ODF_META
        if name in ("content.xml", "styles.xml"):          # body; headers and footers
            return _ODF_TEXT
        return None
    if name in ("docProps/core.xml", "docProps/app.xml"):
        return _DOC_PROPS
    if "/charts/" in name and name.endswith(".xml") and "/_rels/" not in name:
        return _CHART
    if "/drawings/" in name and name.endswith(".xml") and "/_rels/" not in name:
        return _CHART              # DrawingML text boxes: a:p / a:t
    if doc == "docx" and name.startswith("word/") and name.endswith(".xml") and "/_rels/" not in name:
        return _WORD
    if doc == "xlsx" and name.endswith(".xml") and "/_rels/" not in name and (
            name == "xl/sharedStrings.xml" or name.startswith(("xl/worksheets/", "xl/comments"))):
        return _EXCEL_STRINGS
    if doc in ("xlsx", "xlsb") and name.startswith("xl/threadedComments/") and name.endswith(".xml"):
        return _EXCEL_THREADED      # <threadedComment><text>…</text>: the text sits in the element
    return None


def _scan(xml: str, rules: _Rules) -> _Part:
    """Find every text unit in one part without parsing it as a tree."""
    part = _Part(xml)
    stack: list[list[tuple[int, int]]] = []   # open units, innermost last
    skip = 0
    in_text: tuple[int, int] | None = None    # opening tag span of the open text element

    def end_unit_piece() -> None:
        # A tab or line break inside a paragraph: the text after it is a new unit.
        if stack and stack[-1]:
            part.units.append(stack[-1])
            stack[-1] = []

    last = 0
    for m in _TAG_RE.finditer(xml):
        closing, local, self_closing = m.group(1) == "/", m.group(3), m.group(5) == "/"
        if rules.mixed and stack and not skip and m.start() > last:
            stack[-1].append((last, m.start()))     # characters between two tags
        last = m.end()
        if local in rules.skip:
            if not self_closing:
                skip += -1 if closing else 1
            continue
        if skip:
            continue
        if in_text is not None:
            if closing and local in rules.text:
                start = in_text[1]
                if stack and m.start() > start:
                    stack[-1].append((start, m.start()))
                    part.open_tags[start] = in_text
                in_text = None
                if local in rules.unit and stack:   # docProps: the element was its own unit
                    if stack[-1]:
                        part.units.append(stack[-1])
                    stack.pop()
            continue
        if local in rules.text and not closing and not self_closing:
            if local in rules.unit:            # docProps: the element is its own unit
                stack.append([])
            in_text = (m.start(), m.end())
            if local in rules.unit:
                continue
        elif local in rules.unit and not self_closing:
            if closing:
                if stack:
                    if stack[-1]:
                        part.units.append(stack[-1])
                    stack.pop()
            else:
                stack.append([])
        elif local in rules.split:
            end_unit_piece()
    return part


def _texts(part: _Part, unit: list[tuple[int, int]]) -> list[str]:
    return [html.unescape(part.xml[a:b]) for a, b in unit]


def _spread(pieces: list[str], masked: str) -> list[str]:
    """Spread a masked unit back over its pieces; the pieces join to ``masked``."""
    if len(pieces) == 1:
        return [masked]
    orig = "".join(pieces)
    owner: list[int] = []                    # piece index of each original character
    for i, p in enumerate(pieces):
        owner.extend([i] * len(p))
    out = [""] * len(pieces)
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, orig, masked, autojunk=False).get_opcodes():
        if op == "equal":
            for k in range(i2 - i1):
                out[owner[i1 + k]] += masked[j1 + k]
        elif j2 > j1:                          # replace / insert: the stand-in goes where the value began
            at = owner[i1] if i1 < len(owner) else len(pieces) - 1
            out[at] += masked[j1:j2]
    return out


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ── Tables ───────────────────────────────────────────────────────────────────
# A birth date or an account number is private because of the title above its column. The masking
# engine knows such tables as text (a CSV), so a sheet's titled columns are shown to it that way.

# The first look only; the engine decides.
_TITLE_RE = re.compile(r"dob|birth|acct|account|routing|aba|rtn|insurance|subscriber|policy|phone|mobile|tel|cell|fax"
                       r"|whatsapp|passport|licen[cs]e|\bdl|bank|curp|street|address|\bf?ein\b|\btin\b|ssn", re.IGNORECASE)
_BIRTH_RE = re.compile(r"dob|birth", re.IGNORECASE)

# A row: {column, from 1: (its text, where a NUMBER cell is, or "" for text)}.
Row = dict[int, tuple[str, str]]


def _as_date(number: str) -> str:
    """Excel keeps a date as the days since 1899-12-30."""
    try:
        days = float(number)
    except ValueError:
        return number
    return (date(1899, 12, 30) + timedelta(int(days))).isoformat() if 1 <= days < 80_000 else number


def _title(text: str) -> str:
    """A title as the engine reads one: at most 40 bytes, letters first, no other signs. One title it
    cannot read would leave the whole table unread."""
    plain = re.sub(r"[^\w .#/()'’-]", " ", text).strip(" _.#/()'’-0123456789")
    return " ".join(plain.encode()[:40].decode(errors="ignore").split())


def _form_values(row: Row) -> list[tuple[str, int]]:
    """A form has the title at the left, "Date of birth | 1980-02-03": (title, column of its value,
    the next filled one)."""
    return [(t, after) for (c, (t, where)), after in zip(sorted(row.items()), sorted(row)[1:])
            if not where and len(t) <= 60 and not any(ch.isdigit() for ch in t) and _TITLE_RE.search(t)
            and any(ch.isdigit() for ch in row[after][0]) and not _TITLE_RE.search(row[after][0])]


def titled_values(rows: list[Row], mask: Mask) -> tuple[dict[str, str], dict[str, str]]:
    """What is private in a table because of its titles: ({text: masked}, {where a number cell is: masked}).
    ``mask.undo()``, when it has one, takes back the count of the last call."""
    texts: dict[str, str] = {}
    numbers: dict[str, str] = {}
    undo = getattr(mask, "undo", lambda: None)
    title: dict[int, str] = {}                        # the first title row of a table
    sent: list[Row] = []                              # the rows under it, only the cells to look at
    # A later row that also reads as titles may be a second table right under the first one, or a value
    # ("Bank of Oslo"): the rows under it are looked at with these titles as well.
    second: tuple[dict[int, str], list[Row]] | None = None
    seconds: list[tuple[dict[int, str], list[Row]]] = []
    forms: dict[tuple[str, str], list[tuple[str, str]]] = {}        # (title, value as shown): its cells

    def show(text: str, where: str, near: str) -> str:
        # a quote mark opens a quoted cell for the engine: shown as another one
        return _as_date(text) if where and _BIRTH_RE.search(near) else " ".join(text.split()).replace('"', "″")

    def keep(cell: tuple[str, str], value: str) -> None:
        text, where = cell
        (numbers if where else texts)[where or text] = value.replace("″", '"')

    def table(title: dict[int, str], at: list[Row], cols: list[int]) -> list[list[str]]:
        return [["no", *(title.get(c, "") for c in cols)],                          # "-": a row is never empty
                *(["-", *(show(*row[c], title.get(c, "")) if c in row else "" for c in cols)] for row in at)]

    def columns(title: dict[int, str], at: list[Row]) -> list[int]:
        return sorted({c for row in at for c in row} | set(title))

    def take(at: list[Row], cols: list[int], shown: list[list[str]], answer: str) -> bool:
        masked = [line.split("\t") for line in answer.split("\n")]
        if [len(line) for line in masked] != [len(cols) + 1] * len(shown):
            return False
        for row, old, new in zip(at, shown[1:], masked[1:]):
            for c, was, value in zip(cols, old[1:], new[1:]):
                if value != was:
                    keep(row[c], value)
        return True

    def look(title: dict[int, str], at: list[Row], only: int | None = None) -> None:
        cols = [only] if only else columns(title, at)
        shown = table(title, at, cols)
        if take(at, cols, shown, mask(_lines(shown))):
            return
        undo()              # one find ran over two cells (a street and its town): each column alone then, then fewer rows
        if not only:
            for c in sorted({c for row in at for c in row}):
                look(title, at, c)
        elif len(at) > 1:
            look(title, at[:len(at) // 2], only)
            look(title, at[len(at) // 2:], only)

    def flush() -> None:
        if sent:
            look(title, sent[:])
        sent.clear()

    def under(title: dict[int, str], row: Row) -> Row:
        return {c: cell for c, cell in row.items() if _TITLE_RE.search(title.get(c, ""))}

    size = 0
    for row in rows:
        for t, c in _form_values(row):
            forms.setdefault((_title(t), show(*row[c], t)), []).append(row[c])
        # "Address 1" is a title, "1980-02-03" a value.
        reads_as_title = (any(len(t) <= 60 and _TITLE_RE.search(t) for t, _ in row.values())
                          and not any(where or sum(ch.isdigit() for ch in t) > 4 for t, where in row.values()))
        if not row or size > _BATCH_CHARS:
            flush()
            size = 0
        if not row or reads_as_title and not title:                    # a table ends at an empty row
            title, second = {c: _title(t) for c, (t, _) in row.items()}, None
            continue
        if cells := under(title, row):
            sent.append(cells)
            size += sum(len(t) + 1 for t, _ in cells.values())
        if reads_as_title:
            # Only the columns it names anew: "Bank of Oslo" under "Bank" leaves "Date of birth" as it is.
            named = {c: _title(t) for c, (t, _) in row.items() if _TITLE_RE.search(t)}
            second = {**(second[0] if second else {}), **named}, []
        elif second and (cells := under(second[0], row)):
            if not second[1] or len(second[1]) >= 1000:
                second = second[0], []
                seconds.append(second)
            second[1].append(cells)
    flush()
    shown = [table(t, at, columns(t, at)) for t, at in seconds]
    for (t, at), old, new in zip(seconds, shown, _mask_units([_lines(s) for s in shown], mask)):
        if not take(at, columns(t, at), old, new):
            look(t, at)
    for (_, was), cells, new in zip(forms, forms.values(), _mask_units([f"no\t{t}\n-\t{v}" for t, v in forms], mask)):
        value = new.partition("\n-\t")[2]
        if value and value != was and "\n" not in value and "\t" not in value:
            for cell in cells:
                keep(cell, value)
    return texts, numbers


def _lines(table: list[list[str]]) -> str:
    return "\n".join("\t".join(line) for line in table)


_ROW_RE = re.compile(r"<(?:\w+:)?row\b[^>]*?(?<!/)>(.*?)</(?:\w+:)?row>", re.DOTALL)
_CELL_RE = re.compile(r"<(?:\w+:)?c\b([^>]*?)(?:/>|(?<!/)>(.*?)</(?:\w+:)?c>)", re.DOTALL)
_ROW_NUMBER_RE = re.compile(r"""<[^>]*?\sr\s*=\s*["'](\d{1,7})["']""")
_FORMULA_RE = re.compile(r"<(?:\w+:)?f\b")
_CELL_REF_RE = re.compile(r"""\br\s*=\s*["']([A-Z]+)(\d+)["']""")
_VALUE_RE = re.compile(r"<(?:\w+:)?v\b[^>]*>([^<]*)<")
_SHOWN_RE = re.compile(r"<(?:\w+:)?t\b[^>]*?(?<!/)>([^<]*)<")
_ITEM_RE = re.compile(r"<(?:\w+:)?si\b[^>]*?(?:/>|(?<!/)>(.*?)</(?:\w+:)?si>)", re.DOTALL)
_PHONETIC_RE = re.compile(r"<(?:\w+:)?rPh\b.*?</(?:\w+:)?rPh>", re.DOTALL)


def _shown(xml: str | None) -> str:
    return html.unescape("".join(_SHOWN_RE.findall(_PHONETIC_RE.sub("", xml or ""))))


def _column(letters: str) -> int:
    n = 0
    for ch in letters:
        n = n * 26 + ord(ch) - 64
    return n


def _sheet_rows(xml: str, shared: list[str]) -> list[Row]:
    rows: list[Row] = []
    last = 0
    for found in _ROW_RE.finditer(xml):
        row: Row = {}
        at = _ROW_NUMBER_RE.match(found.group(0))
        if at and int(at.group(1)) > last + 1 and rows:
            rows.append({})                           # Excel leaves empty rows out, and they end a table
        last = int(at.group(1)) if at else last + 1
        col = 0
        for m in _CELL_RE.finditer(found.group(1)):
            attrs, inside = m.group(1), m.group(2) or ""
            ref = _CELL_REF_RE.search(attrs)
            col = _column(ref.group(1)) if ref else col + 1
            t = _CELL_TYPE_RE.search(attrs)
            kind = t.group(1) if t else "n"
            v = _VALUE_RE.search(inside)
            text = html.unescape(v.group(1)).strip() if v else ""
            if kind == "inlineStr":
                text = _shown(inside)
            elif kind == "s":
                text = shared[int(text)] if text.isdigit() and int(text) < len(shared) else ""
            formula = kind == "n" and _FORMULA_RE.search(inside)      # stays as it is (_mask_number_cells)
            if text.strip() and (kind != "n" or ref) and not formula:
                row[col] = (text, "".join(ref.groups()) if kind == "n" else "")
        rows.append(row)
    return rows


_WORD_TABLE_RE = re.compile(r"<w:tbl>.*?</w:tbl>", re.DOTALL)
_WORD_ROW_RE = re.compile(r"<w:tr\b.*?</w:tr>", re.DOTALL)
_WORD_SPAN_RE = re.compile(r'<w:gridSpan w:val="([1-9]\d?)"')
_WORD_CELL_RE = re.compile(r"<w:tc>.*?</w:tc>", re.DOTALL)


def _word_rows(xml: str) -> list[Row]:
    """The tables of a Word file; an empty row after each. Cells of one paragraph (a value is never two)."""
    rows: list[Row] = []
    for table in _WORD_TABLE_RE.finditer(xml):
        for found in _WORD_ROW_RE.finditer(table.group(0)):
            row: Row = {}
            col = 0
            for cell in _WORD_CELL_RE.finditer(found.group(0)):
                col += 1
                part = _scan(cell.group(0), _WORD)
                if len(part.units) == 1 and (text := "".join(_texts(part, part.units[0]))).strip():
                    row[col] = (text, "")
                merged = _WORD_SPAN_RE.search(cell.group(0))
                col += int(merged.group(1)) - 1 if merged else 0
            rows.append(row)
        rows.append({})
    return rows


_ODS_ROW_RE = re.compile(r"<table:table-row\b[^>]*?(?<!/)>(.*?)</table:table-row>", re.DOTALL)
_ODS_CELL_RE = re.compile(r"<table:(?:covered-)?table-cell\b([^>]*?)(?:/>|(?<!/)>(.*?)</table:(?:covered-)?table-cell>)", re.DOTALL)
_ODS_REPEAT_RE = re.compile(r'\stable:number-columns-repeated="(\d+)"')
_ODS_VALUE_RE = re.compile(r'\soffice:(?:date-)?value="([^"]*)"')
_ODS_KEPT_RE = re.compile(r'\s(?:office|calcext):[\w-]+="[^"]*"|\stable:formula="[^"]*"')
_ODS_TEXT_RE = re.compile(r"<text:p\b[^>]*?(?<!/)>(.*?)</text:p>", re.DOTALL)


def _ods_titled(xml: str, mask: Mask) -> str:
    """The same for an OpenDocument sheet: a titled value's cell becomes a text cell with its stand-in."""
    rows: list[Row] = []
    cells: list[tuple[int, int, str, str, str]] = []     # from, to, attributes to keep, text, its place if a number
    for found in _ODS_ROW_RE.finditer(xml):
        row: Row = {}
        col = 0
        for m in _ODS_CELL_RE.finditer(found.group(1)):
            col += 1
            value = _ODS_VALUE_RE.search(m.group(1))
            if value:
                text = value.group(1)[:10] if "date-value" in value.group(0) else value.group(1)
            else:
                text = html.unescape(" ".join(re.sub(r"<[^>]*>", "", t) for t in _ODS_TEXT_RE.findall(m.group(2) or "")))
            if text.strip():
                at = found.start(1) + m.start()
                row[col] = (text, str(at) if value else "")
                cells.append((at, at + len(m.group(0)), _ODS_KEPT_RE.sub("", m.group(1)), *row[col]))
            repeat = _ODS_REPEAT_RE.search(m.group(1))
            col += int(repeat.group(1)) - 1 if repeat else 0
        rows.append(row)
    texts, numbers = titled_values(rows, mask)
    edits = []
    for start, end, attrs, text, at in cells:
        new = numbers.get(at) if at else texts.get(text)
        if new is not None:
            edits.append((start, end, f'<table:table-cell{attrs} office:value-type="string"><text:p>{_escape(new)}</text:p></table:table-cell>'))
    return _apply(xml, edits)


def _mask_units(texts: list[str], mask: Mask, known: dict[str, str] | None = None) -> list[str]:
    """Mask many units, several per engine call, each kept separate. ``known``: masked already, by their text."""
    if known:
        rest = iter(_mask_units([t for t in texts if t not in known], mask))
        return [known[t] if t in known else next(rest) for t in texts]
    out: list[str] = []
    batch: list[str] = []
    size = 0

    def flush() -> None:
        nonlocal size
        if not batch:
            return
        joined = _SEP.join(batch)
        masked = mask(joined)
        parts = masked.split(_SEP)
        if len(parts) == len(batch):
            out.extend(parts)
        else:                                  # a value crossed a unit boundary: one at a time
            out.extend(mask(t) for t in batch)
        batch.clear()
        size = 0

    for t in texts:
        if _SEP in t or not t.strip():
            flush()
            out.append(mask(t) if t.strip() else t)
            continue
        batch.append(t)
        size += len(t) + len(_SEP)
        if size >= _BATCH_CHARS:
            flush()
    flush()
    return out


def _mask_part(xml: str, rules: _Rules, mask: Mask, excel_sheet: bool,
               known: dict[str, str] | None = None, numbers: dict[str, str] | None = None) -> str:
    part = _scan(xml, rules)
    pieces = [_texts(part, u) for u in part.units]
    joined = ["".join(p) for p in pieces]
    masked = _mask_units(joined, mask, known)
    edits: list[tuple[int, int, str]] = []
    for unit, before, orig, new in zip(part.units, pieces, joined, masked):
        if new == orig:
            continue
        for (a, b), old_text, new_text in zip(unit, before, _spread(before, new)):
            if new_text == old_text:
                continue
            edits.append((a, b, _escape(new_text)))
            if a not in part.open_tags:             # OpenDocument: no text element to mark
                continue
            tag_a, tag_b = part.open_tags[a]
            tag = xml[tag_a:tag_b]
            if new_text != new_text.strip() and not _SPACE_ATTR_RE.search(tag):
                edits.append((tag_b - 1, tag_b - 1, ' xml:space="preserve"'))
    if rules is _WORD:
        for m in _AUTHOR_RE.finditer(xml):     # tracked changes and comments name their author
            name = html.unescape(m.group(2))
            new = mask(name) if name.strip() else name
            if new != name:
                edits.append((m.start(2), m.end(2), _escape(new).replace('"', "&quot;")))
    if excel_sheet:
        cells = list(_TEXT_CELL_RE.finditer(xml))
        shown = [html.unescape(m.group(1)) for m in cells]
        edits.extend((m.start(1), m.end(1), _escape(new))
                     for m, old, new in zip(cells, shown, _mask_units(shown, mask, known)) if new != old)
    if rules is _ODF_TEXT:
        edits.extend(_ods_number_cell_edits(xml, mask))
    out = _apply(xml, edits)
    if excel_sheet:
        out = _mask_number_cells(out, mask, numbers or {})
    return out


def _ods_number_cell_edits(xml: str, mask: Mask) -> list[tuple[int, int, str]]:
    """OpenDocument keeps a number cell's value twice: ``office:value="…"``
    and the text shown. The text is masked like any paragraph; a flagged value
    makes the cell a text cell (the number itself is dropped). Formula cells
    are left alone: the program recomputes them."""
    cells = [m for m in _ODS_NUM_CELL_RE.finditer(xml) if "table:formula=" not in m.group(1)]
    if not cells:
        return []
    masked = _mask_units([m.group(2) for m in cells], mask)
    # calcext (LibreOffice's own attributes) only where the file declares it.
    calcext = ' calcext:value-type="string"' if "xmlns:calcext=" in xml else ""
    edits = []
    for m, new in zip(cells, masked):
        if new == m.group(2):
            continue
        attrs = _ODS_TYPE_RE.sub("", m.group(1))
        edits.append((m.start(), m.end(), f'<table:table-cell{attrs} office:value-type="string"{calcext}{m.group(3)}>'))
    return edits


def _apply(xml: str, edits: list[tuple[int, int, str]]) -> str:
    if not edits:
        return xml
    edits.sort(key=lambda e: (e[0], e[1]))
    out, pos = [], 0
    for a, b, new in edits:
        out.append(xml[pos:a])
        out.append(new)
        pos = b
    out.append(xml[pos:])
    return "".join(out)


def _mask_number_cells(xml: str, mask: Mask, numbers: dict[str, str]) -> str:
    """A phone number or ID typed into Excel is stored as a number. If the
    engine flags it, the cell becomes a text cell holding the stand-in (a
    number cell cannot hold a bracketed stand-in). Cells with a formula, and
    cells of another type, are left alone: Excel recomputes formulas."""
    cells = [m for m in _NUM_CELL_RE.finditer(xml)
             if (t := _CELL_TYPE_RE.search(m.group(1))) is None or t.group(1) == "n"]
    if not cells:
        return xml
    where = ["".join(r.groups()) if (r := _CELL_REF_RE.search(m.group(1))) else "" for m in cells]
    rest = iter(_mask_units([m.group(2) for m, at in zip(cells, where) if at not in numbers], mask))
    edits = []
    for m, at in zip(cells, where):
        new = numbers[at] if at in numbers else next(rest)
        if new == m.group(2):
            continue
        attrs = _CELL_TYPE_RE.sub("", m.group(1))
        space = ' xml:space="preserve"' if new != new.strip() else ""
        edits.append((m.start(), m.end(), f'<c{attrs} t="inlineStr"><is><t{space}>{_escape(new)}</t></is></c>'))
    return _apply(xml, edits)


# zlib (level, memLevel, strategy) for the masked parts: the usual default
# first; the rest only when a size-keeping upload needs bytes back.
_DEFLATE_SETTINGS = ((6, 8, zlib.Z_DEFAULT_STRATEGY), (9, 9, zlib.Z_DEFAULT_STRATEGY),
                     (9, 9, zlib.Z_FILTERED), (9, 8, zlib.Z_DEFAULT_STRATEGY))


def _raw_entry(data: bytes, info: zipfile.ZipInfo) -> bytes:
    """An entry's compressed bytes exactly as stored in ``data``."""
    at = info.header_offset
    if data[at:at + 4] != b"PK\x03\x04":
        raise zipfile.BadZipFile("bad local header")
    name_len, extra_len = struct.unpack("<HH", data[at + 26:at + 30])
    start = at + 30 + name_len + extra_len
    return data[start:start + info.compress_size]


def _write_zip(infos: list[zipfile.ZipInfo], raw: dict[str, bytes], changed: dict[str, bytes],
               setting: tuple[int, int, int], comment: bytes) -> bytes:
    """A zip with the same entries in the same order: unchanged ones copied
    as stored, changed ones compressed with ``setting`` (stored ones stay
    stored — OpenDocument's "mimetype" must). Sizes go in the headers, so no
    data descriptors; ZIP64 is never needed under filecheck.MAX_OPENED."""
    level, mem, strategy = setting
    out = io.BytesIO()
    central = []
    for info in infos:
        name = info.filename.encode("utf-8" if info.flag_bits & 0x800 else "cp437")
        if info.filename in changed:
            body = changed[info.filename]
            crc, size = zlib.crc32(body) & 0xFFFFFFFF, len(body)
            if info.compress_type == zipfile.ZIP_DEFLATED:
                c = zlib.compressobj(level, zlib.DEFLATED, -15, mem, strategy)
                payload = c.compress(body) + c.flush()
            else:
                payload = body
        else:
            payload, crc, size = raw[info.filename], info.CRC, info.file_size
        flags = info.flag_bits & ~0x8                       # sizes are in the header: no data descriptor
        dt = info.date_time
        dos_time = dt[3] << 11 | dt[4] << 5 | dt[5] // 2
        dos_date = (dt[0] - 1980) << 9 | dt[1] << 5 | dt[2]
        offset = out.tell()
        out.write(struct.pack("<4s5H3L2H", b"PK\x03\x04", info.extract_version, flags, info.compress_type,
                              dos_time, dos_date, crc, len(payload), size, len(name), len(info.extra)))
        out.write(name + info.extra + payload)
        central.append(struct.pack("<4s6H3L5H2L", b"PK\x01\x02", info.create_version | info.create_system << 8,
                                   info.extract_version, flags, info.compress_type, dos_time, dos_date, crc,
                                   len(payload), size, len(name), len(info.extra), len(info.comment), 0,
                                   info.internal_attr, info.external_attr, offset)
                       + name + info.extra + info.comment)
    cd_start = out.tell()
    for c in central:
        out.write(c)
    out.write(struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, len(infos), len(infos), out.tell() - cd_start,
                          cd_start, len(comment)) + comment)
    return out.getvalue()


# The small first-page picture Word, Excel and LibreOffice keep inside the file
# (docProps/thumbnail.jpeg, Thumbnails/thumbnail.png). It is a picture of the
# page as the person wrote it, so after the text is masked it would still show
# every original value. It is only a preview: the file opens without it.
_PREVIEW_PART_RE = re.compile(r"^(?:docProps/thumbnail|Thumbnails/thumbnail)\.\w+$", re.I)
_PREVIEW_REL_RE = re.compile(r"<Relationship\b[^>]*?/>")
_PREVIEW_TYPE_RE = re.compile(r"<Override\b[^>]*?PartName=\"/(?:docProps/thumbnail|Thumbnails/thumbnail)\.\w+\"[^>]*?/>", re.I)
_PREVIEW_ENTRY_RE = re.compile(r"<manifest:file-entry\b[^>]*?manifest:full-path=\"Thumbnails/(?:thumbnail\.\w+)?\"[^>]*?/>\s*", re.I)


# An .xlsb sheet's list of where its rows start: optional, and wrong once a row's size changed.
_ROW_INDEX_RE = re.compile(r"^xl/worksheets/binaryIndex\d+\.bin$", re.I)
_ROW_INDEX_TYPE_RE = re.compile(r"<Override\b[^>]*?PartName=\"/xl/worksheets/binaryIndex\d+\.bin\"[^>]*?/>", re.I)


def _drop_row_indexes(zin: zipfile.ZipFile, infos: list[zipfile.ZipInfo], changed: dict[str, bytes]) -> set[str]:
    """Like ``_drop_previews``, for an .xlsb file with a changed sheet."""
    gone = {i.filename for i in infos if _ROW_INDEX_RE.match(i.filename)}
    for name in [i.filename for i in infos] if gone else ():
        if name == "[Content_Types].xml":
            out = _ROW_INDEX_TYPE_RE.sub("", zin.read(name).decode("utf-8"))
        elif name.startswith("xl/worksheets/_rels/"):
            out = _PREVIEW_REL_RE.sub(lambda m: "" if "binaryindex" in m.group(0).lower() else m.group(0),
                                      zin.read(name).decode("utf-8"))
        else:
            continue
        changed[name] = out.encode("utf-8")
    return gone


def _drop_previews(zin: zipfile.ZipFile, infos: list[zipfile.ZipInfo], changed: dict[str, bytes]) -> set[str]:
    """Names of the preview pictures to leave out of a file whose text was
    masked; the lines that point at them (the package's relationship, the
    OpenDocument manifest entry) are taken out of ``changed`` as well."""
    gone = {i.filename for i in infos if _PREVIEW_PART_RE.match(i.filename)}
    if not gone:
        return gone
    for name, pattern in (("_rels/.rels", _PREVIEW_REL_RE), ("META-INF/manifest.xml", _PREVIEW_ENTRY_RE),
                          ("[Content_Types].xml", _PREVIEW_TYPE_RE)):
        if name not in {i.filename for i in infos}:
            continue
        try:
            xml = (changed.get(name) or zin.read(name)).decode("utf-8")
        except UnicodeDecodeError:
            continue
        if name == "_rels/.rels":
            out = _PREVIEW_REL_RE.sub(lambda m: "" if "thumbnail" in m.group(0).lower() else m.group(0), xml)
        else:
            out = pattern.sub("", xml)
        if out != xml:
            changed[name] = out.encode("utf-8")
    return gone


class SizeChanged(Exception):
    """A value was found, but the masked file cannot be made (often: not at
    exactly the original size)."""


class SecretNotHidden(Exception):
    """A file holds a secret Omna read and cannot hide: it is refused, never
    sent (constitution §6, the only block)."""


# The .xlsb parts with a person's text: shared strings, sheets, comments.
_BIN_PART_RE = re.compile(r"^xl/(?:sharedStrings|worksheets/[^/]*|comments[^/]*)\.bin$")
_ZIP_COMMENT_MAX = 0xFFFF


def mask_office(data: bytes, mask: Mask, _depth: int = 0, same_size: bool = False) -> bytes | None:
    """The masked file, the same type as ``data``; ``data`` itself when there
    was nothing to mask; None when it is not a Word or Excel file we can read
    (the caller then treats it as it did before).

    ``same_size``: some sites announce the file's size before uploading it and
    refuse a different one (ChatGPT: "file_size_mismatch"). The masked file is
    then made exactly as long as ``data``: a shorter one is filled up with the
    zip's own comment (invisible, at the very end); a longer one is compressed
    harder. If neither fits, SizeChanged is raised — the caller refuses the
    upload rather than send it unmasked."""
    doc = kind(data)
    if doc is None:
        return None
    if doc == "xls":
        from . import xls
        return xls.mask_xls(data, mask, same_size)
    changed: dict[str, bytes] = {}
    try:
        zin = zipfile.ZipFile(io.BytesIO(data))
        infos = zin.infolist()
        if any(i.flag_bits & 0x1 for i in infos):
            return None
        if sum(i.file_size for i in infos) > filecheck.MAX_OPENED:
            if _depth:
                return None                     # only the file inside is not read
            raise filecheck.TooBig
        known: dict[str, str] = {}
        numbers: dict[str, dict[str, str]] = {}
        if doc == "xlsx":
            def part(name: str) -> str:
                return zin.read(name).decode("utf-8", "replace")
            names = [i.filename for i in infos]
            shared = [_shown(m.group(1)) for m in _ITEM_RE.finditer(part("xl/sharedStrings.xml"))] \
                if "xl/sharedStrings.xml" in names else []
            for name in names:
                if name.startswith("xl/worksheets/") and name.endswith(".xml") and "/_rels/" not in name:
                    texts, numbers[name] = titled_values(_sheet_rows(part(name), shared), mask)
                    known.update(texts)
        elif doc == "xlsb":
            from .xls import bin_titled
            bins = {i.filename: zin.read(i) for i in infos if i.filename.startswith("xl/worksheets/") and _BIN_PART_RE.match(i.filename)}
            known, numbers = bin_titled(bins, zin.read("xl/sharedStrings.bin") if "xl/sharedStrings.bin" in zin.namelist() else b"", mask)
        for info in infos:
            name = info.filename
            if _depth == 0 and "/embeddings/" in name and name.endswith((".xlsx", ".docx")):
                inner = mask_office(zin.read(info), mask, _depth + 1)
                if inner is not None and inner != zin.read(info):
                    changed[name] = inner
                continue
            if doc == "xlsb" and _BIN_PART_RE.match(name):
                from .xls import mask_bin
                raw = zin.read(info)
                out = mask_bin(raw, mask, (known, numbers.get(name, {})))
                if out is not raw:
                    changed[name] = out
                continue
            rules = _rules_for(name, doc)
            if rules is None:
                continue
            raw = zin.read(info)
            try:
                xml = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue                        # UTF-16 parts are legal but not seen in practice
            sheet = doc == "xlsx" and name.startswith("xl/worksheets/")
            seen = _ods_titled(xml, mask) if doc in ("ods", "odt") and name == "content.xml" else xml
            if rules is _WORD and "<w:tbl>" in xml:
                known = titled_values(_word_rows(xml), mask)[0]
            out = _mask_part(seen, rules, mask, sheet, known, numbers.get(name))
            if out != xml:
                changed[name] = out.encode("utf-8")
        if not changed:
            return data
        dropped = _drop_row_indexes(zin, infos, changed) if any(n.startswith("xl/worksheets/") for n in changed) else set()
        dropped |= _drop_previews(zin, infos, changed)
        infos = [i for i in infos if i.filename not in dropped]

        # Read every part once: ZipFile.writestr updates the ZipInfo it is
        # given (offsets, sizes), so the originals are copied for each write
        # and never read back through a used one.
        # Parts that did not change are copied as their original compressed
        # bytes; only the masked parts are compressed again, with each setting
        # in _DEFLATE_SETTINGS tried until the file fits (smallest kept).
        raw = {i.filename: _raw_entry(data, i) for i in infos if i.filename not in changed}
        settings = _DEFLATE_SETTINGS[:1] if not same_size else _DEFLATE_SETTINGS
        best = None
        for setting in settings:
            out = _write_zip(infos, raw, changed, setting, zin.comment)
            if best is None or len(out) < len(best[0]):
                best = (out, setting)
            if len(out) <= len(data):
                break
        out, setting = best
        if not same_size or len(out) == len(data):
            return out
        gap = len(data) - len(out)
        if gap < 0 or len(zin.comment) + gap > _ZIP_COMMENT_MAX:
            raise SizeChanged(f"masked {len(out)} bytes, original {len(data)}")
        out = _write_zip(infos, raw, changed, setting, zin.comment + b" " * gap)
        if len(out) != len(data):
            raise SizeChanged(f"masked {len(out)} bytes, original {len(data)}")
        return out
    except _BAD_ZIP:
        if changed and not _depth:              # a value was found, and the file cannot be written without it
            raise SizeChanged("damaged") from None
        return None


# --- RTF -------------------------------------------------------------------
# RTF is text, but formatting codes sit inside the words ("jane.doe@\b
# example.com" when half the address is bold), so the raw file never shows
# the engine a whole value. Read it like Word: the text between codes is a
# piece, a paragraph / tab / line break ends a unit, header tables (fonts,
# colours, styles, document info, pictures, "\*" destinations) are skipped.
# Only the characters of the pieces are rewritten; every code stays.

_RTF_SPLIT = frozenset({"par", "line", "tab", "cell", "row", "sect", "page", "column"})
_RTF_SKIP = frozenset({"fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "listtable",
                       "listoverridetable", "rsidtbl", "generator", "themedata", "datastore", "xmlnstbl"})
_RTF_WORD_RE = re.compile(r"\\([a-zA-Z]{1,32})(-?\d{1,10})? ?")


def is_rtf(data: bytes) -> bool:
    return data.startswith(b"{\\rtf")


def _rtf_units(src: str) -> list[list[tuple[int, int, str]]]:
    """Units of (start, end, text) pieces; ``src`` is the file decoded as latin-1."""
    units: list[list[tuple[int, int, str]]] = [[]]
    skip_stack = [False]
    uc = 1                                   # characters that follow a \uN as its fallback
    piece_start, piece_text = -1, []
    i, n = 0, len(src)

    def end_piece(at: int) -> None:
        nonlocal piece_start, piece_text
        if piece_start >= 0 and piece_text:
            units[-1].append((piece_start, at, "".join(piece_text)))
        piece_start, piece_text = -1, []

    def add(ch: str, start: int) -> None:
        nonlocal piece_start
        if skip_stack[-1]:
            return
        if piece_start < 0:
            piece_start = start
        piece_text.append(ch)

    while i < n:
        c = src[i]
        if c == "{":
            end_piece(i)
            skip_stack.append(skip_stack[-1])
            i += 1
        elif c == "}":
            end_piece(i)
            if len(skip_stack) > 1:
                skip_stack.pop()
            i += 1
        elif c == "\\":
            nxt = src[i + 1] if i + 1 < n else ""
            if nxt == "'" and i + 3 < n:                    # \'hh: one byte in the document's code page
                try:
                    add(bytes([int(src[i + 2:i + 4], 16)]).decode("cp1252"), i)
                except (ValueError, UnicodeDecodeError):
                    end_piece(i)
                i += 4
            elif nxt in "\\{}":
                add(nxt, i)
                i += 2
            elif nxt == "*":                                 # an ignorable destination
                end_piece(i)
                skip_stack[-1] = True
                i += 2
            else:
                m = _RTF_WORD_RE.match(src, i)
                if not m:
                    end_piece(i)
                    if nxt in "\r\n" and units[-1]:        # backslash + line break = a paragraph (macOS writes these)
                        units.append([])
                    i += 2                                   # other control symbols (\~, \-, …)
                    continue
                word, num = m.group(1), m.group(2)
                if word == "u" and num is not None:          # \uN then `uc` fallback characters
                    code = int(num) + (65536 if int(num) < 0 else 0)
                    add(chr(code), i)
                    i = m.end()
                    for _ in range(uc):
                        if i < n and src[i] not in "\\{}":
                            i += 1
                    continue
                end_piece(i)
                if word == "uc" and num is not None:
                    uc = int(num)
                elif word in _RTF_SKIP:
                    skip_stack[-1] = True
                elif word in _RTF_SPLIT and units[-1]:
                    units.append([])
                i = m.end()
        elif c in "\r\n":                                   # line breaks in the file are not text
            end_piece(i)
            i += 1
        else:
            add(c, i)
            i += 1
    end_piece(n)
    return [u for u in units if u]


def _rtf_escape(text: str) -> str:
    out = []
    for ch in text:
        if ch in "\\{}":
            out.append("\\" + ch)
        elif ord(ch) < 128:
            out.append(ch)
        elif (b := ch.encode("cp1252", "ignore")):            # the way RTF writers spell é: \'e9
            out.append(f"\\'{b[0]:02x}")
        else:
            for unit in ch.encode("utf-16-be").hex(" ", 2).split():   # surrogate pairs become two \u
                v = int(unit, 16)
                out.append(f"\\u{v - 65536 if v > 32767 else v}?")
    return "".join(out)


def mask_rtf(data: bytes, mask: Mask) -> bytes:
    """The masked RTF file (``data`` itself when there was nothing to mask)."""
    src = data.decode("latin-1")
    units = _rtf_units(src)
    pieces = [[t for _, _, t in u] for u in units]
    joined = ["".join(p) for p in pieces]
    masked = _mask_units(joined, mask)
    edits: list[tuple[int, int, str]] = []
    for unit, before, orig, new in zip(units, pieces, joined, masked):
        if new == orig:
            continue
        for (a, b, old_text), new_text in zip(unit, _spread(before, new)):
            if new_text != old_text:
                edits.append((a, b, _rtf_escape(new_text)))
    if not edits:
        return data
    return _apply(src, edits).encode("latin-1")
