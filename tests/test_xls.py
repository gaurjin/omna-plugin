"""Old Excel (.xls) and binary Excel (.xlsb) files are masked inside and stay those files.

tests/fixtures/excel_*.xls(b) were written by SheetJS, with made-up values. The other
files are built here record by record, so every byte is known.
"""

from __future__ import annotations

import base64
import io
import json
import random
import re
import struct
import zipfile
from pathlib import Path

import pytest

from omna_plugin import office
from omna_plugin.adapters import for_host
from omna_plugin.adapters.base import RequestView
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

FIXTURES = Path(__file__).parent / "fixtures"
AT = "@"
MAIL = "jane.doe" + AT + "example.com"
MAIL2 = "bob.smith" + AT + "example.org"
SSN = "-".join(("219", "09", "9999"))
PHONE = "415" + "555" + "0132"
PASSWORD = "Tr4vesia-88" + "-lumen"
REAL = ("jane.doe", "bob.smith", SSN, PASSWORD, "ngstr", "4111 1111", "user7" + AT)
STAND_IN = re.compile(r"\[[A-Z_]+_\d+\]")


@pytest.fixture
def pipe(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return Pipeline(MaskingSession())


def fixture(name: str) -> bytes:
    return (FIXTURES / f"excel_{name}").read_bytes()


def left(data: bytes) -> list[str]:
    """Real values anywhere in the file, in either way Excel spells text."""
    if data.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = b"".join(z.read(n) for n in z.namelist())
    return [v for v in REAL if v.encode("latin-1") in data or v.encode("utf-16-le") in data]


# --------------------------------------------------------- files another program wrote
@pytest.mark.parametrize("name", ["shared.xls", "cells.xls", "small.xls", "shared.xlsb", "cells.xlsb"])
def test_an_excel_file_is_masked_and_stays_that_file(pipe, name):
    data = fixture(name)
    assert left(data)
    masked, stats = pipe.mask_file(data, "application/vnd.ms-excel")
    assert left(masked) == []
    assert office.kind(masked) == office.kind(data) == name.split(".")[1]
    assert stats.counts["EMAIL"] >= 1 and stats.counts["PHONE"] == 1
    assert stats.not_masked == "" and stats.files == 1
    if name != "small.xls":
        assert stats.secrets == 1


@pytest.mark.parametrize("name", ["shared.xls", "cells.xls", "small.xls", "shared.xlsb", "cells.xlsb"])
def test_a_site_that_checks_the_size_gets_exactly_that_size(pipe, name):
    data = fixture(name)
    out = for_host("x.oaiusercontent.com").mask(pipe, RequestView(
        "x.oaiusercontent.com", "PUT", "/files/abc/raw", "application/vnd.ms-excel", data))
    assert out.refused is None and len(out.body) == len(data)
    assert left(out.body) == [] and office.kind(out.body) == office.kind(data)


@pytest.mark.parametrize("name", ["shared.xls", "shared.xlsb"])
def test_an_excel_file_inside_an_api_request_is_masked(pipe, name):
    block = {"type": "document", "source": {"type": "base64", "media_type": "application/octet-stream",
                                            "data": base64.b64encode(fixture(name)).decode()}}
    out = pipe.mask_bytes(json.dumps({"model": "claude-x", "messages": [{"role": "user", "content": [block]}]}).encode(), "application/json")
    file = base64.b64decode(json.loads(out.body)["messages"][0]["content"][0]["source"]["data"])
    assert left(file) == [] and office.kind(file) == office.kind(fixture(name))


@pytest.mark.parametrize("name", ["shared.xls", "shared.xlsb"])
def test_nothing_to_mask_gives_back_the_very_same_bytes(name):
    data = fixture(name)
    assert office.mask_office(data, lambda t: t) is data


def test_an_excel_95_file_goes_as_it_is_and_is_named(pipe):
    masked, stats = pipe.mask_file(fixture("95.xls"), "")
    assert masked == fixture("95.xls") and stats.not_masked == "old-office" and stats.files_unread == 1


# --------------------------------------------------------- .xls, record by record
def rec(kind: int, *pieces: bytes) -> bytes:
    return b"".join(struct.pack("<2H", 0x3C if i else kind, len(p)) + p for i, p in enumerate(pieces or (b"",)))


def one(text: str, size: str = "<H") -> bytes:
    return struct.pack(size, len(text)) + b"\0" + text.encode("latin-1")


def cell(row: int, col: int, style: int = 15) -> bytes:
    return struct.pack("<3H", row, col, style)


def rk(value: int) -> bytes:
    return struct.pack("<I", (value << 2 | 2) & 0xFFFFFFFF)


def book(shared: bytes, sheet: bytes) -> bytes:
    """A workbook with one sheet, laid out like Excel does it, with its lookup records."""
    head = rec(0x809, struct.pack("<2H12x", 0x600, 5)) + rec(0x5C, one("Someone").ljust(112))
    name = one("Sheet1", "<B")
    at = len(head) + len(rec(0x85, bytes(6) + name)) + len(shared) + len(rec(0xFF, bytes(10))) + 4
    return (head + rec(0x85, struct.pack("<IH", at, 0) + name) + shared + rec(0xFF, struct.pack("<HIHH", 8, 200, 12, 0))
            + rec(0x0A) + rec(0x809, struct.pack("<2H12x", 0x600, 0x10)) + rec(0x20B, bytes(20)) + sheet
            + rec(0xD7, bytes(6)) + rec(0x0A))


def xls_file(stream: bytes) -> bytes:
    from omna_plugin import xls
    c = xls.Compound(fixture("small.xls"))
    c.write(c.children(c.root)["workbook"], stream)
    return c.finish()


def records(data: bytes) -> list[tuple[int, list[bytes]]]:
    from omna_plugin import xls
    c = xls.Compound(data)
    stream = c.read(c.children(c.root)["workbook"])
    out = [(kind, pieces) for kind, _, _, pieces in xls._records(stream)]
    at, = struct.unpack_from("<I", next(p for k, p in out if k == 0x85)[0])
    assert stream[at:at + 2] == b"\x09\x08"               # the workbook still says where its sheet starts
    return out


def strings(data: bytes) -> list[tuple[str, bytes, bytes]]:
    from omna_plugin import xls
    pieces = next(p for k, p in records(data) if k == 0xFC)
    return [(chars.decode("utf-16-le"), runs, extra) for chars, runs, extra in xls._read_strings(pieces)[1]]


def test_shared_strings_split_over_records_keep_everything_but_the_value(pipe):
    rich = f"Mail {MAIL} now"
    phonetic = b"\x01\x00\x0c\x00" + "ジェーン".encode("utf-16-le")
    pieces = [
        struct.pack("<2I", 5, 5) + one("Total") + struct.pack("<HB", len(MAIL2), 0) + MAIL2[:4].encode(),
        # the rest of the address goes on in the next record, now two bytes per letter
        b"\x01" + MAIL2[4:].encode("utf-16-le")
        + struct.pack("<HBH", len(rich), 8, 2) + rich.encode() + struct.pack("<4H", 5, 6, len(rich) - 4, 0)
        + struct.pack("<HBI", len(MAIL), 4, len(phonetic)) + MAIL.encode() + phonetic
        + struct.pack("<HBI", 2, 5, len(phonetic)) + "東京".encode("utf-16-le") + phonetic,
    ]
    data = xls_file(book(rec(0xFC, *pieces), b"".join(rec(0xFD, cell(i, 0) + struct.pack("<I", i)) for i in range(5))))
    masked, _ = pipe.mask_file(data, "")
    assert left(masked) == []
    total, second, third, fourth, fifth = strings(masked)
    assert total == ("Total", b"", b"") and fifth == ("東京", b"", phonetic)
    assert STAND_IN.fullmatch(second[0]) and STAND_IN.fullmatch(fourth[0])
    assert re.fullmatch(r"Mail \[EMAIL_\d+\] now", third[0])
    assert third[1] == struct.pack("<4H", 5, 6, len(third[0]) - 4, 0)      # bold still starts and ends where it did
    assert fourth[2] == b""                                              # the guide spelled the hidden value out
    kinds = [k for k, _ in records(masked)]
    assert not {0x20B, 0xD7, 0xFF} & set(kinds)                        # shortcuts to places that moved
    assert kinds.count(0xFD) == 5


def test_a_long_shared_string_table_is_cut_where_excel_allows_it():
    texts = [f"{i} " + "é東"[i % 2] * (i * 37 % 900) for i in range(400)] + [MAIL]
    from omna_plugin import xls
    packed = [(t.encode("utf-16-le"), struct.pack("<2H", 1, 5) * (i % 3), b"") for i, t in enumerate(texts)]
    table = xls._write_strings(struct.pack("<2I", 401, 401), packed, texts)
    data = xls_file(book(table, rec(0xFD, cell(0, 0) + bytes(4))))
    out = office.mask_office(data, lambda t: t.replace(MAIL, "[EMAIL" + "_1]"))
    assert strings(data) == [(a.decode("utf-16-le"), b, c) for a, b, c in packed]
    assert strings(out) == strings(data)[:-1] + [("[EMAIL" + "_1]", b"", b"")]


def test_numbers_formulas_comments_and_page_headers(pipe):
    boxed = f"Ask {MAIL2}"
    sheet = (
        rec(0x14, one(f'&L&"Arial,Bold"&10{MAIL}&RPage &P')) + rec(0x15)
        + rec(0xBD, struct.pack("<2H", 0, 0) + struct.pack("<H", 21) + rk(7) + struct.pack("<H", 22)
              + rk(int(SSN.replace("-", ""))) + struct.pack("<H", 23) + rk(-3) + struct.pack("<H", 2))
        + rec(0x203, cell(1, 0, 30) + struct.pack("<d", float(PHONE))) + rec(0x203, cell(1, 1) + struct.pack("<d", 0.1))
        + rec(0x06, cell(2, 0) + b"\0\0\0\0\0\0\xff\xff" + bytes(6) + b"\x05\0\x24\x01\0\0\xc0") + rec(0x207, one(MAIL))
        + rec(0xD6, cell(3, 0) + one(MAIL) + struct.pack("<3H", 1, 2, 5))
        + rec(0x1B6, struct.pack("<2H6x2H4x", 0x212, 0, len(boxed), 24), b"\0" + boxed.encode(),
              struct.pack("<2H4x2H4xH6x", 0, 5, 4, 6, len(boxed)))
        + rec(0x1C, struct.pack("<4H", 0, 0, 0, 1) + one(MAIL2) + b"\0"))
    data = xls_file(book(rec(0xFC, struct.pack("<2I", 0, 0)), sheet))
    masked, stats = pipe.mask_file(data, "")
    assert left(masked) == [] and PHONE.encode() not in masked
    got = records(masked)

    def find(kind):
        return [p for k, p in got if k == kind]
    header = find(0x14)[0][0]
    assert re.fullmatch(rb'&L&"Arial,Bold"&10\[EMAIL_\d+\]&RPage &P', header[3:]) and header[0] == len(header) - 3
    assert find(0x15) == [[b""]]
    labels = [(struct.unpack_from("<4H", p[0]), p[0][9:].decode()) for p in find(0x204)]
    assert [(at[:3], bool(STAND_IN.fullmatch(t))) for at, t in labels] == [
        ((0, 1, 22), True), ((1, 0, 30), True), ((3, 0, 15), True)]
    assert find(0x27E) == [[cell(0, 0, 21) + rk(7)], [cell(0, 2, 23) + rk(-3)]]      # its neighbours stay numbers
    assert find(0x203) == [[cell(1, 1) + struct.pack("<d", 0.1)]]
    assert find(0x06) == [p for k, p in records(data) if k == 0x06]    # the formula itself
    assert STAND_IN.fullmatch(find(0x207)[0][0][3:].decode())
    box, text, fonts = find(0x1B6)[0]
    words = text[1:].decode()
    assert re.fullmatch(r"Ask \[EMAIL_\d+\]", words)
    assert struct.unpack_from("<2H", box, 10) == (len(words), 24)
    assert fonts == struct.pack("<2H4x2H4xH6x", 0, 5, 4, 6, len(words))
    assert STAND_IN.fullmatch(find(0x1C)[0][0][11:-1].decode())


def test_one_value_in_a_row_of_short_numbers_leaves_the_others_numbers():
    sheet = rec(0xBD, struct.pack("<2H", 4, 2) + b"".join(struct.pack("<H", s) + rk(v) for s, v in ((21, 7), (22, 123456), (23, -3)))
                + struct.pack("<H", 4))
    data = xls_file(book(rec(0xFC, bytes(8)), sheet))
    got = records(office.mask_office(data, lambda t: t.replace("123456", "[ID" + "_1]")))
    assert [(k, p) for k, p in got if k in (0xBD, 0x27E, 0x204)] == [
        (0x27E, [cell(4, 2, 21) + rk(7)]), (0x204, [cell(4, 3, 22) + one("[ID" + "_1]")]), (0x27E, [cell(4, 4, 23) + rk(-3)])]


def test_a_number_with_a_fraction_is_never_a_value(pipe):
    noise, moment = 6600.000000000001, 46026.7916666667               # an amount, a date with a time
    data = xls_file(book(rec(0xFC, bytes(8)), b"".join(rec(0x203, cell(i, 0) + struct.pack("<d", v)) for i, v in enumerate((noise, moment)))))
    masked, stats = pipe.mask_file(data, "")
    assert masked is data and not stats.counts


def test_a_charts_own_numbers_stay_numbers():
    chart = rec(0x809, struct.pack("<2H12x", 0x600, 0x20)) + rec(0x203, cell(0, 0) + struct.pack("<d", 123456.0)) + rec(0x0A)
    data = xls_file(book(rec(0xFC, bytes(8)), chart))
    assert office.mask_office(data, lambda t: t.replace("123456", "[ID" + "_1]")) is data


@pytest.mark.parametrize("times", [1, 300, 9000])
def test_a_file_that_grows_gets_more_room_and_still_opens(times):
    data = fixture("shared.xls")
    new = "[LONG" + "_1]" * times
    out = office.mask_office(data, lambda t: t.replace("token", new))
    assert len(out) >= len(data) and new in [s[0] for s in strings(out)]
    assert office.mask_office(out, lambda t: t) is out
    other = [(k, p) for k, p in records(data) if k not in (0xFC, 0x85)]
    assert [(k, p) for k, p in records(out) if k not in (0xFC, 0x85)] == other
    if len(out) != len(data):
        with pytest.raises(office.SizeChanged):
            office.mask_office(data, lambda t: t.replace("token", new), same_size=True)


def test_document_properties_are_masked_and_the_first_page_picture_goes():
    from omna_plugin import xls
    def section(props):
        body, table = b"", b""
        for pid, value in props:
            table += struct.pack("<2I", pid, 8 + 8 * len(props) + len(body))
            body += value + bytes(-len(value) % 4)
        return struct.pack("<2I", 8 + len(table) + len(body), len(props)) + table + body
    text = lambda s: struct.pack("<2I", 0x1E, len(s) + 1) + s.encode() + b"\0"
    raw = b"\xfe\xff\0\0" + bytes(20) + struct.pack("<I16sI", 1, b"F" * 16, 48) + section(
        [(1, struct.pack("<2I", 2, 1252)), (2, text("Plan")), (4, text(MAIL)), (17, struct.pack("<2I", 0x47, 4) + b"PICT"), (19, struct.pack("<2I", 3, 0))])
    out = xls._mask_properties(raw, {2, 4}, lambda t: t.replace(MAIL, "[EMAIL" + "_1] and more words"), True)
    size, count = struct.unpack_from("<2I", out, 48)
    assert len(out) == 48 + size and count == 4 and b"PICT" not in out and MAIL.encode() not in out
    values = {pid: out[48 + at:] for pid, at in struct.iter_unpack("<2I", out[56:56 + 8 * count])}
    assert values[2].startswith(text("Plan")) and values[4].startswith(text("[EMAIL" + "_1] and more words"))
    assert values[19] == struct.pack("<2I", 3, 0)
    assert xls._mask_properties(raw, {2, 4}, lambda t: t, False) is raw


# --------------------------------------------------------- .xlsb
def bin_rec(kind: int, body: bytes) -> bytes:
    head = bytes([kind]) if kind < 128 else bytes([kind & 127 | 128, kind >> 7])
    assert len(body) < 128
    return head + bytes([len(body)]) + body


def wide(text: str) -> bytes:
    return struct.pack("<I", len(text)) + text.encode("utf-16-le")


def test_a_binary_sheet_keeps_everything_but_the_values(pipe):
    clean = bin_rec(0, bytes(17)) + bin_rec(7, struct.pack("<3I", 0, 1, 0)) + bin_rec(5, struct.pack("<2Id", 1, 2, 0.1)) + bin_rec(2, struct.pack("<2I", 2, 3) + rk(42))
    sheet = (clean + bin_rec(16, struct.pack("<Id", 9, float(PHONE))) + bin_rec(5, struct.pack("<2Id", 4, 9, float(PHONE)))
             + bin_rec(8, struct.pack("<2I", 5, 1) + wide(MAIL) + b"\0\0tail")
             + bin_rec(479, b"\0\0" + wide("&C" + MAIL2) + b"\xff" * 20))
    shared = bin_rec(159, bytes(8)) + bin_rec(19, b"\0" + wide("Total")) + bin_rec(19, b"\x01" + wide("to " + MAIL) + struct.pack("<I4H", 2, 0, 1, 3, 2))
    rels = ('<Relationships><Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2006/relationships/xlBinaryIndex" Target="binaryIndex1.bin"/>'
            '<Relationship Id="rId2" Type="http://x/comments" Target="../comments1.bin"/></Relationships>')
    types = ('<Types><Override PartName="/xl/worksheets/binaryIndex1.bin" ContentType="application/vnd.ms-excel.binIndexWs"/>'
             '<Override PartName="/xl/worksheets/sheet1.bin" ContentType="x"/></Types>')
    names = {"[Content_Types].xml": types, "xl/workbook.bin": bin_rec(131, b""), "xl/worksheets/sheet1.bin": sheet,
             "xl/worksheets/_rels/sheet1.bin.rels": rels, "xl/worksheets/binaryIndex1.bin": b"\x2a\0", "xl/sharedStrings.bin": shared}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in names.items():
            z.writestr(name, body)
    masked, stats = pipe.mask_file(buf.getvalue(), "")
    with zipfile.ZipFile(io.BytesIO(masked)) as z:
        out = {n: z.read(n) for n in z.namelist()}
    assert left(masked) == [] and stats.not_masked == ""
    assert "xl/worksheets/binaryIndex1.bin" not in out                   # row places that moved: gone, with what named it
    assert b"inaryIndex" not in out["xl/worksheets/_rels/sheet1.bin.rels"] + out["[Content_Types].xml"]
    assert b"comments1.bin" in out["xl/worksheets/_rels/sheet1.bin.rels"] and b"sheet1.bin" in out["[Content_Types].xml"]
    assert out["xl/worksheets/sheet1.bin"].startswith(clean)
    rest = out["xl/worksheets/sheet1.bin"][len(clean):].replace(b"\0", b"")
    assert re.fullmatch(rb"\x11.\x09.\[PHONE_\d+\]\x06.\x04\x09.\[PHONE_\d+\]\x08.\x05\x01.\[EMAIL_\d+\]tail\xdf\x03..&C\[EMAIL_\d+\]\xff{20}", rest, re.S), rest
    text = re.search(rb"to \[EMAIL_\d+\]", out["xl/sharedStrings.bin"].replace(b"\0", b"")).group()
    assert out["xl/sharedStrings.bin"].endswith(wide(text.decode()) + struct.pack("<I4H", 2, 0, 1, 3, 2))


# --------------------------------------------------------- what cannot be read or hidden
def test_a_value_in_a_place_that_is_not_masked_is_named(pipe):
    formula = b"\x17" + one(MAIL, "<B")
    body = rec(0x06, cell(2, 0) + bytes(14) + struct.pack("<H", len(formula)) + formula)
    data = xls_file(book(rec(0xFC, bytes(8)), body))
    masked, stats = pipe.mask_file(data, "")
    assert masked == data and stats.not_masked == "office-hidden"


def test_a_locked_or_damaged_file_goes_as_it_is_and_is_named(pipe):
    good = book(rec(0xFC, struct.pack("<2I", 1, 1) + one(MAIL)), b"")
    locked = good.replace(rec(0x5C, one("Someone").ljust(112)), rec(0x2F, bytes(112)))
    lying = good.replace(struct.pack("<2I", 1, 1) + one(MAIL), struct.pack("<2I", 1, 0xFFFFFFFF) + one(MAIL))
    looped = bytearray(xls_file(good))
    fat = (struct.unpack_from("<I", looped, 76)[0] + 1) * 512
    struct.pack_into("<128I", looped, fat, *range(128))                # every sector followed by itself
    for data in (xls_file(locked), xls_file(lying), bytes(looped), fixture("shared.xls")[:9000]):
        masked, stats = pipe.mask_file(data, "")
        assert masked == data and stats.not_masked == "old-office"


def test_damage_never_crashes_hangs_or_makes_a_broken_file():
    rnd = random.Random(9)
    for name in ("shared.xls", "small.xls"):
        good = fixture(name)
        for _ in range(150):
            data = bytearray(good)
            for _ in range(rnd.choice((1, 2, 20))):
                data[rnd.randrange(rnd.choice((700, len(data))))] = rnd.choice((0, 255, rnd.randrange(256)))
            try:
                out = office.mask_office(bytes(data), lambda t: t.replace("example", "[EMAIL" + "_1] and more"))
            except office.SizeChanged:
                continue
            if out is not None:
                assert office.mask_office(out, lambda t: t) is out


def _cannot_be_written(monkeypatch):
    from omna_plugin import xls
    def full(self, e, data):
        raise LookupError
    monkeypatch.setattr(xls.Compound, "write", full)


def test_a_secret_that_cannot_be_hidden_is_refused_the_rest_goes_as_it_is(pipe, monkeypatch):
    _cannot_be_written(monkeypatch)
    with pytest.raises(office.SecretNotHidden):
        pipe.mask_file(fixture("shared.xls"), "")
    masked, stats = pipe.mask_file(fixture("small.xls"), "")               # personal data only: never a block
    assert masked == fixture("small.xls") and stats.not_masked == "old-office" and not stats.counts

    def body(name):
        return json.dumps({"messages": [{"role": "user", "content": [{"type": "document", "source": {
            "type": "base64", "media_type": "x/y", "data": base64.b64encode(fixture(name)).decode()}}]}]}).encode()
    with pytest.raises(office.SecretNotHidden):
        pipe.mask_bytes(body("shared.xls"), "application/json")
    assert pipe.mask_bytes(body("small.xls"), "application/json").stats.not_masked == "old-office"


@pytest.mark.anyio
async def test_both_doors_refuse_that_secret(tmp_path, monkeypatch):
    import httpx
    from omna_plugin.policy import Policy
    from omna_plugin.proxy import create_app
    from omna_plugin.system_door import OmnaAddon
    from tests.test_not_read import _flow
    from tests.test_proxy import Upstream
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    _cannot_be_written(monkeypatch)
    upstream = Upstream()
    app = create_app(client=httpx.AsyncClient(transport=httpx.ASGITransport(app=upstream.app)))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:7788") as client:
        r = await client.post("/v1/files", content=fixture("shared.xls"), headers={"content-type": "application/octet-stream"})
    assert r.status_code == 400 and r.json()["error"]["type"] == "omna_refused" and upstream.calls == []
    addon = OmnaAddon(Pipeline(MaskingSession()), Policy(), door="system", resolver=lambda peer: (1, "Google Chrome"))
    flow = _flow("rupload.meta.ai", "/x", "application/octet-stream", fixture("shared.xls"))
    flow.request.headers["x-entity-length"] = str(len(fixture("shared.xls")))
    await addon.request(flow)
    assert flow.response is not None and flow.response.status_code == 400


@pytest.mark.parametrize("ext", ["xlsx", "xlsb"])
@pytest.mark.parametrize("read", [True, False])
def test_a_secret_beside_a_damaged_part_is_hidden_or_refused(pipe, ext, read):
    """A file with one damaged part is masked, or refused when it holds a key."""
    key, bad = "ghp_" + "fgYFNmLOZlhOWtmhi0EwWcTCEsLvKQdOrH3k", "docProps/app.xml" if read else "xl/other.xml"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/workbook." + ("xml" if ext == "xlsx" else "bin"), "<workbook/>" if ext == "xlsx" else b"")
        z.writestr("docProps/core.xml", f"<cp:coreProperties><dc:title>{key}</dc:title></cp:coreProperties>")
        z.writestr(bad, "<x>" + "abc " * 200 + "</x>")
    raw = bytearray(buf.getvalue())
    at = raw.index(bad.encode()) + len(bad)
    raw[at:at + 6] = b"\xff" * 6
    if read:                                # the damaged part is one Omna reads: no masked file can be made
        with pytest.raises(office.SecretNotHidden):
            pipe.mask_file(bytes(raw), "")
    else:
        masked, stats = pipe.mask_file(bytes(raw), "")
        assert stats.secrets == 1 and stats.not_masked == "office-unchecked"
        with zipfile.ZipFile(io.BytesIO(masked)) as z:
            assert key.encode() not in z.read("docProps/core.xml")


# --------------------------------------------------------- what the record says about places that are not masked
def with_pivot_copy(data: bytes, stream: bytes) -> bytes:
    """``data`` with the folder Excel keeps a pivot table's copy of the data in, holding one stream."""
    from omna_plugin import xls
    c = xls.Compound(data)
    free = [e for e in c.entries if e.type == 0 or e.name.startswith("\x01")][:2]     # an empty one, SheetJS's own mark
    folder, copy = (c.entries.index(e) for e in free)
    none = 0xFFFFFFFF
    workbook = c.children(c.root)["workbook"]
    struct.pack_into("<I", c.buf, c.root.at + 76, c.entries.index(workbook))
    struct.pack_into("<2I", c.buf, workbook.at + 68, none, folder)
    for e, name, kind, child in ((free[0], "_SX_DB_CUR", 1, copy), (free[1], "0001", 2, none)):
        text = name.encode("utf-16-le")
        c.buf[e.at:e.at + 128] = (text.ljust(64, b"\0") + struct.pack("<HBB3I", len(text) + 2, kind, 1, none, none, child)).ljust(116, b"\0") + struct.pack("<3I", 0xFFFFFFFE, 0, 0)
    c = xls.Compound(bytes(c.buf))
    c.write(c.entries[copy], stream)
    return c.finish()


def xls_with(sheet: bytes) -> bytes:
    return xls_file(book(rec(0xFC, bytes(8)), sheet))


def xlsb_with(parts: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in ({"[Content_Types].xml": b"<Types/>", "xl/workbook.bin": bin_rec(131, b"")} | parts).items():
            z.writestr(name, body)
    return buf.getvalue()


def double(value) -> bytes:
    return struct.pack("<d", float(value))


def note(pipe, data: bytes) -> str:
    masked, stats = pipe.mask_file(data, "")
    assert masked == data and stats.files == 1
    return stats.not_masked


PLACES = {
    "a pivot table's copy (.xls)": lambda n: with_pivot_copy(xls_with(b""), rec(0xC9, double(n)) + rec(0x0A)),
    "a chart (.xls)": lambda n: xls_with(rec(0x809, struct.pack("<2H12x", 0x600, 0x20)) + rec(0x203, cell(0, 0) + double(n)) + rec(0x0A)),
    "a formula (.xls)": lambda n: xls_with(rec(0x06, cell(0, 0) + double(1) + bytes(6) + struct.pack("<H", 13) + b"\x1f" + double(n) + b"\x1e\x01\x00\x03")),
    "a formula (.xlsb)": lambda n: xlsb_with({"xl/worksheets/sheet1.bin": bin_rec(9, bytes(8) + double(1) + bytes(2) + struct.pack("<I", 13) + b"\x1f" + double(n) + b"\x1e\x01\x00\x03")}),
    "a pivot table's list (.xlsb)": lambda n: xlsb_with({"xl/pivotCache/pivotCacheDefinition1.bin": bin_rec(21, double(n))}),
}


@pytest.mark.parametrize("place", PLACES)
def test_a_private_number_left_in_a_place_is_named_and_an_ordinary_one_is_not(pipe, place):
    assert note(pipe, PLACES[place](PHONE)) == "office-hidden"
    for ordinary in (42, 1234.5, 46026):
        assert note(pipe, PLACES[place](ordinary)) == ""


def test_picture_bytes_are_never_read_as_text(pipe):
    looks_like = b"\xff\xd8\xff" + MAIL.encode() + b"\xff\xd9"
    group = b"\x52\x00\x07\xf0" + bytes(40)
    assert note(pipe, xls_with(rec(0xEB, group + looks_like, looks_like, looks_like))) == "office-pictures"
    assert note(pipe, xls_with(rec(0xE9, looks_like))) == "office-pictures"              # a sheet's background
    assert note(pipe, xls_with(rec(0xEC, MAIL.encode("utf-16-le")))) == "office-hidden"   # a shape's description is text


def test_the_bytes_of_plain_numbers_are_never_read_as_text(pipe):
    from omna_plugin.cli import main
    word = "Quarzite"                                  # 8 letters: the same 8 bytes are one number
    assert main(["mask-always", word]) == 0
    number, = struct.unpack("<d", word.encode())
    assert note(pipe, xls_with(rec(0x203, cell(0, 0) + double(number)))) == ""
    assert note(pipe, xlsb_with({"xl/worksheets/sheet1.bin": bin_rec(5, bytes(8) + double(number))})) == ""


def test_ordinary_formulas_and_pivot_rows_are_not_named_but_a_text_in_them_is(pipe):
    import random
    pick = random.Random(9)
    amount = lambda: double(round(pick.uniform(0, 1e5), 2))
    formula = lambda tokens: rec(0x06, cell(0, 0) + amount() + bytes(6) + struct.pack("<H", len(tokens)) + tokens)
    text = ("x" * 31 + MAIL)[-31:]                                     # its length is also the mark of a number
    sheet = b"".join(formula(b"\x1f" + amount() + b"\x1f" + amount() + b"\x05") for _ in range(20000))
    rows = lambda more: xlsb_with({"xl/pivotCache/pivotCacheRecords1.bin":
                                   b"".join(bin_rec(33, struct.pack("<I", i % 300) + b"".join(amount() for _ in range(6)) + more) for i in range(10000))})
    assert note(pipe, xls_with(sheet)) == note(pipe, rows(wide("North"))) == ""
    assert note(pipe, xls_with(formula(b"\x17\x1f\x00" + text.encode()))) == "office-hidden"
    assert note(pipe, rows(wide(MAIL))) == "office-hidden"


@pytest.mark.parametrize("word", ["Проект Весна", "机密客户名单", "Acme"])
def test_an_always_mask_word_in_a_sheet_name_is_named_in_any_alphabet(pipe, word):
    from omna_plugin.cli import main
    plain = xls_with(b"")
    name = word.encode("utf-16-le")
    old, new = one("Sheet1", "<B"), bytes([len(word), 1]) + name
    stream = book(rec(0xFC, bytes(8)), b"")
    grown = len(new) - len(old)
    at = stream.index(rec(0x85, b"")[:2] + struct.pack("<H", 6 + len(old))) if grown else 0
    start, = struct.unpack_from("<I", stream, at + 4)
    named = xls_file(stream[:at] + rec(0x85, struct.pack("<IH", start + grown, 0) + new) + stream[at + 10 + len(old):])
    binary = xlsb_with({"xl/workbook.bin": bin_rec(131, b"") + bin_rec(156, struct.pack("<2I", 0, 1) + wide("rId1") + struct.pack("<I", len(word)) + name)})
    assert note(pipe, named) == note(pipe, binary) == ""
    assert main(["mask-always", word]) == 0
    assert note(pipe, named) == note(pipe, binary) == "office-hidden"
    assert note(pipe, plain) == ""


@pytest.mark.parametrize("read_first", [True, False])
def test_a_stream_whose_end_is_marked_as_free_keeps_its_last_piece(read_first):
    from omna_plugin import xls
    c = xls.Compound(fixture("small.xls"))
    book = c.children(c.root)["workbook"]
    before = c.read(book)
    last, = (n for n, after in enumerate(c.small_fat) if after == 0xFFFFFFFE and n in c.small_used)
    struct.pack_into("<I", c.buf, c.small_places[0] + 4 * last, 0xFFFFFFFF)
    c = xls.Compound(bytes(c.buf))
    book = c.children(c.root)["workbook"]
    if read_first:
        c.read(book)
    c = xls.Compound(c.finish())
    assert c.read(c.children(c.root)["workbook"]) == before
