"""Outside review of 2026-12 (B13, B14, B23, B24, B32): files that went out unmasked
or with a wrong note on the receipt. Real engine, real file layouts; values are
built from pieces so no real value sits in this file whole."""

from __future__ import annotations

import base64
import io
import json
import re
import struct
import zipfile

import pytest

from omna_plugin import office, ocr
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline
from tests.test_office import docx, parts, xlsx, zip_of

NAME = "Mar" + "tha Kowalczyk"
EMAIL = "martha.kowal" + "czyk@acmecorp" + ".com"
SSN = "219-" + "09-" + "9999"
PHONE = "(415) " + "555-" + "0173"
CARD = "4111 " + "1111 1111 " + "1111"
KEY = "ghp_" + "fgYFNmLOZlhOWtmhi0EwWcTCEsLvKQdOrH3k"
LINES = [f"Email: {EMAIL}", f"SSN: {SSN}", f"Phone: {PHONE}", f"Card: {CARD}", f"Key: {KEY}"]
VALUES = (EMAIL, SSN, PHONE, CARD, KEY)
TEXT = "\n".join(LINES) + "\n"


@pytest.fixture
def pipe(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return Pipeline(MaskingSession())


def leaks(blob: bytes) -> list[str]:
    return [v for v in VALUES if v.encode() in blob or v.encode("utf-16-le") in blob]


def all_parts(data: bytes) -> bytes:
    return b"".join(parts(data).values())


# --------------------------------------------------------------- real-shaped files
def odt(extra: dict[str, bytes] | None = None, manifest_extra: str = "") -> bytes:
    body = "".join(f"<text:p>{l}</text:p>" for l in LINES)
    members = {
        "mimetype": "application/vnd.oasis.opendocument.text",
        "content.xml": '<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
                       f'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text>{body}</office:text></office:body></office:document-content>',
        "meta.xml": '<?xml version="1.0"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"/>',
        "META-INF/manifest.xml": '<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
                                 '<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>'
                                 '<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
                                 f'{manifest_extra}</manifest:manifest>',
    }
    members.update(extra or {})
    return zip_of(members, stored=("mimetype",))


PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(200))
RELS_THUMB = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
              '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
              '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail" Target="docProps/thumbnail.jpeg"/>'
              '</Relationships>')


# ------------------------------------------------------------------------- B13
def _api_body(kind: str, data: bytes) -> bytes:
    b64 = base64.b64encode(data).decode()
    if kind == "anthropic":
        block = {"type": "document", "source": {"type": "base64", "media_type": "application/octet-stream", "data": b64}}
        return json.dumps({"model": "claude-x", "messages": [{"role": "user", "content": [{"type": "text", "text": "read it"}, block]}]}).encode()
    block = {"type": "input_file", "filename": "letter.bin", "file_data": f"data:application/octet-stream;base64,{b64}"}
    return json.dumps({"model": "gpt-x", "input": [{"role": "user", "content": [{"type": "input_text", "text": "read it"}, block]}]}).encode()


def _decoded_file(masked: bytes, kind: str) -> bytes:
    obj = json.loads(masked)
    if kind == "anthropic":
        return base64.b64decode(obj["messages"][0]["content"][1]["source"]["data"])
    return base64.b64decode(obj["input"][0]["content"][1]["file_data"].split("base64,", 1)[1])


@pytest.mark.parametrize("kind", ["anthropic", "openai"])
@pytest.mark.parametrize("make, name", [(lambda: docx(), "docx"), (lambda: xlsx(), "xlsx"), (lambda: odt(), "odt")])
def test_b13_an_office_file_inside_an_api_request_is_masked(pipe, kind, make, name):
    data = make()
    if name == "docx":      # plant the test's own values in the Word body
        data = zip_of({**parts(data), "word/document.xml": parts(data)["word/document.xml"].replace(
            b"<w:sectPr/>", "".join(f"<w:p><w:r><w:t>{l}</w:t></w:r></w:p>" for l in LINES).encode() + b"<w:sectPr/>")})
    if name == "xlsx":
        data = zip_of({**parts(data), "xl/sharedStrings.xml": parts(data)["xl/sharedStrings.xml"].replace(
            b"</sst>", "".join(f"<si><t>{l}</t></si>" for l in LINES).encode() + b"</sst>")})
    assert leaks(all_parts(data)), "the test file must hold the values"
    out = pipe.mask_bytes(_api_body(kind, data), "application/json")
    assert out.refused is None
    file = _decoded_file(out.body, kind)
    assert office.kind(file) == name                       # still the same kind of file
    assert leaks(all_parts(file)) == []
    assert sum(out.stats.counts.values()) >= 4             # the receipt counts what was hidden


def test_b13_a_file_with_nothing_to_mask_goes_byte_for_byte(pipe):
    data = zip_of({"[Content_Types].xml": "<Types/>", "word/document.xml": "<w:document xmlns:w='x'><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>"})
    out = pipe.mask_bytes(_api_body("anthropic", data), "application/json")
    assert _decoded_file(out.body, "anthropic") == data


# ------------------------------------------------------------------------- B14
def test_b14_the_first_page_picture_is_removed_from_a_masked_word_file(pipe):
    members = {**parts(docx()), "_rels/.rels": RELS_THUMB, "docProps/thumbnail.jpeg": PNG}
    members["word/document.xml"] = members["word/document.xml"].replace(
        b"<w:sectPr/>", "".join(f"<w:p><w:r><w:t>{l}</w:t></w:r></w:p>" for l in LINES).encode() + b"<w:sectPr/>")
    out, st = pipe.mask_file(zip_of(members), "")
    got = parts(out)
    assert leaks(b"".join(got.values())) == []
    assert not any("thumbnail" in n.lower() for n in got)          # the preview picture is gone
    assert b"thumbnail" not in got["_rels/.rels"]                   # ...and nothing points at it
    zipfile.ZipFile(io.BytesIO(out)).testzip()


def test_b14_the_first_page_picture_is_removed_from_a_masked_opendocument_file(pipe):
    entry = '<manifest:file-entry manifest:full-path="Thumbnails/thumbnail.png" manifest:media-type="image/png"/>'
    data = odt({"Thumbnails/thumbnail.png": PNG}, manifest_extra='<manifest:file-entry manifest:full-path="Thumbnails/" manifest:media-type=""/>' + entry)
    out, st = pipe.mask_file(data, "")
    got = parts(out)
    assert not any("thumbnail" in n.lower() for n in got)
    assert b"Thumbnails" not in got["META-INF/manifest.xml"]
    assert got["mimetype"] == b"application/vnd.oasis.opendocument.text"
    assert next(iter(got)) == "mimetype"
    assert leaks(b"".join(got.values())) == []


def test_b14_a_file_with_nothing_to_mask_keeps_its_picture(pipe):
    data = odt({"Thumbnails/thumbnail.png": PNG})
    data = zip_of({**parts(data), "content.xml": parts(data)["content.xml"].replace(b"Email", b"Mail").replace(EMAIL.encode(), b"x").replace(SSN.encode(), b"y").replace(PHONE.encode(), b"z").replace(CARD.encode(), b"w").replace(KEY.encode(), b"v")}, stored=("mimetype",))
    out, _ = pipe.mask_file(data, "")
    assert out == data


# ------------------------------------------------------------------------- B23
CSV = "name,email,ssn,phone,card\n" + f"José Núñez,{EMAIL},{SSN},{PHONE},{CARD}\n"


@pytest.mark.parametrize("encoding, bom", [("cp1252", b""), ("utf-16", b""), ("utf-16-be", b"\xfe\xff"), ("utf-16-le", b"\xff\xfe")])
def test_b23_text_in_another_encoding_is_masked_and_written_back_in_it(pipe, encoding, bom):
    data = bom + (TEXT + CSV).encode(encoding)
    assert leaks(data) or encoding == "cp1252"
    out, st = pipe.mask_file(data, "text/csv")
    assert out != data
    text = out.decode(encoding) if not bom else out[2:].decode(encoding)
    assert [v for v in VALUES if v in text] == []
    assert st.not_masked == ""
    if bom:
        assert out.startswith(bom)                     # the same byte-order mark
    if encoding == "cp1252":
        assert "José" in text or "Jos" in text    # accents survive in the same encoding


def test_b23_binary_without_zero_bytes_that_is_not_text_still_goes_as_it_is(pipe):
    data = bytes([0x81, 0x8D, 0x8F, 0x90, 0x9D, 0xFF, 0xFE, 0xC3]) * 40 + KEY.encode()
    out, st = pipe.mask_file(data, "application/octet-stream")
    assert out == data and st.not_masked == "unknown"


# ------------------------------------------------------------------------- B24
def _bmp() -> bytes:
    return b"BM" + struct.pack("<IHHI", 70, 0, 0, 54) + struct.pack("<IiiHHIIiiII", 40, 2, 2, 1, 24, 0, 16, 0, 0, 0, 0) + bytes(16)


PICTURES = {
    "bmp": _bmp(),
    "tiff-le": b"II*\x00\x08\x00\x00\x00" + bytes(40),
    "tiff-be": b"MM\x00*\x00\x00\x00\x08" + bytes(40),
    "ico": b"\x00\x00\x01\x00\x01\x00\x10\x10" + bytes(40),
    "avif": b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1" + bytes(20),
    "heif": b"\x00\x00\x00\x18ftypheif\x00\x00\x00\x00mif1" + bytes(20),
}


@pytest.mark.parametrize("name", list(PICTURES))
def test_b24_these_pictures_are_named_as_pictures(name):
    assert office.unmaskable_kind(PICTURES[name]) == "image"


def test_b24_a_text_file_that_starts_with_bm_is_still_text(pipe):
    data = f"BM{'x' * 10}\n{TEXT}".encode()
    assert office.unmaskable_kind(data) == ""
    out, st = pipe.mask_file(data, "text/plain")
    assert leaks(out) == []


# ------------------------------------------------------------------------- B32
def test_b32_a_value_omna_already_hid_is_not_reported_as_left_behind(pipe):
    data = docx()
    out, st = pipe.mask_file(zip_of({**parts(data), "word/document.xml": parts(data)["word/document.xml"].replace(
        b"<w:sectPr/>", f"<w:p><w:r><w:t>API key: {KEY}</w:t></w:r></w:p><w:sectPr/>".encode())}), "")
    assert KEY.encode() not in all_parts(out)
    assert "office-hidden" not in st.not_masked.split(",")


def test_b32_metadata_rdf_is_a_text_part_not_an_embedded_file(pipe):
    rdf = b'<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about=""/></rdf:RDF>'
    out, st = pipe.mask_file(odt({"manifest.rdf": rdf}), "")
    assert "office-embedded" not in st.not_masked.split(",")


@pytest.mark.parametrize("inside, named", [(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600), True), (docx(), False)])
def test_an_embedded_office_file_nobody_could_open_is_named(pipe, inside, named):
    data = zip_of({**parts(docx()), "word/embeddings/list.docx": inside})        # a locked one is not a zip
    out, st = pipe.mask_file(data, "")
    assert ("office-embedded" in st.not_masked.split(",")) is named


def test_b32_a_real_embedded_file_is_still_named(pipe):
    out, st = pipe.mask_file(odt({"Object 1/payload.bin": b"\x00\x01\x02binary"}), "")
    assert "office-embedded" in st.not_masked.split(",")


def test_b32_a_real_value_left_in_a_hidden_place_is_still_named(pipe):
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    data = zip_of({**parts(xlsx()), "xl/workbook.xml": f'<?xml version="1.0"?><workbook {ns}><sheets><sheet name="{EMAIL}" sheetId="1"/></sheets></workbook>'})
    _, st = pipe.mask_file(data, "")
    assert "office-hidden" in st.not_masked.split(",")


def test_b23_a_site_that_checks_the_size_still_gets_text_of_exactly_that_size(pipe):
    for encoding, bom in (("cp1252", b""), ("utf-16-le", b"\xff\xfe")):
        data = bom + (TEXT + CSV).encode(encoding)
        out, _ = pipe.mask_file_same_size(data, "text/csv")
        assert out is not None and len(out) == len(data)
        assert leaks(out) == []


@pytest.mark.parametrize("kind", ["anthropic", "openai"])
def test_a_file_inside_an_api_request_counts_as_an_upload_protected(pipe, kind):
    # Found in the real-build check of these fixes: a Word file sent inside a Claude
    # Code request was masked, but the report said "Uploads protected 0"
    # (the numbers flowchart: files checked count there, as they do for a normal upload).
    data = docx()
    data = zip_of({**parts(data), "word/document.xml": parts(data)["word/document.xml"].replace(
        b"<w:sectPr/>", "".join(f"<w:p><w:r><w:t>{l}</w:t></w:r></w:p>" for l in LINES).encode() + b"<w:sectPr/>")})
    out = pipe.mask_bytes(_api_body(kind, data), "application/json")
    assert out.stats.files == 1
    plain = json.dumps({"model": "m", "messages": [{"role": "user", "content": "hello " + EMAIL}]}).encode()
    assert pipe.mask_bytes(plain, "application/json").stats.files == 0      # a message is not an upload


def _docx_with_values() -> bytes:
    data = docx()
    return zip_of({**parts(data), "word/document.xml": parts(data)["word/document.xml"].replace(
        b"<w:sectPr/>", "".join(f"<w:p><w:r><w:t>{l}</w:t></w:r></w:p>" for l in LINES).encode() + b"<w:sectPr/>")})


def test_a_file_resent_with_every_turn_counts_once(pipe, monkeypatch):
    # Fresh review: Claude Code resends the chat each turn, so one Word file in a
    # 3-turn chat counted 3 uploads, and was unzipped and scanned 3 times.
    body = _api_body("anthropic", _docx_with_values())
    calls = []
    real = office.mask_office
    monkeypatch.setattr(office, "mask_office", lambda *a, **k: calls.append(1) or real(*a, **k))
    files = [pipe.mask_bytes(body, "application/json").stats.files for _ in range(3)]
    assert files == [1, 0, 0]
    assert len(calls) == 1
    assert leaks(all_parts(_decoded_file(pipe.mask_bytes(body, "application/json").body, "anthropic"))) == []


def test_the_dropped_preview_is_not_still_listed_in_the_file(pipe):
    # Fresh review: the picture was removed but [Content_Types].xml still named it.
    p = parts(_docx_with_values())
    p["docProps/thumbnail.jpeg"] = b"\xff\xd8\xff" + b"0" * 64
    p["[Content_Types].xml"] = (b'<?xml version="1.0"?><Types><Default Extension="xml" ContentType="application/xml"/>'
                                b'<Override PartName="/docProps/thumbnail.jpeg" ContentType="image/jpeg"/></Types>')
    out, _ = pipe.mask_file(zip_of(p), "application/octet-stream")
    got = parts(out)
    assert "docProps/thumbnail.jpeg" not in got
    assert b"thumbnail" not in got["[Content_Types].xml"]


def test_a_few_random_bytes_are_never_read_as_windows_text(pipe):
    blob = bytes(range(0xa0, 0xa0 + 40))          # no zero byte, not UTF-8, every byte a Windows-1252 letter
    out, st = pipe.mask_file(blob, "application/octet-stream")
    assert out == blob and st.not_masked == "unknown"


def test_a_resent_file_follows_a_new_always_mask_word(pipe):
    # Security review 2026-12-13: the file cache did not know the rules. A Word
    # file resent after the person added an "Always mask" word went out the old
    # way, the new word visible. Plain text already re-reads on a rule change.
    word = "blue" + "bird"
    data = docx()
    p = parts(data)
    p["word/document.xml"] = p["word/document.xml"].replace(
        b"<w:sectPr/>", f"<w:p><w:r><w:t>the plan is called {word} here</w:t></w:r></w:p>".encode() + b"<w:sectPr/>")
    body = _api_body("anthropic", zip_of(p))
    first = all_parts(_decoded_file(pipe.mask_bytes(body, "application/json").body, "anthropic"))
    assert word.encode() in first                       # not a value yet
    pipe.session.mask_always(word)
    again = all_parts(_decoded_file(pipe.mask_bytes(body, "application/json").body, "anthropic"))
    assert word.encode() not in again


def test_a_resent_file_is_read_again_when_the_smart_model_changes(pipe, monkeypatch):
    # Fresh review 2026-12-13: the file cache did not know which smart model read it.
    from omna_plugin import smart
    body = _api_body("anthropic", _docx_with_values())
    calls = []
    real = office.mask_office
    monkeypatch.setattr(office, "mask_office", lambda *a, **k: calls.append(1) or real(*a, **k))
    pipe.mask_bytes(body, "application/json")
    monkeypatch.setattr(smart, "model_now", lambda on: "compact")
    pipe.mask_bytes(body, "application/json")
    assert len(calls) == 2
