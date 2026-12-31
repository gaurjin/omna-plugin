"""Black out values INSIDE a PDF, keeping it a PDF (MASTER #160, option C).

The curl command sits on the network, so it can't turn a PDF into text — the
site already announced a PDF. Until 2026-10-31 every PDF went through
unmasked. On a Mac (Apple's PDFKit, via pyobjc) it now:

  * reads each page's text and finds values with the session's own settings
    (fast/--smart, ruleset) — `detect`, never minting stand-ins;
  * leaves every page WITHOUT a value exactly as it was (still text);
  * turns each page WITH a value into a picture of itself (144 dpi) with a
    black box over each value — so nothing hidden can be copied back out of
    the text layer. A black box drawn over text that is still underneath
    would only LOOK masked; this never does that.

The AI still reads the painted pages (every major AI reads PDF pages as
pictures too). The file usually grows, so a same-size site (ChatGPT) gets a
refusal rather than a different size — the existing rule.

Returns None (→ goes as it is, receipt "file NOT masked (pdf)", as before)
when: not a Mac, unreadable, encrypted/locked, or over MAX_PAGES.
"""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait

from . import filecheck

try:
    import Quartz  # type: ignore[import-not-found]
    import objc  # type: ignore[import-not-found]
    from Foundation import NSData, NSMakeRange, NSMutableData  # type: ignore[import-not-found]
    from Quartz import PDFDocument  # type: ignore[import-not-found]

    _HAVE_PDFKIT = True
except Exception:  # noqa: BLE001 - any import problem means "no PDF masking here"
    _HAVE_PDFKIT = False

SCALE = 2.0      # 144 dpi: readable for the AI, not huge
PAD = 2.0        # points of margin around each box
MAX_PAGES = 2000
SURE_PAGES = 1000   # up to here it also works with something blacked out on every page
MAX_PAGE_AREA = 20 * 595 * 842     # points: 20 times A4 (A0 is 16); a picture of a far bigger page eats all the memory
CORES = max(1, min(4, (os.cpu_count() or 2) // 2))     # half of them at most: the rest of the Mac keeps working
QUALITY = 0.5       # of a painted page's picture: smaller, reads the same


def available() -> bool:
    return _HAVE_PDFKIT and sys.platform == "darwin"


def _open(data: bytes):
    doc = PDFDocument.alloc().initWithData_(NSData.dataWithBytes_length_(data, len(data)))
    if doc is None or doc.isEncrypted() or doc.isLocked() or doc.pageCount() < 1:
        return None
    return doc


def page_texts(data: bytes) -> list[str]:
    """Each page's text (what can still be copied out)."""
    doc = _open(data)
    return [] if doc is None else [doc.pageAtIndex_(i).string() or "" for i in range(doc.pageCount())]


def _char_spans(text: str, spans: list[dict]) -> list[tuple[int, int]]:
    raw = text.encode("utf-8")
    out = []
    for s in spans:
        a, b = s.get("start"), s.get("end")
        if isinstance(a, int) and isinstance(b, int) and 0 <= a < b <= len(raw):
            out.append((len(raw[:a].decode("utf-8", "ignore")), len(raw[:b].decode("utf-8", "ignore"))))
    return out


def _utf16(text: str, i: int) -> int:
    """PDFKit ranges count UTF-16 units; Python counts characters."""
    return len(text[:i].encode("utf-16-le")) // 2


def _value_rects(page, text: str, spans: list[dict]) -> list:
    rects = []
    for a, b in _char_spans(text, spans):
        start, end = _utf16(text, a), _utf16(text, b)
        sel = page.selectionForRange_(NSMakeRange(start, end - start))
        if sel is None:
            continue
        for line in sel.selectionsByLine() or [sel]:
            r = line.boundsForPage_(page)
            if r.size.width > 0 and r.size.height > 0:
                rects.append(r)
    return rects


def _has_big_page(doc) -> bool:
    for i in range(doc.pageCount()):
        size = doc.pageAtIndex_(i).boundsForBox_(Quartz.kPDFDisplayBoxMediaBox).size
        if size.width * size.height > MAX_PAGE_AREA:
            return True
    return False


def too_big(data: bytes) -> dict:
    """Why it was not checked, for Omna for Chrome's note: "too_long" ("PDFs over 1,000 pages
    are too big") and "big_page" ("PDF pages over 20 times A4 are too big")."""
    doc = _open(data) if available() else None
    if doc is None:
        return {"too_long": False, "big_page": False}
    long = doc.pageCount() > SURE_PAGES
    return {"too_long": long, "big_page": not long and _has_big_page(doc)}


def _painted_jpeg(page, rects):
    """The page as a JPEG picture of itself, with a black box over each of ``rects``. None = it can't be drawn."""
    box = page.boundsForBox_(Quartz.kPDFDisplayBoxMediaBox)
    w, h = int(box.size.width * SCALE), int(box.size.height * SCALE)
    ctx = Quartz.CGBitmapContextCreate(None, w, h, 8, 0, Quartz.CGColorSpaceCreateDeviceRGB(), Quartz.kCGImageAlphaNoneSkipLast)
    if ctx is None:
        return None
    Quartz.CGContextSetRGBFillColor(ctx, 1, 1, 1, 1)
    Quartz.CGContextFillRect(ctx, Quartz.CGRectMake(0, 0, w, h))
    Quartz.CGContextScaleCTM(ctx, SCALE, SCALE)
    Quartz.CGContextTranslateCTM(ctx, -box.origin.x, -box.origin.y)
    Quartz.CGContextDrawPDFPage(ctx, page.pageRef())
    Quartz.CGContextSetRGBFillColor(ctx, 0, 0, 0, 1)
    for r in rects:
        Quartz.CGContextFillRect(ctx, Quartz.CGRectMake(
            r.origin.x - PAD, r.origin.y - PAD, r.size.width + 2 * PAD, r.size.height + 2 * PAD))
    img = Quartz.CGBitmapContextCreateImage(ctx)
    jpeg = NSMutableData.data()
    to = Quartz.CGImageDestinationCreateWithData(jpeg, "public.jpeg", 1, None)
    if img is None or to is None:
        return None
    Quartz.CGImageDestinationAddImage(to, img, {Quartz.kCGImageDestinationLossyCompressionQuality: QUALITY})
    return jpeg if Quartz.CGImageDestinationFinalize(to) else None


def _painted_pages(data: bytes, rects: dict[int, list]) -> bytes | None:
    """A PDF of the painted pages, one per key of ``rects`` (page number -> boxes), in that order.
    Drawn on a few cores, each with its own copy of the document open. None = a page can't be drawn."""
    pages = list(rects)
    cores = min(CORES, len(pages))
    jpegs: dict[int, object] = {}
    stop = threading.Event()

    def draw(first: int) -> None:
        doc = _open(data)
        for i in pages[first::cores]:
            if stop.is_set():
                return
            with objc.autorelease_pool():
                jpegs[i] = _painted_jpeg(doc.pageAtIndex_(i), rects[i])

    with ThreadPoolExecutor(cores) as pool:
        try:
            work = [pool.submit(draw, k) for k in range(cores)]
            while not all(w.done() for w in work):
                filecheck.step()
                wait(work, timeout=0.5)
            for w in work:
                w.result()
        finally:
            stop.set()
    if any(jpegs[i] is None for i in pages):
        return None
    doc = _open(data)
    return _pdf_of([(jpegs.pop(i), doc.pageAtIndex_(i).boundsForBox_(Quartz.kPDFDisplayBoxMediaBox).size) for i in pages])


def _pdf_of(pictures: list) -> bytes:
    """A PDF with one JPEG picture per page. Written by hand: Apple's writer opens every
    picture again first, which took longer than painting the pages."""
    out, at = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []

    def add(*parts) -> None:
        at.append(len(out))
        for part in (b"%d 0 obj\n" % len(at), *parts, b"\nendobj\n"):
            out.extend(part)

    add(b"<</Type/Catalog/Pages 2 0 R>>")
    add(b"<</Type/Pages/Count %d/Kids[%s]>>" % (len(pictures), b" ".join(b"%d 0 R" % (3 + 3 * k) for k in range(len(pictures)))))
    while pictures:
        jpeg, size = pictures.pop(0)
        n = len(at) + 1
        sheet = b"%.4f 0 0 %.4f" % (size.width, size.height)
        draw = b"q %s 0 0 cm /P Do Q" % sheet
        add(b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 %.4f %.4f]/Resources<</XObject<</P %d 0 R>>>>/Contents %d 0 R>>"
            % (size.width, size.height, n + 2, n + 1))
        add(b"<</Length %d>>stream\n" % len(draw), draw, b"\nendstream")
        add(b"<</Type/XObject/Subtype/Image/Width %d/Height %d/ColorSpace/DeviceRGB/BitsPerComponent 8/Filter/DCTDecode/Length %d>>stream\n"
            % (int(size.width * SCALE), int(size.height * SCALE), jpeg.length()), memoryview(jpeg), b"\nendstream")
    start = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(at) + 1) + b"".join(b"%010d 00000 n \n" % a for a in at)
    out += b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (len(at) + 1, start)
    return bytes(out)


def redact(data: bytes, detect: Callable[[str], list[dict]], keep: frozenset[str] = frozenset(),
           values: list | None = None) -> tuple[bytes, list[dict]] | None:
    """(PDF with values painted over, every span painted over) — or (the original, [])
    when nothing was found. None = can't do it safely here (see module).

    ``keep``: values the person unticked in Omna for Chrome's box; they stay readable.
    ``values`` collects (span, value) for everything found, for that box."""
    if not available():
        return None
    try:
        doc = _open(data)
        if doc is None:
            return None
        if doc.pageCount() > MAX_PAGES or _has_big_page(doc):
            raise filecheck.TooBig
        found: list[dict] = []
        rects: dict[int, list] = {}
        for i in range(doc.pageCount()):
            page = doc.pageAtIndex_(i)
            text = page.string() or ""
            spans = detect(text) if text.strip() else []
            if values is not None or keep:
                raw = text.encode("utf-8")
                pairs = [(s, raw[s["start"]:s["end"]].decode("utf-8", "ignore")) for s in spans]
                if values is not None:
                    values.extend(pairs)
                spans = [s for s, value in pairs if value not in keep]
            if not spans:
                continue
            rects[i] = _value_rects(page, text, spans)
            if len(rects[i]) < len(spans):
                return None  # a value we can't locate can't be hidden — don't pretend
            found.extend(spans)
        if not found:
            return data, []
        pictures = _painted_pages(data, rects)
        painted = _open(pictures) if pictures else None
        if painted is None or painted.pageCount() != len(rects):
            return None
        if len(rects) == doc.pageCount():
            return pictures, found
        out = PDFDocument.alloc().init()
        nth = {i: k for k, i in enumerate(rects)}
        for i in range(doc.pageCount()):
            out.insertPage_atIndex_(painted.pageAtIndex_(nth[i]) if i in nth else doc.pageAtIndex_(i).copy(), i)
        result = out.dataRepresentation()
        return (bytes(result), found) if result is not None else None
    except (filecheck.TooBig, filecheck.TooSlow):
        raise
    except Exception:  # noqa: BLE001 - any PDFKit failure: honest "not masked"
        return None


def from_texts(pages: list[str]) -> bytes | None:
    """A new PDF holding only these page texts (one page each, plain text). Far
    smaller than a painted-over picture: for a site that insists on the original
    file size (ChatGPT) and a PDF that is just text. Drawn straight into a PDF page: works on any
    thread (a text-view widget crashed the proxy when it ran off the main thread). None when PDFKit is not there."""
    if not available():
        return None
    try:
        import Foundation  # type: ignore[import-not-found]
        from AppKit import NSColor, NSFont, NSFontAttributeName, NSForegroundColorAttributeName, NSGraphicsContext  # type: ignore[import-not-found]
        media = Quartz.CGRectMake(0, 0, 612, 792)
        pdf_data = Foundation.NSMutableData.data()
        ctx = Quartz.CGPDFContextCreate(Quartz.CGDataConsumerCreateWithCFData(pdf_data), media, None)
        if ctx is None:
            return None
        # Black in the plain grey colour space: no colour profile in the file (about half the bytes).
        attrs = {NSFontAttributeName: NSFont.fontWithName_size_("Helvetica", 12) or NSFont.systemFontOfSize_(12),
                 NSForegroundColorAttributeName: NSColor.colorWithDeviceWhite_alpha_(0, 1)}
        for text in pages:
            Quartz.CGPDFContextBeginPage(ctx, None)
            gc = NSGraphicsContext.graphicsContextWithCGContext_flipped_(ctx, False)
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.setCurrentContext_(gc)
            Foundation.NSAttributedString.alloc().initWithString_attributes_(text or " ", attrs).drawInRect_(
                Foundation.NSMakeRect(54, 54, 504, 684))
            NSGraphicsContext.restoreGraphicsState()
            Quartz.CGPDFContextEndPage(ctx)
        Quartz.CGPDFContextClose(ctx)
        return bytes(pdf_data)
    except Exception:  # noqa: BLE001 - any failure: the caller keeps its other way
        return None


# The document properties a person fills in. Producer, creator program and
# the dates are the software's, and a date reads like a phone number.
_PERSON_ATTRS = ("Title", "Author", "Subject", "Keywords")


def not_read(original: bytes, sent: bytes, detect: Callable[[str], list[dict]]) -> list[str]:
    """What is in this PDF that Omna did not read, as receipt words (security
    review 2026-11-11, finding 7 — never block, always leave a report line):

    * "pdf-scanned-pages" — a page of ``original`` with no text layer (a scan,
      a photo): its pixels were not read;
    * "pdf-hidden" — a value sits in the properties (title, author, subject,
      keywords), a comment or a form field of ``sent`` (the PDF as it goes
      out: a painted page has lost its comments, an untouched one has not)."""
    if not available():
        return []
    out: list[str] = []
    try:
        doc = _open(original)
        if doc is None:
            return []
        if any(not (doc.pageAtIndex_(i).string() or "").strip() for i in range(doc.pageCount())):
            out.append("pdf-scanned-pages")
        doc = doc if sent == original else _open(sent)
        if doc is None:
            return out + ["pdf-unchecked"]
        attrs = doc.documentAttributes() or {}
        hidden = []
        for k in _PERSON_ATTRS:
            v = attrs.get(k)
            if v:
                hidden.append(" ".join(str(x) for x in v) if isinstance(v, (list, tuple)) else str(v))
        for i in range(doc.pageCount()):
            for a in doc.pageAtIndex_(i).annotations() or []:
                for getter in ("contents", "widgetStringValue"):
                    try:
                        v = getattr(a, getter)()
                    except Exception:  # noqa: BLE001 - not every annotation kind has every field
                        v = None
                    if v:
                        hidden.append(str(v))
        text = "\n".join(hidden)
        if text.strip() and detect(text):
            out.append("pdf-hidden")
    except Exception:  # noqa: BLE001 - any PDFKit failure: say it was not checked
        return ["pdf-unchecked"]
    return out


def render_page_png(data: bytes, index: int) -> bytes:
    """One page as a PNG (tests use it to look at what the AI would see)."""
    painted = _open(_painted_pages(data, {index: []})).pageAtIndex_(0)
    img = painted.thumbnailOfSize_forBox_((1240, 1754), Quartz.kPDFDisplayBoxMediaBox)
    cg = img.CGImageForProposedRect_context_hints_(None, None, None)[0]
    buf = NSMutableData.data()
    dest = Quartz.CGImageDestinationCreateWithData(buf, "public.png", 1, None)
    Quartz.CGImageDestinationAddImage(dest, cg, None)
    Quartz.CGImageDestinationFinalize(dest)
    return bytes(buf)


filecheck.load_names(sys.modules[__name__])
