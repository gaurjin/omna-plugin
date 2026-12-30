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

import sys
from collections.abc import Callable

try:
    import Quartz  # type: ignore[import-not-found]
    from AppKit import NSImage  # type: ignore[import-not-found]
    from Foundation import NSData, NSMakeRange, NSValue  # type: ignore[import-not-found]
    from Quartz import PDFDocument, PDFPage  # type: ignore[import-not-found]

    _HAVE_PDFKIT = True
except Exception:  # noqa: BLE001 - any import problem means "no PDF masking here"
    _HAVE_PDFKIT = False

SCALE = 2.0      # 144 dpi: readable for the AI, not huge
PAD = 2.0        # points of margin around each box
MAX_PAGES = 2000
SURE_PAGES = 1000   # up to here it also works with something blacked out on every page
QUALITY = 0.5       # of a painted page's picture: smaller, reads the same
MAX_PAGE_DIMENSION = 16_384
MAX_PAGE_PIXELS = 40_000_000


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


def too_long(data: bytes) -> bool:
    """Why it was not checked, for Omna for Chrome's note ("PDFs over 1,000 pages are too big")."""
    doc = _open(data) if available() else None
    return doc is not None and doc.pageCount() > SURE_PAGES


def _bitmap_dimensions(box):
    try:
        w, h = int(box.size.width * SCALE), int(box.size.height * SCALE)
    except (AttributeError, OverflowError, TypeError, ValueError):
        return None
    if w <= 0 or h <= 0 or w > MAX_PAGE_DIMENSION or h > MAX_PAGE_DIMENSION or w * h > MAX_PAGE_PIXELS:
        return None
    return w, h


def _painted_page(page, rects):
    box = page.boundsForBox_(Quartz.kPDFDisplayBoxMediaBox)
    size = _bitmap_dimensions(box)
    if size is None:
        return None
    w, h = size
    ctx = Quartz.CGBitmapContextCreate(
        None, w, h, 8, 0, Quartz.CGColorSpaceCreateDeviceRGB(), Quartz.kCGImageAlphaPremultipliedLast,
    )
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
    if img is None:
        return None
    return PDFPage.alloc().initWithImage_options_(
        NSImage.alloc().initWithCGImage_size_(img, (box.size.width, box.size.height)),
        {Quartz.PDFPageImageInitializationOptionCompressionQuality: QUALITY,
         Quartz.PDFPageImageInitializationOptionMediaBox: NSValue.valueWithRect_(Quartz.CGRectMake(0, 0, box.size.width, box.size.height))})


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
        if doc is None or doc.pageCount() > MAX_PAGES:
            return None
        out = PDFDocument.alloc().init()
        found: list[dict] = []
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
                out.insertPage_atIndex_(page.copy(), out.pageCount())
                continue
            rects = _value_rects(page, text, spans)
            if len(rects) < len(spans):
                return None  # a value we can't locate can't be hidden — don't pretend
            painted = _painted_page(page, rects)
            if painted is None:
                return None
            out.insertPage_atIndex_(painted, out.pageCount())
            found.extend(spans)
        if not found:
            return data, []
        result = out.dataRepresentation()
        return (bytes(result), found) if result is not None else None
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
    from Foundation import NSMutableData  # type: ignore[import-not-found]

    doc = _open(data)
    page = doc.pageAtIndex_(index)
    painted = _painted_page(page, [])
    img = painted.thumbnailOfSize_forBox_((1240, 1754), Quartz.kPDFDisplayBoxMediaBox)
    cg = img.CGImageForProposedRect_context_hints_(None, None, None)[0]
    buf = NSMutableData.data()
    dest = Quartz.CGImageDestinationCreateWithData(buf, "public.png", 1, None)
    Quartz.CGImageDestinationAddImage(dest, cg, None)
    Quartz.CGImageDestinationFinalize(dest)
    return bytes(buf)
