"""A status block at the top of the menu-bar menu, drawn in normal black text
(issue 14, 2026-12-03).

macOS greys out every menu line that cannot be clicked, even when it is told
to draw it black (checked on this Mac: an unclickable line with black text
still came out grey). The owner read grey lines as "does not make any sense".
The Mac's own Wi-Fi and Bluetooth menus solve this with a small drawn panel
at the top; this does the same.

A ``pystray.MenuItem`` that carries ``omna_panel = [(text, style), ...]`` is
drawn as that panel (style: "title", "alert" or "text"). Everywhere else
(Linux, or if drawing fails) it falls back to plain lines.
"""

from __future__ import annotations

import sys

PAD_X, PAD_Y, GAP = 14, 4, 2


def panel_item(*lines: tuple[str, str]):
    import pystray

    # Plain-line fallback (Linux, or drawing failed): every line, red ones included.
    item = pystray.MenuItem(" · ".join(text for text, _style in lines), None, enabled=False)
    item.omna_panel = list(lines)
    return item


def _panel_view(lines):
    import AppKit

    fields = []
    for text, style in lines:
        f = AppKit.NSTextField.labelWithString_(text)
        size = AppKit.NSFont.menuFontOfSize_(0).pointSize()
        if style in ("title", "alert"):
            f.setFont_(AppKit.NSFont.boldSystemFontOfSize_(size))
        else:
            f.setFont_(AppKit.NSFont.menuFontOfSize_(size))
        f.setTextColor_(AppKit.NSColor.systemRedColor() if style == "alert" else AppKit.NSColor.labelColor())
        f.sizeToFit()
        fields.append(f)
    width = max(f.frame().size.width for f in fields) + 2 * PAD_X
    height = sum(f.frame().size.height for f in fields) + GAP * (len(fields) - 1) + 2 * PAD_Y
    view = AppKit.NSView.alloc().initWithFrame_(((0, 0), (width, height)))
    y = height - PAD_Y
    for f in fields:
        h = f.frame().size.height
        y -= h
        f.setFrameOrigin_((PAD_X, y))
        view.addSubview_(f)
        y -= GAP
    return view


def icon_class():
    """pystray's Icon, taught to draw ``omna_panel`` items (Mac only)."""
    import pystray

    if sys.platform != "darwin":
        return pystray.Icon

    class OmnaIcon(pystray.Icon):
        def _create_menu_item(self, descriptor, callbacks):
            item = super()._create_menu_item(descriptor, callbacks)
            lines = getattr(descriptor, "omna_panel", None)
            if lines:
                try:
                    item.setView_(_panel_view(lines))
                except Exception:  # noqa: BLE001 — a plain grey line is still readable
                    pass
            return item

    return OmnaIcon
