"""Two small additions to pystray's Mac menu (issue 14, 2026-12-05).

1. Info lines in black, not grey. macOS greys every menu line that cannot be
   clicked, and the owner read grey lines as "does not make any sense". The
   retired Mac app's trick (native/src/menubar/tray.rs): the info lines CAN be
   clicked, and a click does nothing. A line whose ``omna_style`` is "alert"
   (Omna paused or off, something not covered) is drawn in red.
2. Keyboard shortcuts: ``omna_key`` "p" / "," / "q" is shown as ⌘P / ⌘, / ⌘Q
   and works while the menu is open. Pause was ⌘. (the retired Mac app's key)
   until issue 10 (owner 2026-12-07): macOS reads ⌘. as "cancel", so it closed
   the open menu and did nothing — checked on the real menu.

Everywhere else (Linux, or if this fails) the menu is pystray's plain menu.
"""

from __future__ import annotations

import sys


def icon_class():
    """pystray's Icon, taught ``omna_style`` and ``omna_key`` (Mac only)."""
    import pystray

    if sys.platform != "darwin":
        return pystray.Icon

    class OmnaIcon(pystray.Icon):
        def _create_menu_item(self, descriptor, callbacks):
            item = super()._create_menu_item(descriptor, callbacks)
            try:
                key = getattr(descriptor, "omna_key", None)
                if key:
                    import AppKit

                    item.setKeyEquivalent_(key)
                    item.setKeyEquivalentModifierMask_(AppKit.NSEventModifierFlagCommand)
                if getattr(descriptor, "omna_style", None) == "alert":
                    import AppKit
                    import Foundation

                    item.setAttributedTitle_(Foundation.NSAttributedString.alloc().initWithString_attributes_(
                        descriptor.text, {AppKit.NSForegroundColorAttributeName: AppKit.NSColor.systemRedColor(),
                                          AppKit.NSFontAttributeName: AppKit.NSFont.menuFontOfSize_(0)}))
            except Exception:  # noqa: BLE001 — a plain line is still readable
                pass
            return item

    return OmnaIcon
