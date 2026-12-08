"""The new menu bar on a Mac: a native popover (owner decision 22, 2026-12-07).

An icon in the menu bar; a click opens a macOS popover that shows the bundled
page assets/menubar/panel.html (no internet: the page's own rule blocks every
outside load). The page asks for things through the "omna" message handler;
menupanel.py does them.

Idle = no work (decision 14):
* every TICK_SECONDS one check that Omna is alive (crash recovery, the end of a
  timed Pause); the icon is redrawn only when its state changed;
* the panel's numbers are read only while the popover is open (once a second,
  for the Pause countdown), from small files — never the records file.
"""

from __future__ import annotations

import io
import json
import threading
import time
from pathlib import Path

import objc
from AppKit import (NSAlert, NSAlertFirstButtonReturn, NSApplication, NSApplicationActivationPolicyAccessory, NSImage,
                    NSPopover, NSPopoverBehaviorTransient, NSStatusBar, NSVariableStatusItemLength, NSViewController,
                    NSWorkspace)
from Foundation import NSURL, NSData, NSMakeRect, NSMakeSize, NSObject, NSTimer
from PyObjCTools import AppHelper
from WebKit import WKUserContentController, WKWebView, WKWebViewConfiguration

from . import config, menubar, menupanel

TICK_SECONDS = 10
OPEN_REFRESH_SECONDS = 1.0
WIDTH = 340
PAGE = Path(__file__).parent / "assets" / "menubar" / "panel.html"


def _icon(look: str) -> NSImage:
    """"on" = the plain logo; "paused" / "off" = the logo with the old menu
    bar's dot (menubar._icon_image). Always in omna.dev's own colours: never a
    template image — macOS would paint it grey (owner 2026-12-08)."""
    if look == "on":
        img = NSImage.alloc().initWithContentsOfFile_(str(menubar.LOGO_PATH))
    else:
        pil = menubar._icon_image(False)
        buf = io.BytesIO()
        pil.save(buf, format="PNG")
        img = NSImage.alloc().initWithData_(NSData.dataWithBytes_length_(buf.getvalue(), len(buf.getvalue())))
    img.setSize_(NSMakeSize(18, 18))
    return img


_PROTOCOLS = [objc.protocolNamed(n) for n in ("WKScriptMessageHandler", "WKNavigationDelegate", "NSPopoverDelegate")]


class Controller(NSObject, protocols=_PROTOCOLS):
    def initWithPort_(self, port):
        self = objc.super(Controller, self).init()
        if self is None:
            return None
        self.port = int(port)
        self.state = {"paused": False}
        self.running = False
        self.look = None
        self.open_timer = None
        self.pdf_view = None
        return self

    # ------------------------------------------------------------ set up
    def setUp(self):
        bar = NSStatusBar.systemStatusBar()
        self.item = bar.statusItemWithLength_(NSVariableStatusItemLength)
        self.item.button().setTarget_(self)
        self.item.button().setAction_("clicked:")
        self.item.button().setToolTip_("Omna")
        self._set_look("off")

        conf = WKWebViewConfiguration.alloc().init()
        ucc = WKUserContentController.alloc().init()
        ucc.addScriptMessageHandler_name_(self, "omna")
        conf.setUserContentController_(ucc)
        self.web = WKWebView.alloc().initWithFrame_configuration_(NSMakeRect(0, 0, WIDTH, 520), conf)
        self.web.loadFileURL_allowingReadAccessToURL_(NSURL.fileURLWithPath_(str(PAGE)),
                                                      NSURL.fileURLWithPath_(str(PAGE.parent)))
        vc = NSViewController.alloc().init()
        vc.setView_(self.web)
        self.pop = NSPopover.alloc().init()
        self.pop.setContentViewController_(vc)
        self.pop.setBehavior_(NSPopoverBehaviorTransient)
        self.pop.setContentSize_(NSMakeSize(WIDTH, 520))
        self.pop.setDelegate_(self)

        NSTimer.scheduledTimerWithTimeInterval_target_selector_userInfo_repeats_(TICK_SECONDS, self, "tick:", None, True)
        self.tick_(None)

    # ------------------------------------------------------------ the 10-second check
    def tick_(self, _timer):
        threading.Thread(target=self._check, daemon=True).start()

    @objc.python_method
    def _check(self):
        try:
            h = menubar.keep_alive(self.state, self.port)
        except Exception:  # noqa: BLE001 — the check must keep running (#35)
            h = None
        running = h is not None
        look = "on" if running and not menupanel.pause.masking_off() else ("paused" if running else "off")
        AppHelper.callAfter(self._apply, running, look)

    @objc.python_method
    def _apply(self, running, look):
        self.running = running
        if look != self.look:
            self._set_look(look)

    @objc.python_method
    def _set_look(self, look):
        self.look = look
        self.item.button().setImage_(_icon(look))

    # ------------------------------------------------------------ the popover
    def clicked_(self, _sender):
        if self.pop.isShown():
            self.pop.performClose_(None)
            return
        NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
        self.pop.showRelativeToRect_ofView_preferredEdge_(self.item.button().bounds(), self.item.button(), 1)
        self.push()
        self.open_timer = NSTimer.scheduledTimerWithTimeInterval_target_selector_userInfo_repeats_(
            OPEN_REFRESH_SECONDS, self, "openTick:", None, True)

    def popoverDidClose_(self, _note):
        if self.open_timer is not None:
            self.open_timer.invalidate()
            self.open_timer = None

    def openTick_(self, _timer):
        self.push()

    @objc.python_method
    def push(self):
        try:
            s = menupanel.state(self.running)
        except Exception as e:  # noqa: BLE001
            print(f"omna menubar: state failed: {type(e).__name__}: {e}", flush=True)
            return
        self._js(f"render({json.dumps(s)})")

    @objc.python_method
    def _js(self, code: str):
        self.web.evaluateJavaScript_completionHandler_(code, None)

    # ------------------------------------------------------------ the page's buttons
    def userContentController_didReceiveScriptMessage_(self, _ucc, message):
        body = message.body()
        try:
            action = str(body["action"])
            arg = body["arg"]
        except Exception:  # noqa: BLE001
            return
        self.handle(action, arg)

    @objc.python_method
    def handle(self, action, arg):
        if action == "ready":
            self.push()
        elif action == "resize":
            try:
                h = max(200, min(760, int(arg)))
            except (TypeError, ValueError):
                return
            self.pop.setContentSize_(NSMakeSize(WIDTH, h))
        elif action in ("toggle", "pause", "resume"):
            fn = {"toggle": lambda: menupanel.toggle(bool(arg)), "pause": lambda: menupanel.pause_for(str(arg)),
                  "resume": menupanel.resume}[action]
            self._background(fn)
        elif action == "restore":
            menupanel.set_restore(bool(arg))
            self.push()
        elif action == "login":
            self._background(lambda: menupanel.set_login(bool(arg)))
        elif action == "clear_recent":
            menupanel.clear_recent()
            self.push()
        elif action == "exc_add":
            err = menupanel.add_exception(str(arg or ""))
            self._js(f"excError({json.dumps(err or '')})")
            self.push()
        elif action == "exc_remove":
            menupanel.remove_exception(str(arg or ""))
            self.push()
        elif action == "logs":
            menupanel.open_logs()
        elif action == "feedback":
            NSWorkspace.sharedWorkspace().openURL_(NSURL.URLWithString_(menupanel.FEEDBACK_URL))
        elif action == "preview":
            def run():
                p = menupanel.preview(str(arg))
                AppHelper.callAfter(self._js, f"preview({json.dumps(p)})")
            threading.Thread(target=run, daemon=True).start()
        elif action == "export":
            self._export(dict(arg or {}))
        elif action == "quit":
            self._quit()

    @objc.python_method
    def _background(self, fn):
        def run():
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                print(f"omna menubar: action failed: {type(e).__name__}: {e}", flush=True)
            AppHelper.callAfter(self.tick_, None)
            AppHelper.callAfter(self.push)
        threading.Thread(target=run, daemon=True).start()

    # ------------------------------------------------------------ export
    @objc.python_method
    def _export(self, arg):
        period, fmt = str(arg.get("period", "today")), str(arg.get("format", "pdf"))

        def run():
            try:
                path = menupanel.export(period, fmt)
            except Exception as e:  # noqa: BLE001
                AppHelper.callAfter(self._js, f"exported({json.dumps('Could not save: ' + type(e).__name__)})")
                return
            AppHelper.callAfter(self._saved, path, fmt)
        threading.Thread(target=run, daemon=True).start()

    @objc.python_method
    def _saved(self, path, fmt):
        if fmt != "pdf":
            self._done(path)
            return
        # PDF: the report page, printed by WebKit on this Mac (no internet).
        self.pdf_path = path
        self.pdf_view = WKWebView.alloc().initWithFrame_(NSMakeRect(0, 0, 1100, 1400))
        self.pdf_view.setNavigationDelegate_(self)
        self.pdf_view.loadFileURL_allowingReadAccessToURL_(NSURL.fileURLWithPath_(str(path)),
                                                           NSURL.fileURLWithPath_(str(path.parent)))

    def webView_didFinishNavigation_(self, view, _nav):
        if view is not self.pdf_view:
            return

        def made(data, error):
            html_path = self.pdf_path
            if data is None:
                AppHelper.callAfter(self._done, html_path)
                return
            pdf = html_path.with_suffix(".pdf")
            pdf.write_bytes(bytes(data))
            try:
                html_path.unlink()
            except OSError:
                pass
            AppHelper.callAfter(self._done, pdf)
        view.createPDFWithConfiguration_completionHandler_(None, made)

    @objc.python_method
    def _done(self, path):
        self._js(f"exported({json.dumps('Saved to Downloads: ' + Path(path).name)})")
        NSWorkspace.sharedWorkspace().activateFileViewerSelectingURLs_([NSURL.fileURLWithPath_(str(path))])

    # ------------------------------------------------------------ quit
    @objc.python_method
    def _quit(self):
        self.pop.performClose_(None)
        alert = NSAlert.alloc().init()
        alert.setMessageText_("Quit Omna?")
        alert.setInformativeText_("Omna stops masking on this Mac, and forgets the private details it hid in this "
                                  "session. Open Omna again to turn it back on.")
        alert.addButtonWithTitle_("Quit Omna")
        alert.addButtonWithTitle_("Cancel")
        NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
        if alert.runModal() != NSAlertFirstButtonReturn:
            return
        self.state["paused"] = True            # no crash recovery from here on
        try:
            menupanel.quit_omna()
        finally:
            try:
                from .mac import launchd
                launchd.bootout(launchd.MENUBAR_LABEL)
            except Exception:  # noqa: BLE001
                pass
            AppHelper.stopEventLoop()


def run(port: int = config.DEFAULT_PORT) -> int:
    app = NSApplication.sharedApplication()
    app.setActivationPolicy_(NSApplicationActivationPolicyAccessory)
    ctl = Controller.alloc().initWithPort_(port)
    ctl.setUp()
    run.controller = ctl          # keep it alive
    AppHelper.runEventLoop()
    return 0
