"""What the new menu bar panel shows, and what each of its buttons does
(rebuild 2026-12-07, owner decision 22). No window code here — menubar_mac.py
shows this in a native popover; this file is plain Python so it can be tested.

Idle = no work (decision 14): ``state()`` reads only small files (totals.json,
paused.json, policy.json, ruleset.json) — never the records file — and only
while the panel is open. Nothing here talks to the internet.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from . import config, pause, shared, totals, updatecheck
from .mac import browsers

PAUSES = {"15m": 15 * 60, "1h": 60 * 60, "forever": None}
FEEDBACK_URL = "https://omna.dev/feedback"   # same page as Omna for Chrome (owner 2026-12-08, issue 12)

# The same three words as Omna for Chrome (owner 2026-12-08, issue 9), from shared.json.
COUNT_LABELS = shared.COUNT_WORDS
PROOF_LINE = ("Counts and fingerprints only · no hidden value is stored in or exported with this report. "
              "Each record is chained to the one before, so a change shows.")


def _version() -> str:
    """The installed version, shown in the footer as Omna's public number (1.9)."""
    try:
        from importlib.metadata import version
        v = version("omna-plugin")
    except Exception:  # noqa: BLE001
        return ""
    parts = v.split(".")
    return ".".join(parts[:2]) if parts[0] == "1" else v


def _ago(at: float, now: float) -> str:
    s = max(0, int(now - at))
    if s < 60:
        return "now"
    if s < 3600:
        return f"{s // 60}m"
    if s < 86400:
        return f"{s // 3600}h"
    return f"{s // 86400}d"


def _login_on() -> bool:
    if sys.platform != "darwin":
        return False
    try:
        from .mac import app_bundle
        return bool(app_bundle.login_item_enabled())
    except Exception:  # noqa: BLE001 — an unknown answer shows as off
        return False


def _lists() -> dict[str, list[str]]:
    from . import ruleset
    return ruleset.lists()


def warnings(health: dict | None) -> list[str]:
    """Plain sentences for what is only PARTLY protected, from the service's own answer. The old
    menu said these; the rebuilt panel lost them and stayed green (reviewer F03). The "not covered
    on this Wi-Fi" check needs a live Mac network and is not here."""
    if not health:
        return []
    out = []
    if health.get("smart") and health.get("smart_failed") and not (health.get("smart_models") or []):
        out.append("Names and addresses written in sentences are not being hidden: the smart masking "
                   "model did not download. Fast masking still works.")
    if "doors" in health and not (health.get("doors") or {}).get("system"):
        out.append("Browsers and Mac apps are not covered: Omna's Mac-wide setting is turned off.")
    elif health.get("door_ready") is False:
        out.append("Browsers and Mac apps cannot reach Omna right now. See: omna status")
    if health.get("deep_error"):
        out.append("One app you added is not covered. See: omna status")
    return out


def state(running: bool, now: float | None = None, login=_login_on, health: dict | None = None,
          unfinished: str | None = None, around: list[str] | None = None) -> dict:
    """Everything the panel shows. ``running``: did the service answer? ``health``: its answer.
    ``unfinished``: updatecheck.not_finished, read with that answer. ``around``: browsers.around."""
    from . import company, report, ruleset
    from .policy import Policy

    now = time.time() if now is None else now
    st = pause.state()
    paused = pause.masking_off(now)
    left = pause.seconds_left(now) if paused else None
    t = totals.read()
    pol = Policy.load()
    if not running:
        status = ("off", "Omna is not running")
    elif paused:
        status = ("paused", "Protection paused")
    else:
        status = ("on", "Protected on this Mac")
    warn = warnings(health) if running and not paused else []
    if warn or (around and running and not paused):
        status = ("warn", "Partly protected")
    return {
        "on": running and not paused,
        "running": running,
        "paused": paused,
        "pause_kind": ("forever" if st and st.get("forever") else
                       ("1h" if st and st["until"] - st["since"] > 30 * 60 else "15m")) if paused else None,
        "pause_left": left,
        "counts": [t["fields_masked"], t["uploads_protected"], t["sent_as_is"]],
        "labels": list(COUNT_LABELS),
        "recent": [{"what": r.get("what", ""), "app": report.app_words(r.get("app")) or "", "ago": _ago(float(r.get("at") or now), now)}
                   for r in t["recent"][:5]],
        "settings": {
            # Issue 13 (owner 2026-12-08): a working switch, on by default.
            "uploads": bool(pol.file_uploads),
            "restore": bool(pol.restore_browser),
            "login": bool(login()),
        },
        # The two lists (owner item 50, 2026-12-09): "Never hide" and "Always mask".
        **_lists(),
        "notes": ruleset.notes(),       # after the lists: reading them is what takes a word off
        "status": list(status),
        "warnings": warn,
        # A company's computer (open item 17): who decides, and which switches are locked.
        "company": company.load().get("company_name") if company.joined() else None,
        "locked": [k for k, n in (("uploads", "file_uploads"), ("restore", "restore_browser")) if company.set_by(n)],
        "version": unfinished or _version(),
        "unfinished": unfinished,       # item 68: "Update not finished. Omna 1.24 is still running." + one button
        "update": None if unfinished else updatecheck.available(),      # open item 55: "Update available: Omna 1.22" + one button
        # Item 77: "Safari was open while Omna was off. …" + one button.
        "around": {"text": browsers.said(around), "button": browsers.button(around)}
                  if around and running and not paused else None,
        "proof_line": PROOF_LINE,
    }


# ------------------------------------------------------------------ actions

def _omna(*args: str) -> None:
    subprocess.run(config.self_command() + list(args), capture_output=True, timeout=120)


def pause_for(kind: str) -> None:
    if kind not in PAUSES:
        raise ValueError(kind)
    if pause.state():
        pause.end("change")
    pause.begin("menubar", seconds=PAUSES[kind])


def resume() -> None:
    pause.end("click")
    _omna("start", "-d")


def toggle(on: bool) -> None:
    """The big switch (design screen 2): off = a 15-minute pause, which the
    panel's 15m / 1h / Until resumed buttons then change; on = resume."""
    resume() if on else pause_for("15m")


def set_restore(on: bool) -> None:
    from .policy import Policy
    pol = Policy.load()
    pol.restore_browser = bool(on)
    pol.save()


def set_uploads(on: bool) -> None:
    """File uploads (issue 13): on = files are checked like the chat box; off =
    they go as they are, and the record says so."""
    from .policy import Policy
    pol = Policy.load()
    pol.file_uploads = bool(on)
    pol.save()


def set_login(on: bool) -> None:
    if sys.platform != "darwin":
        return
    from .mac import app_bundle
    if on and not app_bundle.login_item_enabled():
        app_bundle.enable_login_item()
    elif not on and app_bundle.login_item_enabled():
        app_bundle.disable_login_item()


def add_never_hide(value: str) -> tuple[str | None, str | None]:
    """A word Omna never hides (the allowlist, `omna allow`). Returns (what went wrong,
    where the word moved from). The same rule as Omna for Chrome (ruleset.change)."""
    from . import ruleset
    return ruleset.change_and_tell(ruleset.NEVER_HIDE, "add", value or "")


def remove_never_hide(value: str) -> None:
    from . import ruleset
    ruleset.change(ruleset.NEVER_HIDE, "remove", value or "")


def add_always_mask(value: str) -> tuple[str | None, str | None]:
    """A word Omna always hides (custom rules, `omna mask-always`)."""
    from . import ruleset
    return ruleset.change_and_tell(ruleset.ALWAYS_MASK, "add", value or "")


def remove_always_mask(value: str) -> None:
    from . import ruleset
    ruleset.change(ruleset.ALWAYS_MASK, "remove", value or "")


def clear_recent() -> None:
    totals.clear_recent()


def open_logs() -> None:
    subprocess.run(["open", "-R", str(config.log_path())], capture_output=True)


def preview(period: str) -> dict:
    """The Export screen's three numbers for Today / 7 days / 30 days. Reads the
    records — only when the person opens Export or picks a period."""
    from . import report

    p = report.build(days=PERIOD_DAYS[period])["plain"]
    return {"counts": [p["fields_masked"], p["uploads_protected"], p["sent_as_is"]]}


PERIOD_DAYS = {"today": 1, "7d": 7, "30d": 30}
PERIOD_WORDS = {"today": "today", "7d": "7 days", "30d": "30 days"}
FORMATS = ("pdf", "json", "csv")


def export_name(period: str, fmt: str, now: float | None = None) -> str:
    """The file name the Save box suggests, e.g. "Omna Proof Report 2026-12-08 (7 days).pdf"."""
    if fmt not in FORMATS:
        raise KeyError(fmt)
    stamp = time.strftime("%Y-%m-%d", time.localtime(now))
    return f"Omna Proof Report {stamp} ({PERIOD_WORDS[period]}).{fmt}"


def export(period: str, fmt: str, out_dir: Path | None = None, now: float | None = None) -> Path:
    """The Proof Report for Today / 7 days / 30 days as PDF, JSON or CSV, written
    into ``out_dir`` (default: Omna's own folder). The menu bar asks WHERE with a
    macOS Save box first (issue 11: saving straight into Downloads made macOS
    ask for Downloads permission) and moves the file there. PDF: an HTML file
    here; menubar_mac.py prints it to PDF."""
    from . import report

    d = report.build(days=PERIOD_DAYS[period])
    out_dir = out_dir or config.home() / "export"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / export_name(period, fmt, now)
    if fmt == "json":
        path.write_text(report.to_export_json(d))
    elif fmt == "csv":
        path.write_text(report.to_csv(d))
    else:
        path = path.with_suffix(".html")
        path.write_text(report.render_html(d))
    return path


def update_now(line: str | None = None) -> None:
    """The panel's Update button (open item 55): the update line, in a real
    Terminal window like the old menu's Uninstall, so the person sees it work
    and can type the Mac password if it is asked. Setup reopens the O."""
    if sys.platform == "darwin":
        subprocess.run(["osascript", "-e", f'tell application "Terminal" to do script "{line or updatecheck.update_line()}"',
                        "-e", 'tell application "Terminal" to activate'], capture_output=True, check=False)


def finish_update() -> None:
    """The same button when an update stopped half-way (item 68)."""
    update_now(updatecheck.finish_line())


def quit_omna() -> None:
    """Quit (decision 5-7): Omna stops, and the list of hidden values is emptied."""
    _omna("stop")
