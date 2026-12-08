"""What the new menu bar panel shows, and what each of its buttons does
(rebuild 2026-12-07, owner decision 22). No window code here — menubar_mac.py
shows this in a native popover; this file is plain Python so it can be tested.

Idle = no work (decision 14): ``state()`` reads only small files (totals.json,
paused.json, policy.json, ruleset.json) — never the records file — and only
while the panel is open. Nothing here talks to the internet.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

from . import config, pause, totals

PAUSES = {"15m": 15 * 60, "1h": 60 * 60, "forever": None}
FEEDBACK_URL = "https://github.com/gaurjin/omna-plugin/issues"

# Flagged words (decision 22 — "flag, don't silently change"): the design said
# "Secrets hidden", but the number counts personal details too; and
# "Zero-knowledge proof", which is not what the report is. The true words:
COUNT_LABELS = ("Details hidden", "Uploads protected", "Sent as-is")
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


def _exceptions() -> list[str]:
    from . import ruleset
    return list(ruleset.summary().get("never") or [])


def state(running: bool, now: float | None = None, login=_login_on) -> dict:
    """Everything the panel shows. ``running``: did the service answer?"""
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
    return {
        "on": running and not paused,
        "running": running,
        "paused": paused,
        "pause_kind": ("forever" if st and st.get("forever") else
                       ("1h" if st and st["until"] - st["since"] > 30 * 60 else "15m")) if paused else None,
        "pause_left": left,
        "counts": [t["fields_masked"], t["uploads_protected"], t["sent_as_is"]],
        "labels": list(COUNT_LABELS),
        "recent": [{"what": r.get("what", ""), "app": r.get("app", ""), "ago": _ago(float(r.get("at") or now), now)}
                   for r in t["recent"][:5]],
        "settings": {
            # Decision 10: files are always checked and masked — shown on, not switchable (flagged).
            "uploads": True, "uploads_locked": True,
            "restore": bool(pol.restore_browser),
            "login": bool(login()),
        },
        "exceptions": _exceptions(),
        "status": list(status),
        "version": _version(),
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


def set_login(on: bool) -> None:
    if sys.platform != "darwin":
        return
    from .mac import app_bundle
    if on and not app_bundle.login_item_enabled():
        app_bundle.enable_login_item()
    elif not on and app_bundle.login_item_enabled():
        app_bundle.disable_login_item()


def add_exception(value: str) -> str | None:
    """A value never to mask (the existing allowlist, `omna allow`). Returns an
    error sentence, or None."""
    value = (value or "").strip()
    if len(value) < 2 or len(value) > 200 or "\n" in value:
        return "Type one value, 2 to 200 characters."
    from .engine import MaskingSession
    MaskingSession().allow(value)
    return None


def remove_exception(value: str) -> None:
    from . import ruleset
    p = config.ruleset_path()
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    pat = re.escape(value)
    data["allowlist"] = [x for x in data.get("allowlist") or [] if x not in (pat, value)]
    ruleset.write(data)


def clear_recent() -> None:
    totals.clear_recent()


def open_logs() -> None:
    subprocess.run(["open", "-R", str(config.log_path())], capture_output=True)


def preview(period: str) -> dict:
    """The Export screen's three numbers for Today / 7 days / 30 days. Reads the
    records — only when the person opens Export or picks a period."""
    from . import report

    d = report.build(days={"today": 1, "7d": 7, "30d": 30}[period])
    details = sum((d.get("by_kind_once") or d["by_kind"]).values())
    return {"counts": [details, d["uploads_protected"], d["sent_as_is"]]}


def export(period: str, fmt: str, out_dir: Path | None = None, now: float | None = None) -> Path:
    """The Proof Report for Today / 7 days / 30 days as PDF, JSON or CSV, saved
    in Downloads. PDF: an HTML file here; menubar_mac.py prints it to PDF."""
    from . import report

    days = {"today": 1, "7d": 7, "30d": 30}[period]
    fmt = {"pdf": "pdf", "json": "json", "csv": "csv"}[fmt]
    d = report.build(days=days)
    out_dir = out_dir or Path.home() / "Downloads"
    stamp = time.strftime("%Y-%m-%d", time.localtime(now))
    base = out_dir / f"Omna Proof Report {stamp} ({ {'today': 'today', '7d': '7 days', '30d': '30 days'}[period] })"
    if fmt == "json":
        path = base.with_suffix(".json")
        path.write_text(report.to_json(d))
    elif fmt == "csv":
        path = base.with_suffix(".csv")
        path.write_text(report.to_csv(d))
    else:
        path = base.with_suffix(".html")
        path.write_text(report.render_html(d))
    return path


def quit_omna() -> None:
    """Quit (decision 5-7): Omna stops, and the list of hidden values is emptied."""
    _omna("stop")
