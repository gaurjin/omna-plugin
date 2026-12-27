"""One file that says what the plugin covers: which hostnames count as AI,
which tools are wired, which apps are masked / bypassed / deep-captured,
and which doors are open. ``~/.omna/policy.json`` (0600). This is also the
file an organisation will ship to every machine later; keep it flat."""

from __future__ import annotations

import json
import os
import re
import secrets
from dataclasses import dataclass, field

from . import config
from .sites import all_hosts
from .style import STYLES, TOKENS

# Every built-in AI host. The list itself, with why each host is on it, lives
# in sites.py — the one table of what Omna knows about each AI site.
DEFAULT_HOSTS = all_hosts()

APP_ACTIONS = ("mask", "bypass")


@dataclass
class Policy:
    version: int = 1
    hosts: list[str] = field(default_factory=lambda: list(DEFAULT_HOSTS))
    # Built-in hosts the user deliberately removed (`omna hosts remove`). Kept
    # separately so that hosts ADDED to DEFAULT_HOSTS in a later version still
    # reach policies saved earlier, while a deliberate removal stays removed.
    removed_hosts: list[str] = field(default_factory=list)
    tools: dict[str, str] = field(default_factory=lambda: {"claude-code": "on"})
    apps: dict[str, str] = field(default_factory=dict)      # app name -> mask | bypass
    deep_apps: list[str] = field(default_factory=list)      # Stage 3: captured by the deep door
    doors: dict[str, bool] = field(default_factory=lambda: {"api": True, "system": True, "deep": False})
    reports_enabled: bool = True   # local receipts (counts only, never values) — off means none are written
    # Put real values back into BROWSER replies (the system door only). Off means
    # you read `[EMAIL_1]` in the page instead of the name. Deliberately scoped to
    # the browser: the API and deep doors always restore TEXT, because there a
    # token reaching the tool breaks it outright. What goes back into a TOOL
    # CALL (a command, a file the agent writes) is decided by `tool_calls`
    # below — secrets stay stand-ins there by default (finding 2).
    # Masking is NOT affected by this and never optional.
    # File uploads (owner 2026-12-08, issue 13): a working switch, like Restore on
    # reply — each client chooses. On (default) = every attached file is checked
    # like the chat box; off = files go as they are, and the record says so.
    file_uploads: bool = True
    restore_browser: bool = False  # like Omna for Chrome's "Restore on reply (shield mode)": off unless turned on (owner 2026-11-22)
    # How a masked value is WRITTEN: numbered tokens (the default) or a
    # realistic fake value. This is a safety choice, not a preference — a
    # leftover token is visibly wrong, a leftover fake value looks like real
    # data — so `style.py` decides which doors may honour it, and refuses the
    # realistic style anywhere that reaches a tool which writes files. Kept
    # here because this is also the file an organisation ships to every machine.
    style: str = TOKENS
    # What may be put back into an agent's TOOL CALLS — commands it runs,
    # files it writes (security review 2026-11-11, finding 2; owner "A"). A
    # secret in a command a poisoned page talked the model into went to a
    # stranger. Secrets: off (the stand-in stays). Personal data: on.
    # Re-read live (``live_tool_rule``): the CLI / menu bar change it while the
    # proxy runs, and the old `--no-restore-secrets` start flag was lost on
    # every restart.
    tool_calls: dict[str, bool] = field(default_factory=lambda: {"secrets": False, "personal": True})
    # False = secrets are redacted for good ("[REDACTED:KIND]"), never kept to
    # be put back. Was only the `--no-restore-secrets` START FLAG, so any
    # restart that could not ask a healthy running daemon how it was started
    # (a crash + `omna ensure`, the menu bar, the login job) silently went
    # back to restoring (security review 2026-11-11, lead L1). Saved here;
    # `omna start --no-restore-secrets` / `--restore-secrets` change it.
    restore_secrets: bool = True
    # Extra browser origins allowed to read replies through the API door
    # (#137a). Local origins (localhost / 127.0.0.1 / [::1], any port) are
    # always allowed and are not listed here. Anything added here is a
    # deliberate widening — a page from that origin can then use this machine's
    # proxy — so it stays empty unless someone sets it.
    cors_origins: list[str] = field(default_factory=list)
    # Smart masking (on-device models): "on" | "off". OFF by default (owner
    # 2026-12-15: on coding work nearly every smart catch was a code
    # word, not a name); `omna smart on`. It was on by default from
    # 0.6.15 to 1.17, and every install saved "on" whether chosen or not, so a
    # saved "on" counts only with "smart_chosen" beside it (written from 1.18).
    smart: str = "off"
    # The OpenAI privacy-filter model (part of smart masking): "on" | "off".
    # OFF by default (owner 2026-11-22: speed and leaks are the two winning
    # metrics; one long text pushed the service to 9.5 GB, #24): the compact
    # model + fast rules run. Kept as an opt-in, never deleted:
    # `omna privacy-filter on`. Old settings files without it get "off".
    privacy_filter: str = "off"
    # Crash reports: "unset" | "on" | "off". OFF until the person says yes —
    # the only posture consistent with "nothing is
    # sent to Omna". The difference from a hidden opt-in is that we ASK, once,
    # the first time it actually matters. "off" is final and never re-asked.
    crash_reports: str = "unset"
    # Outbound TLS (see upstream_tls.py). Omna opens your request, so verifying
    # the provider on the way out is our job. Both OFF by default:
    #   tls_strict — verify providers against certifi, NOT your machine's trust
    #     store (which `omna init` itself added a CA to, for the inbound side).
    #   tls_pins   — {host: [base64 SHA-256 of SubjectPublicKeyInfo, ...]}.
    #     Empty by design: an unattended pin is a time bomb, because providers
    #     rotate certificates. You add the ones you will maintain.
    tls_strict: bool = False
    tls_pins: dict[str, list[str]] = field(default_factory=dict)
    # Set only when a company enrols this machine (`omna enroll`, or --org/--dept
    # on the install line). Empty on a personal install, and nothing about them
    # ever leaves the machine on its own — they exist so that a report EXPORTED
    # by hand can be grouped by department and company. See report.share().
    org: str = ""
    dept: str = ""
    # Stable, random, machine-local. Lets an admin tell two exported reports
    # apart (and spot a re-send of the same one) without a username, hostname,
    # serial or any other real identifier being involved.
    device_id: str = ""
    # The person's own values under a company's locked ones (never saved as such).
    _mine: dict = field(default_factory=dict, repr=False, compare=False)

    # ------------------------------------------------------------ persistence
    @classmethod
    def load(cls) -> "Policy":
        return cls._own_settings()._with_company()

    @classmethod
    def _own_settings(cls) -> "Policy":
        p = config.policy_path()
        if not p.exists():
            return cls()
        try:
            data = json.loads(p.read_text())
            pol = cls()
            pol.version = int(data.get("version", 1))
            pol.removed_hosts = [str(h).lower() for h in data.get("removed_hosts", [])]
            saved = [h.lower() for h in data.get("hosts", pol.hosts)]
            pol.hosts = saved + [h for h in DEFAULT_HOSTS if h not in saved and h not in pol.removed_hosts]
            pol.tools = dict(data.get("tools", pol.tools))
            pol.apps = dict(data.get("apps", {}))
            pol.deep_apps = list(data.get("deep_apps", []))
            pol.doors = {**pol.doors, **data.get("doors", {})}
            pol.reports_enabled = bool(data.get("reports_enabled", True))
            # Counts only when the PERSON turned it on after 2026-11-22: older
            # installs saved true without anyone choosing it (owner: off everywhere).
            pol.file_uploads = bool(data.get("file_uploads", True))
            pol.restore_browser = bool(data.get("restore_browser", False)) and bool(data.get("restore_chosen", False))
            st = str(data.get("style", TOKENS))
            pol.style = st if st in STYLES else TOKENS
            tc = data.get("tool_calls") or {}
            pol.tool_calls = {"secrets": bool(tc.get("secrets", False)) if isinstance(tc, dict) else False,
                              "personal": bool(tc.get("personal", True)) if isinstance(tc, dict) else True}
            pol.restore_secrets = bool(data.get("restore_secrets", True))
            pol.cors_origins = [str(o) for o in data.get("cors_origins", [])]
            pol.smart = "on" if data.get("smart") == "on" and data.get("smart_chosen") else "off"
            pf = str(data.get("privacy_filter", "off"))
            pol.privacy_filter = pf if pf in ("on", "off") else "off"
            cr = str(data.get("crash_reports", "unset"))
            pol.crash_reports = cr if cr in ("unset", "on", "off") else "unset"
            pol.tls_strict = bool(data.get("tls_strict", False))
            pol.tls_pins = {str(k).lower(): [str(v) for v in (vs or [])]
                            for k, vs in (data.get("tls_pins") or {}).items()}
            pol.org = str(data.get("org", "") or "")
            pol.dept = str(data.get("dept", "") or "")
            pol.device_id = str(data.get("device_id", "") or "")
            return pol
        except Exception:
            return cls()

    # A company's locked settings (company.py) are laid over the person's own
    # when they are read, and never written into this file: leaving the company
    # brings the person's own settings back.
    def _with_company(self) -> "Policy":
        from . import company
        rules = company.locked()
        self._mine = {}
        for k in ("file_uploads", "restore_browser", "restore_secrets"):
            if isinstance(rules.get(k), bool):
                self._mine[k] = getattr(self, k)
                setattr(self, k, rules[k])
        if isinstance(rules.get("smart"), bool):
            self._mine["smart"] = self.smart
            self.smart = "on" if rules["smart"] else "off"
        tools = rules.get("tool_calls")
        if isinstance(tools, dict) and any(isinstance(v, bool) for v in tools.values()):
            # The console asks "hide it in tool results"; this setting is "put it back".
            self._mine["tool_calls"] = dict(self.tool_calls)
            self.tool_calls = {**self.tool_calls, **{k: not v for k, v in tools.items()
                                                     if k in ("secrets", "personal") and isinstance(v, bool)}}
        return self

    def own(self, setting: str):
        """The person's own value, also while the company locks another one."""
        return self._mine.get(setting, getattr(self, setting)) if self._mine else getattr(self, setting)

    def set_own(self, setting: str, value) -> None:
        if setting in self._mine:
            self._mine[setting] = value
        else:
            setattr(self, setting, value)

    def save(self) -> None:
        config.ensure_home()
        p = config.policy_path()
        tmp = p.with_suffix(".json.tmp")
        payload = {
            "version": self.version,
            "hosts": sorted(set(h.lower() for h in self.hosts)),
            "removed_hosts": sorted(set(self.removed_hosts)),
            "tools": self.tools,
            "apps": self.apps,
            "deep_apps": self.deep_apps,
            "doors": self.doors,
            "reports_enabled": self.reports_enabled,
            "file_uploads": self.file_uploads,
            "restore_browser": self.restore_browser,
            "restore_chosen": self.restore_browser,   # a saved true is the person's own choice
            "style": self.style,
            "tool_calls": self.tool_calls,
            "restore_secrets": self.restore_secrets,
            "cors_origins": self.cors_origins,
            "smart": self.smart,
            "smart_chosen": self.smart == "on",
            "privacy_filter": self.privacy_filter,
            "crash_reports": self.crash_reports,
            "tls_strict": self.tls_strict,
            "tls_pins": self.tls_pins,
            "org": self.org,
            "dept": self.dept,
            "device_id": self.device_id,
        }
        payload.update({k: self._mine[k] for k in self._mine})
        payload["restore_chosen"] = payload["restore_browser"]
        payload["smart_chosen"] = payload["smart"] == "on"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)  # Guarantee 0600 even if tmp file existed at different mode
        with os.fdopen(fd, "w") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")
        os.replace(tmp, p)

    # ------------------------------------------------------------ enrolment
    def enroll(self, org: str = "", dept: str = "") -> None:
        """Tag this machine as belonging to a company/department.

        Mints a random device id on first enrolment so exported reports can be
        told apart without ever carrying a username or hostname. Passing an
        empty string leaves that field alone, so `--dept` can be changed later
        without re-stating `--org`.
        """
        if org:
            self.org = org.strip()
        if dept:
            self.dept = dept.strip()
        if (self.org or self.dept) and not self.device_id:
            self.device_id = secrets.token_hex(8)

    def unenroll(self) -> None:
        """Drop the company tags. The device id goes too — keeping it would
        leave a stable identifier behind for a machine that is no longer part
        of any company report."""
        self.org = ""
        self.dept = ""
        self.device_id = ""

    # ------------------------------------------------------------ hosts
    def is_ai_host(self, host: str) -> bool:
        h = host.lower().rstrip(".")
        return any(h == a or h.endswith("." + a) for a in self.hosts)

    def add_host(self, host: str) -> None:
        h = host.lower().strip()
        if h and h not in self.hosts:
            self.hosts.append(h)
        self.removed_hosts = [r for r in self.removed_hosts if r != h]

    def remove_host(self, host: str) -> None:
        h = host.lower().strip()
        self.hosts = [x for x in self.hosts if x != h]
        if h in DEFAULT_HOSTS and h not in self.removed_hosts:
            self.removed_hosts.append(h)

    def allow_hosts(self) -> list[str]:
        """Regexes for mitmproxy's ``allow_hosts`` (matched against ``host:port`` and ``sni:port``)."""
        return [rf"(^|\.){re.escape(h)}:443$" for h in self.hosts]

    def pac(self, system_port: int) -> str:
        hosts = json.dumps(sorted(self.hosts))
        return (
            "function FindProxyForURL(url, host) {\n"
            f"  var hosts = {hosts};\n"
            "  host = host.toLowerCase();\n"
            "  for (var i = 0; i < hosts.length; i++) {\n"
            "    if (host == hosts[i] || dnsDomainIs(host, '.' + hosts[i])) "
            f'return "PROXY 127.0.0.1:{system_port}; DIRECT";\n'
            "  }\n"
            '  return "DIRECT";\n'
            "}\n"
        )

    # ------------------------------------------------------------ apps
    def app_action(self, app: str | None) -> str:
        if not app:
            return "mask"
        for name, action in self.apps.items():
            if name.lower() == app.lower():
                return action
        return "mask"

    def set_app(self, app: str, action: str) -> None:
        if action not in APP_ACTIONS:
            raise ValueError(f"action must be one of {APP_ACTIONS}")
        for name in list(self.apps):
            if name.lower() == app.lower():
                del self.apps[name]
        self.apps[app] = action


_live_cache: tuple[tuple, "Policy"] | None = None


def live_policy() -> "Policy":
    """The policy as it is on disk NOW: another process — the CLI, the menu
    bar — may have changed it since the proxy started. Re-read only when the
    file changed (one ``stat`` per call otherwise)."""
    global _live_cache
    path = config.policy_path()
    from . import company
    try:
        st = path.stat()
    except OSError:
        return Policy()._with_company()
    stamp = (str(path), st.st_mtime_ns, st.st_size, company.stamp())
    if _live_cache is None or _live_cache[0] != stamp:
        _live_cache = (stamp, Policy.load())
    return _live_cache[1]


def live_tool_rule():
    """What may go back into a tool call right now (finding 2)."""
    from .engine import ToolRule
    tc = live_policy().tool_calls
    return ToolRule(secrets=bool(tc.get("secrets", False)), personal=bool(tc.get("personal", True)))


def restore_on() -> bool:
    """Restore on reply — ONE switch for every app (owner 2026-12-08, issue 14).

    On = real values come back in every browser, desktop app and agent; off
    (the default) = the stand-ins stay everywhere. Secrets in an agent's tool
    calls still follow ``tool_calls`` when it is on."""
    return live_policy().restore_browser


def file_uploads_on() -> bool:
    """File uploads (issue 13): on by default; off = files go as they are."""
    return live_policy().file_uploads
