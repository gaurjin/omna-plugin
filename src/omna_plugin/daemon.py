"""Run every door in one process: the API door (uvicorn) and the mitmproxy
master (system door + deep door), sharing one Policy and one Pipeline/
MaskingSession, with one clean shutdown path (an ``asyncio.Event``).

The API door's own request-handling runs on a dedicated OS thread with its
own event loop. That is what lets a caller in THIS SAME PROCESS reach it with
a plain, synchronous HTTP client (e.g. a health check, or a test) without
deadlocking: a synchronous call blocks whatever thread calls it, and if that
happened to be the same thread serving the request, the request could never
be answered. The system/deep door (mitmproxy) and the coordinating ``stop``
wait live on the outer event loop, the one returned by ``asyncio.run``.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import signal
import socket
import threading
import time

import uvicorn

from . import config, crashlog
from .engine import MaskingSession, engine_version
from .pipeline import Pipeline
from .policy import Policy
from .procs import ProcessResolver
from .proxy import create_app
from .system_door import OmnaAddon, build_master, start_deep


def _notify(text: str) -> None:
    subprocess.run(["osascript", "-e", f'display notification "{text}" with title "Omna"'],
                   capture_output=True, timeout=10)


def daily_reminder(today: str | None = None) -> None:
    """A gentle Mac notification, at most once a day, offering the two switches
    that stay opt-in and are still off: smart masking and the privacy filter
    (owner 2026-12-15). Nothing when both are on."""
    if sys.platform != "darwin" or os.environ.get("OMNA_NO_NOTIFY"):
        return
    pol = Policy.load()
    offers = []
    if pol.smart != "on":
        offers.append("Work about people (legal, health, HR, clients)? Turn on smart masking: omna smart on.")
    from . import smart as smart_models
    if pol.privacy_filter != "on" and smart_models.full_model_fits():   # it cannot run on a small Mac
        offers.append("For extra name checks, also: omna privacy-filter on.")
    marker = config.home() / "reminder_shown"
    today = today or time.strftime("%Y-%m-%d")
    if not offers or (marker.exists() and marker.read_text() == today):
        return
    _notify(" ".join(offers))
    config.ensure_home()
    marker.write_text(today)


REMINDER_CHECK_S = 3600.0


async def _reminder_loop(stop: asyncio.Event, every: float = REMINDER_CHECK_S) -> None:
    while not stop.is_set():
        try:
            await asyncio.to_thread(daily_reminder)
        except Exception:  # noqa: BLE001 — a notice must never kill the daemon
            pass
        try:
            await asyncio.wait_for(stop.wait(), timeout=every)
        except asyncio.TimeoutError:
            pass


# Idle CPU (2026-12-09): the menu bar checks every 10 s on one kept-open
# connection; uvicorn's default closed it after 5 s, so every check opened a
# new one. Longer than any regular local caller's gap.
KEEP_ALIVE_S = 60


def api_server(app, port: int) -> uvicorn.Server:
    """The API door's web server."""
    return uvicorn.Server(uvicorn.Config(app, host=config.DEFAULT_HOST, port=port, log_level="warning",
                                         access_log=False, ws="wsproto", timeout_keep_alive=KEEP_ALIVE_S))


async def serve(api_port: int = config.DEFAULT_PORT, system_port: int = config.SYSTEM_PORT, *,
                smart: bool = False, restore_secrets: bool = True, stop: asyncio.Event | None = None) -> None:
    policy = Policy.load()
    session = MaskingSession(smart=smart, restore_secrets=restore_secrets)
    # The secret Omna for Chrome must see proved before it sends anything here
    # (finding 6) — made now if this is the first start since 0.6.20.
    from . import extension_auth
    extension_auth.ensure_token()
    if smart:
        from . import smart as smart_models

        names = " + ".join(smart_models.SHOWN_AS[m] for m in smart_models.models_here())
        print(f"omna: smart masking on ({names}); models load in the background — "
              "fast masking covers every message until they are ready", flush=True)
        smart_models.start_downloads()
    pipeline = Pipeline(session)
    stop = stop or asyncio.Event()

    doors = dict(policy.doors)
    live = {"door_ready": not doors.get("system", True), "deep_error": "", "started_at": time.time()}
    app = create_app(session, pipeline=pipeline, policy=policy, doors_state=doors, live=live, system_port=system_port)
    api = api_server(app, api_port)
    api.install_signal_handlers = lambda: None   # one handler for the whole process, below

    api_ready = threading.Event()
    api_error: list[BaseException] = []
    main_loop = asyncio.get_running_loop()

    def _run_api() -> None:
        api_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(api_loop)

        async def _serve() -> None:
            api_ready.set()
            await api.serve()

        try:
            api_loop.run_until_complete(_serve())
        except BaseException as exc:   # e.g. the port is already in use
            api_error.append(exc)
            api_ready.set()            # don't leave the waiter blocked on an early failure
            main_loop.call_soon_threadsafe(stop.set)   # don't run headless of the API door
        finally:
            api_loop.close()

    api_thread = threading.Thread(target=_run_api, name="omna-api-door", daemon=True)
    api_thread.start()
    await asyncio.to_thread(api_ready.wait)

    master = None
    tasks: list[asyncio.Task] = []
    if policy.doors.get("system", True):
        addon = OmnaAddon(pipeline, policy, door="system", resolver=ProcessResolver(door_port=system_port).resolve)
        master = build_master(policy, addon, port=system_port, ca_dir=config.ca_dir())
        tasks.append(asyncio.create_task(master.run()))

        async def _parts() -> None:
            await addon.ready.wait()
            live["door_ready"] = True
            if doors.get("deep") and policy.deep_apps:
                doors["deep"], live["deep_error"] = False, "waiting for macOS to allow it"
                try:
                    live["deep_error"] = await start_deep(master, policy.deep_apps)
                except Exception as e:  # noqa: BLE001 — one extra app never costs the rest its protection
                    live["deep_error"] = str(e) or type(e).__name__
                doors["deep"] = not live["deep_error"]
                if live["deep_error"]:
                    print(f"omna: could not capture {', '.join(policy.deep_apps)}: {live['deep_error']}", flush=True)
        parts = asyncio.create_task(_parts())

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass

    tasks.append(asyncio.create_task(_pause_watch(stop, api_port=api_port, door=system_port if master else None)))
    tasks.append(asyncio.create_task(_reminder_loop(stop)))

    from . import installping
    installping.start_daily_loop()   # daily "used it" count; off with OMNA_NO_TELEMETRY
    from . import updatecheck
    updatecheck.start_daily_loop()   # reads the newest version number once a day; sends nothing
    from . import company
    company.start_loop(session)      # only a computer that joined a company calls anyone
    from . import stamp
    stamp.start_loop()               # outside stamp (item 89): starts nothing while the switch is off

    print(f"omna: masking proxy on {config.base_url(api_port)}  (engine {engine_version()}, smart={'on' if smart else 'off'}, secrets={'restored locally' if restore_secrets else 'redacted for good'})", flush=True)
    if master:
        print(f"omna: system door on 127.0.0.1:{system_port}", flush=True)

    await stop.wait()
    api.should_exit = True
    if master:
        parts.cancel()
        master.shutdown()
    await asyncio.gather(*tasks, return_exceptions=True)
    await asyncio.to_thread(api_thread.join, 10)
    if api_error:
        raise api_error[0]


PAUSE_WATCH_S = 5.0


APPS_BACK_GAP_S = 2.0


def _call_apps_back(api_port: int, door: int | None, stop: asyncio.Event) -> None:
    """Apps that went around Omna while it was away come back (netproxy.call_apps_back)."""
    from . import pause
    from .mac import netproxy

    if sys.platform != "darwin" or pause.masking_off():
        return
    for _ in range(50 if door else 0):         # the door must answer first, or they leave again
        if stop.is_set():
            return
        try:
            socket.create_connection((config.DEFAULT_HOST, door), 1).close()
            break
        except OSError:
            time.sleep(0.2)
    else:
        if door:
            return                             # nothing to come back to
    if stop.is_set():
        return
    netproxy.call_apps_back(config.base_url(api_port) + netproxy.OMNA_PAC_PATH, gap=APPS_BACK_GAP_S)


async def _pause_watch(stop: asyncio.Event, every: float = PAUSE_WATCH_S, api_port: int | None = None,
                       door: int | None = None) -> None:
    """Issue 17: while paused, the Mac-wide setting no longer sends anything
    here, so Omna must notice the end of a Pause on its own and switch it back
    on (pause.keep_mac_wide_in_step) — also right after a start, for a Pause
    a crashed process left behind."""
    from . import pause

    if api_port:
        try:
            await asyncio.to_thread(_call_apps_back, api_port, door, stop)
        except Exception:  # noqa: BLE001 — never let this kill the daemon
            pass
    while not stop.is_set():
        try:
            await asyncio.to_thread(pause.keep_mac_wide_in_step)
        except Exception:  # noqa: BLE001 — never let the watch kill the daemon
            pass
        try:
            await asyncio.wait_for(stop.wait(), timeout=every)
        except asyncio.TimeoutError:
            pass


def run(**kw) -> None:
    # The daemon dies into a log file nobody reads. Record the cause locally,
    # masked and unsent, so `omna crash` can explain it later (#132).
    crashlog.install_excepthook("daemon")
    try:
        asyncio.run(serve(**kw))
    except SystemExit as e:
        if e.code:      # mitmproxy or the web server gave up: `omna status` counts these
            crashlog.record(RuntimeError("Omna quit while starting. The reason is in proxy.log."), where="daemon")
        raise                   # any other error: the hook above writes it down, once
