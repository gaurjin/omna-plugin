"""Live check (open items 87 and 88): on a COPY of this Mac's records, deleted
newest records and a changed record with rebuilt codes must be caught, and
ordinary life (restart, records written by an older Omna) must raise no alarm.

Safe by design: it works in a throwaway folder (its own OMNA_HOME) and only
reads the real record files. It uses the real Keychain on purpose, because that
is what is being checked: it reads the records key and keeps one small item of
its own ("receipts-head-<code of the folder>"), which it deletes at the end.
It runs no command that starts, stops or sets up Omna.

Run it with the Python of the Omna to be checked:

    .venv/bin/python scripts/live/records_on_a_copy.py                 (this source tree; PYTHONPATH=src in a worktree)
    ~/.local/share/uv/tools/omna-plugin/bin/python scripts/live/records_on_a_copy.py     (the installed one)

Prints one PASS or FAIL per check and PASS or FAIL as its last line (exit 0 / 1).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REAL = Path.home() / ".omna"
COPY = Path(tempfile.mkdtemp(prefix="omna-records-copy-"))
ENV = {**os.environ, "OMNA_HOME": str(COPY), "OMNA_NO_TELEMETRY": "1"}
ENV.pop("OMNA_REGISTRY_ENCRYPTION", None)
results: list[bool] = []


def py(code: str) -> str:
    """Run a few lines in a fresh process of the Omna under test."""
    p = subprocess.run([sys.executable, "-c", code], env=ENV, capture_output=True, text=True, timeout=600)
    return (p.stdout + p.stderr).strip()


def verdict() -> str:
    """What `omna log --verify` says, in a fresh process."""
    p = subprocess.run([sys.executable, "-m", "omna_plugin", "log", "--verify"], env=ENV,
                       capture_output=True, text=True, timeout=600)
    return (p.stdout.strip().splitlines() or [p.stderr.strip()[-200:]])[-1]


def check(name: str, ok: bool, saw: str) -> None:
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}\n      {saw}")


def files() -> list[Path]:
    return sorted(COPY.glob("receipts*.jsonl"))


KEPT: list[Path] = []


def keep() -> Path:
    back = Path(tempfile.mkdtemp(prefix="omna-records-kept-"))
    KEPT.append(back)
    for f in files():
        shutil.copy2(f, back / f.name)
    return back


def put_back(back: Path) -> None:
    for f in files():
        f.unlink()
    for f in back.iterdir():
        shutil.copy2(f, COPY / f.name)


WRITE = """
from omna_plugin import receipts
for i in range({n}):
    receipts.append({{"route": "/made-up/{tag}/%d" % i, "masked": {{"EMAIL": 1}}, "note": "open-items-87-88-check"}})
getattr(receipts, "save_head", lambda: None)()
"""

# Omna killed right after writing (a crash, a forced restart): the Keychain was not told yet.
KILLED = """
import os, signal
from omna_plugin import receipts
for i in range(5):
    receipts.append({"route": "/made-up/killed/%d" % i, "masked": {"EMAIL": 1}, "note": "open-items-87-88-check"})
os.kill(os.getpid(), signal.SIGKILL)
"""

# Omna stopped the normal way: nothing in the code below tells the Keychain; leaving does.
STOPPED = """
from omna_plugin import receipts
for i in range(2):
    receipts.append({"route": "/made-up/stopped/%d" % i, "masked": {"EMAIL": 1}, "note": "open-items-87-88-check"})
"""

CUT = """
from omna_plugin import receipts
path = receipts.files()[-1]
lines = [x for x in path.read_text().splitlines() if x.strip()]
path.write_text("".join(x + "\\n" for x in lines[:len(lines) - {n}]))
"""

# What the owner did on 2026-12-29: open the records, change one number, make
# every code again the way anyone can (plain SHA-256), write the file back.
REBUILD = """
import hashlib, json
from omna_plugin import receipts
recs = []
for path in receipts.files():
    recs += list(receipts._iter(path))
    path.unlink()
i = {index} if {index} >= 0 else len(recs) + {index}
recs[i]["masked"] = {{"EMAIL": 999}}
prev = recs[0]["prev"]
out = []
for n, r in enumerate(recs):
    if {stop} and n >= {stop}:
        out.append(json.dumps(r, sort_keys=True, separators=(",", ":")))
        continue
    r = {{k: v for k, v in r.items() if k != "hash"}}
    r["prev"] = prev
    r["hash"] = prev = hashlib.sha256((prev + json.dumps(r, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()
    out.append(json.dumps(r, sort_keys=True, separators=(",", ":")))
receipts.config.receipts_path().write_text("\\n".join(out) + "\\n")
"""


def main() -> int:
    try:
        version = py("from omna_plugin import config; print(config.plugin_version())")
        print(f"Omna under test: {version}   copy: {COPY}")
        real = sorted(REAL.glob("receipts*.jsonl"))
        for f in real:
            shutil.copy2(f, COPY / f.name)
        old = int(py("from omna_plugin import receipts; print(receipts.count())") or 0) if real else 0
        print(f"records copied from this Mac: {old:,}")
        before = verdict()
        check("the copy of this Mac's records checks out before anything is changed", before.startswith("OK"), before)

        py(WRITE.format(n=60, tag="a"))
        saw = verdict()
        check("60 new records written; old records keep their old code and all check out",
              saw == f"OK: {old + 60} receipts, chain intact", saw)
        keyed = py("from omna_plugin import receipts; print(sum(1 for r in receipts.tail(60) if r.get('keyed') == 1))")
        check("each new record's code is made with the key from the Keychain", keyed == "60", f"{keyed} of 60 new records are keyed")
        good = keep()

        saw = verdict()
        check("a normal restart gives no false alarm", saw.startswith("OK"), saw)

        for n in (1, 50):
            py(CUT.format(n=n))
            saw = verdict()
            check(f"the newest {n} record{'s' if n > 1 else ''} deleted: caught", saw.startswith("BROKEN") and "missing" in saw, saw)
            put_back(good)
        for f in files():
            f.unlink()
        saw = verdict()
        check("all records deleted: caught", saw.startswith("BROKEN") and "missing" in saw, saw)
        put_back(good)

        py(REBUILD.format(index=-5, stop=0))
        saw = verdict()
        check("one new record changed and every code made again without the key: caught", saw.startswith("BROKEN"), saw)
        put_back(good)

        if old > 2:
            py(REBUILD.format(index=1, stop=old))
            saw = verdict()
            check("one OLD record changed and the old codes made again: caught at the first new record",
                  saw.startswith("BROKEN") and f"{old + 1} receipts" in saw, saw)
            put_back(good)

        py(WRITE.format(n=3, tag="b"))
        saw = verdict()
        check("after putting the good records back, Omna writes on and all check out",
              saw == f"OK: {old + 63} receipts, chain intact", saw)

        py(KILLED)
        saw = verdict()
        check("Omna killed right after writing 5 records: no false alarm", saw == f"OK: {old + 68} receipts, chain intact", saw)
        py(STOPPED)
        py(CUT.format(n=1))
        saw = verdict()
        check("Omna stopped the normal way after 2 more records, then the newest deleted: caught",
              saw.startswith("BROKEN") and "the newest record is missing" in saw, saw)
    finally:
        print(py("from omna_plugin import receipts, vault\n"
                 "a = getattr(receipts, '_head_account', lambda: None)()\n"
                 "print('Keychain item of the copy removed:', bool(a) and a != 'receipts-head' and vault._kc_delete(a))"))
        for folder in (COPY, *KEPT):
            shutil.rmtree(folder, ignore_errors=True)
    ok = bool(results) and all(results)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
