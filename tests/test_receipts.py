import json
import threading
from datetime import date

import pytest

from omna_plugin import receipts
from omna_plugin.cli import main


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def test_append_chains_and_verifies(home):
    a = receipts.append({"route": "/v1/messages", "masked": {"EMAIL": 2}})
    b = receipts.append({"route": "/v1/messages", "masked": {"AWS_KEY": 1}})
    assert a["prev"] == receipts.GENESIS
    assert b["prev"] == a["hash"]
    ok, n, msg = receipts.verify()
    assert ok and n == 2
    assert receipts.count() == 2
    assert receipts.summary(receipts.tail(10)) == {"EMAIL": 2, "AWS_KEY": 1}


def test_tampering_breaks_the_chain(home):
    receipts.append({"masked": {"EMAIL": 2}})
    receipts.append({"masked": {"EMAIL": 1}})
    receipts.append({"masked": {}})
    p = home / "receipts.jsonl"
    lines = p.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["masked"] = {"EMAIL": 0}
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    p.write_text("\n".join(lines) + "\n")
    ok, n, msg = receipts.verify()
    assert not ok and n == 2 and "hash" in msg


def test_concurrent_appends_do_not_fork_the_chain(home):
    # The API door and the system door run on separate OS threads sharing one
    # Pipeline (daemon.py); both can call append() at once.
    n = 40
    barrier = threading.Barrier(n)

    def go(i):
        barrier.wait()
        receipts.append({"route": f"/t{i}", "masked": {}})

    threads = [threading.Thread(target=go, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    ok, count, msg = receipts.verify()
    assert ok, msg
    assert count == n


def test_receipt_never_contains_values(home):
    rec = receipts.append({"route": "/v1/messages", "masked": {"EMAIL": 1}, "bytes_in": 120})
    assert "@" not in json.dumps(rec)
    assert set(rec) >= {"ts", "prev", "hash", "route", "masked", "bytes_in"}


# ------------------------------------------------- receipts at rest (#132 follow-on)
@pytest.fixture
def receipt_keychain(monkeypatch):
    """A working Keychain in a dict — never this machine's real one."""
    from omna_plugin import vault

    store: dict[str, str] = {}
    monkeypatch.delenv("OMNA_REGISTRY_ENCRYPTION", raising=False)
    monkeypatch.setattr(vault, "_kc_supported", lambda: True)
    monkeypatch.setattr(vault, "_kc_read", lambda a: store.get(a))
    monkeypatch.setattr(vault, "_kc_write", lambda a, v: store.__setitem__(a, v))
    monkeypatch.setattr(vault, "_kc_delete", lambda a: store.pop(a, None) is not None)
    return store


def test_receipts_are_encrypted_on_disk_but_readable_through_the_api(home, receipt_keychain):
    receipts.append({"route": "/v1/messages", "host": "api.anthropic.com",
                     "app": "Claude Code", "masked": {"EMAIL": 2}})
    blob = (home / "receipts.jsonl").read_text()
    # the metadata that says what you use is not sitting there in the clear
    assert "api.anthropic.com" not in blob
    assert "Claude Code" not in blob
    assert "/v1/messages" not in blob
    # ...but the app reads it back perfectly
    rows = receipts.tail(5)
    assert rows[0]["host"] == "api.anthropic.com" and rows[0]["app"] == "Claude Code"


def test_the_hash_chain_still_verifies_when_encrypted(home, receipt_keychain):
    for i in range(4):
        receipts.append({"route": f"/v1/{i}", "masked": {"EMAIL": i}})
    ok, n, msg = receipts.verify()
    assert ok and n == 4, msg


def test_receipts_use_their_own_key_so_omna_forget_cannot_blind_them(home, receipt_keychain):
    from omna_plugin import vault

    receipts.append({"route": "/v1/messages"})
    assert vault.ACCOUNT != vault.RECEIPTS_ACCOUNT
    # `omna forget` deletes the REGISTRY key only
    vault.delete_key(vault.ACCOUNT)
    assert receipts.tail(5)[0]["route"] == "/v1/messages", "receipts must survive `omna forget`"


def test_an_old_plaintext_file_still_reads_and_verifies(home, receipt_keychain, monkeypatch):
    # Written by a build that predates encryption...
    monkeypatch.setenv("OMNA_REGISTRY_ENCRYPTION", "off")
    receipts.append({"route": "/v1/old", "masked": {"EMAIL": 1}})
    assert "/v1/old" in (home / "receipts.jsonl").read_text()

    # ...and now the Keychain is available. Old lines keep working, new ones seal.
    monkeypatch.delenv("OMNA_REGISTRY_ENCRYPTION", raising=False)
    receipts.append({"route": "/v1/new"})
    rows = receipts.tail(5)
    assert [r["route"] for r in rows] == ["/v1/old", "/v1/new"]
    ok, n, msg = receipts.verify()
    assert ok and n == 2, msg


def test_a_sealed_line_we_cannot_open_is_reported_not_skipped(home, receipt_keychain):
    """A receipt you cannot read is as bad as one that was tampered with, so it
    must break verify() rather than quietly vanish from the count."""
    receipts.append({"route": "/v1/messages"})
    receipt_keychain.clear()          # key gone
    ok, n, msg = receipts.verify()
    assert ok is False
    assert n == 1, "the unreadable line must still be counted, not skipped"
    assert "not valid JSON" in msg


# ------------------------------------------------- cost of one receipt (MASTER #178)
def test_a_new_receipt_does_not_reread_the_whole_log(home, receipt_keychain, monkeypatch):
    """Each receipt decrypted EVERY earlier line to find the last hash, and
    asked the Keychain for the key each time: the curl command got slower
    with every request it had ever handled (architecture review)."""
    from omna_plugin import vault

    for i in range(50):
        receipts.append({"route": "/v1/messages", "masked": {"EMAIL": i}})
    opened = []
    real_open = vault.open_sealed
    monkeypatch.setattr(vault, "open_sealed", lambda t, k: opened.append(1) or real_open(t, k))
    looked_up = []
    real_load = vault.load_key
    monkeypatch.setattr(vault, "load_key", lambda *a, **kw: looked_up.append(1) or real_load(*a, **kw))
    for i in range(10):
        receipts.append({"route": "/v1/messages", "masked": {"EMAIL": i}})
    assert len(opened) <= 10, f"{len(opened)} lines decrypted for 10 receipts"
    assert len(looked_up) <= 1, f"{len(looked_up)} Keychain look-ups for 10 receipts"
    monkeypatch.setattr(vault, "open_sealed", real_open)
    assert receipts.verify()[:2] == (True, 60)


def test_a_receipt_written_by_another_program_still_chains(home):
    receipts.append({"route": "a"})
    path = receipts.config.receipts_path()
    # another program appends a line (its own process: no shared memory)
    other = dict(receipts.tail(1)[0])
    rec = {"route": "b", "ts": "x", "prev": other["hash"]}
    rec["hash"] = receipts._hash(rec["prev"], rec)
    with open(path, "a") as f:
        f.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
    receipts.append({"route": "c"})
    assert receipts.verify() == (True, 3, "chain intact")


# ---------------------------------------------------------------- format 1 (#184)

def test_shared_vectors_hash_the_same_in_every_product():
    """The same file is in Omna for Chrome's tests: both products must write
    these exact bytes and seals, or one report could not check the other."""
    from pathlib import Path
    doc = json.loads((Path(__file__).parent / "fixtures" / "record_vectors.json").read_text())
    prev = doc["genesis"]
    for item in doc["chain"]:
        rec = item["record"]
        assert rec["prev"] == prev
        assert receipts._canonical(rec) == item["canonical"]
        assert receipts._hash(prev, rec) == item["hash"]
        prev = item["hash"]


def test_finds_group_l6_events_and_never_carry_a_value():
    events = [
        {"entity": "EMAIL", "layer": "L1", "risk": "direct_identifier", "action": "tokenized",
         "confidence": 0.6, "span_hash": "aaaaaaaaaaaaaaaa"},
        {"entity": "EMAIL", "layer": "L1", "risk": "direct_identifier", "action": "tokenized",
         "confidence": 0.6, "span_hash": "aaaaaaaaaaaaaaaa"},
        {"entity": "AWS_KEY", "layer": "L2", "risk": "secret", "action": "redacted",
         "confidence": 0.9, "span_hash": "bbbbbbbbbbbbbbbb"},
    ]
    finds = receipts.finds_of(events)
    assert finds == [
        {"entity": "AWS_KEY", "layer": "L2", "risk": "secret", "action": "redacted", "n": 1, "fp": ["bbbbbbbbbbbbbbbb"]},
        {"entity": "EMAIL", "layer": "L1", "risk": "direct_identifier", "action": "tokenized", "n": 2, "fp": ["aaaaaaaaaaaaaaaa"]},
    ]
    assert receipts.totals_of(finds) == {"masked": {"AWS_KEY": 1, "EMAIL": 2}, "secrets": 1, "pii": 2,
                                         "by_layer": {"L2": 1, "L1": 2}}
    # Merging two requests' finds adds the counts and keeps fingerprints distinct.
    both = receipts.merge_finds(finds, finds)
    assert [f["n"] for f in both] == [2, 4] and both[1]["fp"] == ["aaaaaaaaaaaaaaaa"]
    # A picture's values are blacked out, whatever the engine would do with text.
    assert {f["action"] for f in receipts.finds_of(events, action="redacted")} == {"redacted"}


def test_fingerprint_key_is_stable_per_computer_and_never_shared(home, tmp_path_factory, monkeypatch):
    a = receipts.fingerprint_key()
    assert len(a) == 32 and receipts.fingerprint_key() == a
    other = tmp_path_factory.mktemp("other-computer")
    monkeypatch.setenv("OMNA_HOME", str(other))
    assert receipts.fingerprint_key() != a


def test_real_masking_fingerprints_are_keyed(home):
    """End to end through the masking engine (omna-pii-mask): the receipt's
    fingerprint is the keyed one, not a plain hash anyone could recompute."""
    import hashlib
    from omna_plugin.engine import MaskingSession
    r = MaskingSession().mask_text("my ssn is 123-45-6789 and mail bob@acme.com")
    fps = [fp for f in r.finds for fp in f["fp"]]
    assert fps and all(len(fp) == 16 for fp in fps)
    for value in ("123-45-6789", "bob@acme.com"):
        assert hashlib.sha256(value.encode()).hexdigest()[:16] not in fps
        assert value not in json.dumps(r.finds)


@pytest.mark.parametrize("bad", [
    None, "x", [{}],
    [{"entity": "EMAIL", "layer": "L1", "risk": "r", "action": "a", "n": 1, "fp": ["notHEX!notHEX!no"]}],
    [{"entity": "EMAIL", "layer": "L1", "risk": "r", "action": "a", "n": 0, "fp": []}],
    [{"entity": "EMAIL", "layer": "L1", "risk": "r", "action": "a", "n": True, "fp": []}],
    [{"entity": "EMAIL", "layer": "L1", "risk": "r", "action": "a", "n": 1, "fp": [], "value": "bob@acme.com"}],
    [{"entity": "", "layer": "L1", "risk": "r", "action": "a", "n": 1, "fp": []}],
])
def test_untrusted_finds_are_refused_unless_exact(bad):
    assert receipts.valid_finds(bad) is None


def test_a_value_in_the_address_path_never_reaches_the_receipt(tmp_path, monkeypatch):
    # Security review 2026-11-11, finding 18: "/v1/files/ghp_…/content" was
    # written to receipts.jsonl as it was — a secret on disk.
    from omna_plugin.engine import MaskingSession
    from omna_plugin.pipeline import MaskStats, Pipeline

    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    token = "ghp_" + "fgYFNmLOZlhOWtmhi0EwWcTCEsLvKQdOrH3k"
    pipe = Pipeline(MaskingSession())
    for route in (f"/v1/files/{token}/content", "/api/users/jane.doe%40example.com/profile"):
        pipe.receipt(door="api", route=route, host="x", status=200, stats=MaskStats(), nbytes=1, ms=1,
                     stream=False, app=None, note=None, session_id=None)
    raw = (tmp_path / "receipts.jsonl").read_text()
    assert token not in raw and "jane.doe" not in raw
    routes = [r["route"] for r in receipts.tail(2)]
    assert routes[0] == "/v1/files/[GITHUB_TOKEN]/content" and routes[1].startswith("/api/users/[EMAIL]")
    # An ordinary route is written exactly as it was.
    pipe.receipt(door="api", route="/v1/messages", host="x", status=200, stats=MaskStats(), nbytes=1, ms=1,
                 stream=False, app=None, note=None, session_id=None)
    assert receipts.tail(1)[0]["route"] == "/v1/messages"
    # ...and no stand-in was minted for it: nothing was "sent".
    assert pipe.session.registry_size == 0 and pipe.session.secrets_held == 0


def test_an_api_address_stays_readable_with_smart_masking_on(tmp_path, monkeypatch):
    # 2026-11-15: with smart masking on, "/v1/messages?beta=true" was written to
    # the log as a personal link. The address is checked with fast masking.
    from omna_plugin import smart
    from omna_plugin.engine import MaskingSession
    from omna_plugin.pipeline import Pipeline

    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    asked = []
    real = smart.detect
    monkeypatch.setattr(smart, "detect", lambda t, s, r=None, **k: asked.append(s) or real(t, False, r))
    pipe = Pipeline(MaskingSession(smart=True))
    assert pipe.safe_route("/v1/messages?beta=true") == "/v1/messages?beta=true"
    assert asked == [False]


def test_several_processes_writing_at_once_keep_the_chain(tmp_path):
    # #40 (owner's real receipts, 2026-11-22): two processes wrote at the same
    # moment, chained onto the same previous receipt, and the proof broke.
    import os
    import subprocess
    import sys
    env = {**os.environ, "OMNA_HOME": str(tmp_path), "OMNA_REGISTRY_ENCRYPTION": "off", "OMNA_NO_TELEMETRY": "1"}
    code = ("from omna_plugin import receipts\n"
            "for n in range(30):\n"
            "    receipts.append({'v': receipts.FORMAT, 'product': 'curl', 'door': 'control', 'route': 't', 'host': '',"
            " 'status': 0, 'finds': [], 'note': str(n)})\n")
    ps = [subprocess.Popen([sys.executable, "-c", code], env=env) for _ in range(6)]
    assert all(p.wait(timeout=60) == 0 for p in ps)
    out = subprocess.run([sys.executable, "-c", "from omna_plugin import receipts; print(receipts.verify())"],
                         env=env, capture_output=True, text=True).stdout.strip()
    assert out.startswith("(True, 180"), out


def test_a_half_written_last_line_does_not_swallow_the_next_receipt(home):
    # A crash mid-write leaves a last line with no newline (#171). The next
    # receipt must start on its own line, so only the damaged line is lost.
    receipts.append({"route": "/first"})
    path = home / "receipts.jsonl"
    with path.open("a", encoding="utf-8") as f:
        f.write('{"route":"/cut-off","prev":"')
    receipts.append({"route": "/next"})
    total, bad = receipts.bad_receipts()
    assert total == 3 and [n for n, _ in bad] == [2], (total, bad)
    assert receipts.tail(1)[0]["route"] == "/next"


def test_a_reinstalled_file_is_clean_in_both_checks(home, receipt_keychain):
    # `omna uninstall` keeps the last hash in the Keychain (decision 17) and
    # deletes the file; the first receipt after `omna init` continues that
    # chain, so its prev is the anchor, not GENESIS. verify() knew that and
    # bad_receipts() did not, so `omna status` (which uses bad_receipts) called
    # a healthy chain damaged while `omna log --verify` called it intact.
    receipts.append({"masked": {"EMAIL": 1}})
    receipts.keep_anchor()
    (home / "receipts.jsonl").unlink()
    receipts.append({"masked": {"EMAIL": 1}})

    assert receipts.verify() == (True, 1, "chain intact")
    assert receipts.bad_receipts() == (1, [])


# ------------------------------------------- omna log dates + verify --json (#195)
# All timestamps, routes and counts below are invented. The offset is the
# +0530 from the issue's example; the dates are the local dates as written
# in the file, which is what the window compares.

def _append_at(ts, route):
    return receipts.append({"ts": ts, "route": route, "masked": {"EMAIL": 1}})


def test_log_date_window_lists_only_that_window(home, capsys):
    # The first test from the issue: one window, both ends whole days.
    _append_at("2026-12-09T23:59:59+0530", "/day-before")
    _append_at("2026-12-10T00:00:00+0530", "/first-day-start")
    _append_at("2026-12-11T09:14:02+0530", "/middle-day")
    _append_at("2026-12-12T23:59:59+0530", "/last-day-end")
    _append_at("2026-12-13T00:00:00+0530", "/day-after")

    rows = receipts.tail(0, since=date(2026, 12, 10), until=date(2026, 12, 12))
    assert [r["route"] for r in rows] == ["/first-day-start", "/middle-day", "/last-day-end"]

    assert main(["log", "--since", "2026-12-10", "--until", "2026-12-12"]) == 0
    out, _ = capsys.readouterr()
    for route in ("/first-day-start", "/middle-day", "/last-day-end"):
        assert route in out
    for route in ("/day-before", "/day-after"):
        assert route not in out

    # The same window as JSON lines: one receipt per line, nothing outside it.
    assert main(["log", "--since", "2026-12-10", "--until", "2026-12-12", "--json"]) == 0
    out, _ = capsys.readouterr()
    assert [json.loads(line)["route"] for line in out.splitlines()] == [
        "/first-day-start", "/middle-day", "/last-day-end"]


def test_log_since_alone_and_until_alone(home, capsys):
    _append_at("2026-12-10T09:14:02+0530", "/early")
    _append_at("2026-12-11T09:14:02+0530", "/middle")
    _append_at("2026-12-12T09:14:02+0530", "/late")

    # --since alone: from then until now, so everything from the 11th on.
    assert main(["log", "--since", "2026-12-11"]) == 0
    out, _ = capsys.readouterr()
    assert "/early" not in out and "/middle" in out and "/late" in out

    # --until alone: everything up to the end of that day.
    assert main(["log", "--until", "2026-12-11"]) == 0
    out, _ = capsys.readouterr()
    assert "/early" in out and "/middle" in out and "/late" not in out


def test_log_date_window_is_not_capped_at_twenty(home, capsys):
    # Looking at one particular day must not mean guessing -n (#195): a busy
    # day shows in full, while plain `omna log` still shows the last 20.
    for i in range(25):
        _append_at("2026-12-11T09:14:02+0530", f"/busy-{i:02d}")

    assert main(["log", "--since", "2026-12-11", "--until", "2026-12-11"]) == 0
    out, _ = capsys.readouterr()
    assert out.count("/busy-") == 25

    assert main(["log"]) == 0
    out, _ = capsys.readouterr()
    assert out.count("/busy-") == 20

    # An explicit -n still limits, to the last n inside the window.
    assert main(["log", "--since", "2026-12-11", "-n", "2"]) == 0
    out, _ = capsys.readouterr()
    assert "/busy-23" in out and "/busy-24" in out and "/busy-22" not in out


def test_log_empty_window_says_so(home, capsys):
    _append_at("2026-12-11T09:14:02+0530", "/middle")
    assert receipts.tail(0, since=date(2026, 1, 1), until=date(2026, 1, 2)) == []
    assert main(["log", "--since", "2026-01-01", "--until", "2026-01-02"]) == 0
    out, _ = capsys.readouterr()
    assert out.strip() == "no receipts in that window"


@pytest.mark.parametrize("bad", ["yesterday", "10-12-2026", "2026-13-01", "2026-02-30"])
def test_log_refuses_a_date_it_cannot_read(home, capsys, bad):
    with pytest.raises(SystemExit) as exc:
        main(["log", "--since", bad])
    assert exc.value.code == 2
    _, err = capsys.readouterr()
    assert "YYYY-MM-DD" in err and "Traceback" not in err


def test_log_refuses_a_backwards_window(home, capsys):
    assert main(["log", "--since", "2026-12-12", "--until", "2026-12-10"]) == 2
    out, err = capsys.readouterr()
    assert out == "" and "--since 2026-12-12 is after --until 2026-12-10" in err


def _edit_masked_count(path, line_no):
    """Change one receipt in place, the way a tampered log would look."""
    lines = path.read_text().splitlines()
    rec = json.loads(lines[line_no - 1])
    rec["masked"] = {"EMAIL": 0}
    lines[line_no - 1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")


def test_log_verify_json_lists_every_bad_receipt(home, capsys):
    # The second test from the issue: two damaged lines, both named.
    for day in (10, 11, 12, 13, 14):
        _append_at(f"2026-12-{day}T09:14:02+0530", f"/day-{day}")
    path = home / "receipts.jsonl"
    _edit_masked_count(path, 2)
    _edit_masked_count(path, 4)
    before = path.read_bytes()

    assert main(["log", "--verify", "--json"]) == 1
    out, _ = capsys.readouterr()
    expected = {"ok": False, "total": 5, "bad": [
        {"line": 2, "ts": "2026-12-11T09:14:02+0530"},
        {"line": 4, "ts": "2026-12-13T09:14:02+0530"},
    ]}
    assert json.loads(out) == expected
    assert out.strip() == json.dumps(expected)   # the exact shape from the issue
    assert path.read_bytes() == before, "running the check must not rewrite the log"

    # The text form is unchanged: it still stops at the first bad line.
    assert main(["log", "--verify"]) == 1
    out, _ = capsys.readouterr()
    assert out.strip() == "BROKEN: 2 receipts, line 2: hash does not match its contents"


def test_log_verify_json_on_an_intact_chain(home, capsys):
    for day in (10, 11, 12):
        _append_at(f"2026-12-{day}T09:14:02+0530", f"/day-{day}")
    assert main(["log", "--verify", "--json"]) == 0
    out, _ = capsys.readouterr()
    assert json.loads(out) == {"ok": True, "total": 3, "bad": []}

    assert main(["log", "--verify"]) == 0
    out, _ = capsys.readouterr()
    assert out.strip() == "OK: 3 receipts, chain intact"


def test_log_verify_json_on_no_receipts(home, capsys):
    assert main(["log", "--verify", "--json"]) == 0
    out, _ = capsys.readouterr()
    assert json.loads(out) == {"ok": True, "total": 0, "bad": []}


def test_verify_json_agrees_with_verify_after_a_reinstall(home, capsys, monkeypatch):
    # A reinstall's first receipt links to the anchor kept in the Keychain
    # (decision 17). verify() accepts that; bad_receipts() — and so
    # --verify --json — must accept it too, or the two forms disagree.
    monkeypatch.setattr(receipts.vault, "load_anchor", lambda: "a" * 64)
    _append_at("2026-12-11T09:14:02+0530", "/first-after-reinstall")
    _append_at("2026-12-11T10:14:02+0530", "/second")
    assert receipts.verify() == (True, 2, "chain intact")
    assert receipts.bad_receipts() == (2, [])
    assert main(["log", "--verify", "--json"]) == 0
    out, _ = capsys.readouterr()
    assert json.loads(out) == {"ok": True, "total": 2, "bad": []}


# ------------------------------------------- omna log -n reads only the tail (#207)

def test_log_tail_decrypts_only_the_lines_it_prints(home, receipt_keychain, monkeypatch):
    """`omna log -n 5` read and decrypted the whole receipts file to print
    its last 5 lines, so it got slower with every request ever handled."""
    from omna_plugin import vault

    for i in range(50):
        receipts.append({"route": f"/v1/{i}", "masked": {"EMAIL": i}})
    opened = []
    real_open = vault.open_sealed
    monkeypatch.setattr(vault, "open_sealed", lambda t, k: opened.append(1) or real_open(t, k))

    rows = receipts.tail(5)
    assert [r["route"] for r in rows] == [f"/v1/{i}" for i in range(45, 50)]
    assert len(opened) == 5, f"{len(opened)} lines decrypted to print 5"

    # A date window still has to open lines to know their dates, so the
    # last n in the window is still exactly that.
    opened.clear()
    rows = receipts.tail(2, since=date(2000, 1, 1))
    assert [r["route"] for r in rows] == ["/v1/48", "/v1/49"]


def test_log_tail_ignores_a_corrupt_line_before_the_tail(home):
    # The damaged line is not among the last 3, so printing them must not
    # trip over it — but the chain check still reports it: verify() reads
    # the file whole, exactly as before.
    path = home / "receipts.jsonl"
    lines = ["this line is not a receipt"]
    lines += [json.dumps({"route": f"/v1/{i}"}) for i in range(10)]
    path.write_text("\n".join(lines) + "\n")

    assert [r["route"] for r in receipts.tail(3)] == ["/v1/7", "/v1/8", "/v1/9"]
    ok, n, msg = receipts.verify()
    assert not ok and n == 1 and "not valid JSON" in msg


def test_log_tail_still_surfaces_a_corrupt_line_inside_the_tail(home):
    path = home / "receipts.jsonl"
    path.write_text(json.dumps({"route": "/v1/ok"}) + "\nnot a receipt\n"
                    + json.dumps({"route": "/v1/last"}) + "\n")
    rows = receipts.tail(3)
    assert rows[0]["route"] == "/v1/ok"
    assert rows[1] == {"_corrupt": "not a receipt"}
    assert rows[2]["route"] == "/v1/last"


def test_log_tail_edge_cases(home):
    # No file yet, then an empty one.
    assert receipts.tail(20) == []
    path = home / "receipts.jsonl"
    path.write_text("")
    assert receipts.tail(20) == []

    # Blank lines are not receipts and do not count towards n; the last
    # line needs no trailing newline.
    path.write_text("\n" + json.dumps({"route": "/a"}) + "\n\n   \n"
                    + json.dumps({"route": "/b"}) + "\n\n\n")
    assert [r["route"] for r in receipts.tail(1)] == ["/b"]
    path.write_text(json.dumps({"route": "/a"}) + "\n" + json.dumps({"route": "/b"}))
    assert [r["route"] for r in receipts.tail(1)] == ["/b"]

    # Asking for more than there are gives everything; n=0 still means all.
    assert [r["route"] for r in receipts.tail(100)] == ["/a", "/b"]
    assert [r["route"] for r in receipts.tail(0)] == ["/a", "/b"]


def test_log_tail_reads_a_line_longer_than_the_first_window(home):
    # One receipt can be far bigger than the first window read from the
    # end (many finds, many fingerprints); the window must grow to fit it
    # rather than hand back a line cut in half.
    path = home / "receipts.jsonl"
    big = {"route": "/big", "note": "x" * (receipts._TAIL_BYTES * 3)}
    path.write_text(json.dumps({"route": "/small"}) + "\n" + json.dumps(big) + "\n")
    rows = receipts.tail(1)
    assert rows[0]["route"] == "/big" and len(rows[0]["note"]) == receipts._TAIL_BYTES * 3
    assert [r["route"] for r in receipts.tail(2)] == ["/small", "/big"]


# ------------------------------------------- omna log --archive BEFORE (#209)
# All dates, timestamps, routes and counts below are invented.

def _archive_fixture_dates():
    old = _append_at("2026-12-08T09:00:00+0530", "/old-1")
    _append_at("2026-12-09T23:59:59+0530", "/old-2")
    new1 = _append_at("2026-12-10T00:00:00+0530", "/new-1")
    new2 = _append_at("2026-12-11T09:14:02+0530", "/new-2")
    return old, new1, new2


def test_archive_moves_old_receipts_and_keeps_live_chain(home, receipt_keychain, capsys):
    from omna_plugin import vault

    old, _new1, new2 = _archive_fixture_dates()
    path = home / "receipts.jsonl"
    archive = home / "receipts-2026-12-10.jsonl"
    original = path.read_bytes().splitlines(keepends=True)
    live_mode = path.stat().st_mode & 0o777

    assert main(["log", "--archive", "2026-12-10"]) == 0
    out, _ = capsys.readouterr()
    assert "2 receipts" in out and str(archive) in out
    assert "`omna report` no longer counts them" in out

    # The moved lines are byte-for-byte what was on disk (sealed lines are
    # never decrypted and resealed), and permissions stay owner-only.
    assert archive.read_bytes() == b"".join(original[:2])
    assert path.read_bytes() == b"".join(original[2:])
    assert archive.stat().st_mode & 0o777 == 0o600
    assert path.stat().st_mode & 0o777 == live_mode == 0o600
    assert original[0].startswith(b'{"omna_registry": 2')

    # Acceptance 1: live file verifies and its first record continues from
    # the saved anchor, which is the hash of the last removed receipt.
    saved = vault.load_anchor()
    assert saved and saved != receipts.GENESIS
    ok, n, msg = receipts.verify()
    assert (ok, n, msg) == (True, 2, "chain intact")
    assert receipts.tail(20)[0]["prev"] == saved
    assert receipts.tail(20)[0]["route"] == "/new-1"

    # Acceptance 3: deleting the archive leaves the live chain intact, and
    # the next append still links onto the live head.
    archive.unlink()
    assert receipts.verify() == (True, 2, "chain intact")
    appended = receipts.append({"route": "/new-3", "ts": "2026-12-12T09:14:02+0530"})
    assert appended["prev"] == new2["hash"]
    assert receipts.verify() == (True, 3, "chain intact")


def test_log_date_window_finds_archived_receipts(home, receipt_keychain, capsys):
    _archive_fixture_dates()
    assert main(["log", "--archive", "2026-12-10"]) == 0
    capsys.readouterr()

    # Acceptance 2: a day inside the archived range is listed from the archive.
    assert main(["log", "--since", "2026-12-08", "--until", "2026-12-08", "--json"]) == 0
    out, _ = capsys.readouterr()
    assert [json.loads(line)["route"] for line in out.splitlines()] == ["/old-1"]
    rows = receipts.tail(0, since=date(2026, 12, 9), until=date(2026, 12, 9))
    assert [r["route"] for r in rows] == ["/old-2"]

    # A window spanning archive and live merges both in date order.
    assert main(["log", "--since", "2026-12-08", "--until", "2026-12-11", "--json"]) == 0
    out, _ = capsys.readouterr()
    assert [json.loads(line)["route"] for line in out.splitlines()] == [
        "/old-1", "/old-2", "/new-1", "/new-2"]

    # No-window listing stays live-only and does not read the archive.
    assert main(["log", "-n", "20", "--json"]) == 0
    out, _ = capsys.readouterr()
    assert [json.loads(line)["route"] for line in out.splitlines()] == ["/new-1", "/new-2"]


def test_archive_no_old_receipts_and_empty_file_change_nothing(home, receipt_keychain, capsys):
    from omna_plugin import vault

    path = home / "receipts.jsonl"
    archive = home / "receipts-2026-12-10.jsonl"

    # No file yet.
    assert main(["log", "--archive", "2026-12-10"]) == 0
    out, _ = capsys.readouterr()
    assert "no receipts older than 2026-12-10" in out
    assert not path.exists() and not archive.exists() and vault.load_anchor() is None

    # Empty file.
    path.write_text("")
    assert main(["log", "--archive", "2026-12-10"]) == 0
    capsys.readouterr()
    assert path.read_bytes() == b"" and not archive.exists() and vault.load_anchor() is None

    # Receipts exist but none are old enough: no anchor change, no archive.
    _append_at("2026-12-11T09:14:02+0530", "/newer")
    assert vault.save_anchor("a" * 64)
    before = path.read_bytes()
    assert main(["log", "--archive", "2026-12-10"]) == 0
    out, _ = capsys.readouterr()
    assert "no receipts older than 2026-12-10" in out
    assert path.read_bytes() == before
    assert not archive.exists()
    assert vault.load_anchor() == "a" * 64


def test_archive_refuses_when_anchor_cannot_be_saved(home, monkeypatch, capsys):
    # No Keychain (Linux/headless, or encryption off): save_anchor returns
    # False. Refuse before touching the live file or any archive.
    monkeypatch.setenv("OMNA_REGISTRY_ENCRYPTION", "off")
    _append_at("2026-12-08T09:00:00+0530", "/old-1")
    _append_at("2026-12-11T09:14:02+0530", "/new-1")
    path = home / "receipts.jsonl"
    archive = home / "receipts-2026-12-10.jsonl"
    archive.write_bytes(b'{"note":"invented earlier archive"}\n')
    live_before, archive_before = path.read_bytes(), archive.read_bytes()

    assert main(["log", "--archive", "2026-12-10"]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "anchor" in err.lower() and "Keychain" in err
    assert path.read_bytes() == live_before
    assert archive.read_bytes() == archive_before


@pytest.mark.parametrize("bad", ["yesterday", "10-12-2026", "2026-13-01", "2026-02-30"])
def test_log_archive_refuses_a_date_it_cannot_read(home, capsys, bad):
    with pytest.raises(SystemExit) as exc:
        main(["log", "--archive", bad])
    assert exc.value.code == 2
    _, err = capsys.readouterr()
    assert "YYYY-MM-DD" in err and "Traceback" not in err
    assert not (home / "receipts.jsonl").exists()
    assert list(home.glob("receipts-*.jsonl")) == []


@pytest.mark.parametrize("extra", [
    ["--verify"],
    ["--json"],
    ["-n", "5"],
    ["--since", "2026-12-01"],
    ["--until", "2026-12-20"],
])
def test_log_archive_refuses_conflicting_options(home, receipt_keychain, capsys, extra):
    _archive_fixture_dates()
    path = home / "receipts.jsonl"
    before = path.read_bytes()
    assert main(["log", "--archive", "2026-12-10", *extra]) == 2
    out, err = capsys.readouterr()
    assert out == "" and "--archive cannot be combined" in err
    assert path.read_bytes() == before
    assert list(home.glob("receipts-*.jsonl")) == []
    assert receipts.vault.load_anchor() is None


def test_archive_appends_to_an_existing_archive_without_losing_it(home, receipt_keychain, capsys):
    _archive_fixture_dates()
    path = home / "receipts.jsonl"
    original = path.read_bytes().splitlines(keepends=True)
    archive = home / "receipts-2026-12-10.jsonl"
    earlier = b'{"ts":"2026-12-07T09:00:00+0530","route":"/earlier-archive"}'
    archive.write_bytes(earlier)          # deliberately no trailing newline

    assert main(["log", "--archive", "2026-12-10"]) == 0
    out, _ = capsys.readouterr()
    assert "2 receipts" in out
    assert archive.read_bytes() == earlier + b"\n" + b"".join(original[:2])
    assert archive.stat().st_mode & 0o777 == 0o600
    assert receipts.verify() == (True, 2, "chain intact")


def test_archive_all_records_then_append_uses_saved_anchor(home, receipt_keychain, capsys):
    from omna_plugin import vault

    _append_at("2026-12-08T09:00:00+0530", "/old-1")
    last = _append_at("2026-12-09T23:59:59+0530", "/old-2")
    path = home / "receipts.jsonl"

    count, where = receipts.archive(date(2026, 12, 10))
    assert count == 2 and where == home / "receipts-2026-12-10.jsonl"
    assert path.read_bytes() == b""
    assert vault.load_anchor() == last["hash"]
    assert receipts.verify() == (True, 0, "chain intact")

    appended = receipts.append({"route": "/after-archive", "ts": "2026-12-12T09:14:02+0530"})
    assert appended["prev"] == last["hash"]
    assert receipts.verify() == (True, 1, "chain intact")
    assert receipts.tail(0)[0]["route"] == "/after-archive"


def test_archive_failure_puts_the_previous_anchor_back(home, receipt_keychain, capsys):
    # Archive once, then make the next archive fail because its file name is
    # taken by a folder. The live file already starts from the first anchor,
    # so the anchor saved for the failed run must be undone or the live chain
    # stops verifying.
    from omna_plugin import vault

    _archive_fixture_dates()
    assert main(["log", "--archive", "2026-12-10"]) == 0
    capsys.readouterr()
    first_anchor = vault.load_anchor()
    path = home / "receipts.jsonl"
    before = path.read_bytes()
    (home / "receipts-2026-12-11.jsonl").mkdir()

    assert main(["log", "--archive", "2026-12-11"]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "live receipts file was not changed" in err
    assert path.read_bytes() == before
    assert vault.load_anchor() == first_anchor
    assert receipts.verify() == (True, 2, "chain intact")


def test_archive_failure_with_no_previous_anchor_leaves_none(home, receipt_keychain, capsys):
    from omna_plugin import vault

    _archive_fixture_dates()
    (home / "receipts-2026-12-10.jsonl").mkdir()

    assert main(["log", "--archive", "2026-12-10"]) == 1
    capsys.readouterr()
    assert vault.load_anchor() is None
    assert receipts.verify() == (True, 4, "chain intact")


ALL_ROUTES = ["/old-1", "/old-2", "/new-1", "/new-2"]


def _listed_routes():
    """Every receipt in the archives and the live file, in date order."""
    return [r["route"] for r in receipts.tail(0, since=date(2026, 1, 1), until=date(2026, 12, 31))]


REAL_FSYNC = receipts.os.fsync


def _fail_live_fsync(monkeypatch, home, exc):
    """Raise ``exc`` from the fsync of the live receipts file only."""
    real_fsync = REAL_FSYNC
    live = home / "receipts.jsonl"

    def fsync(fd):
        if receipts.os.fstat(fd).st_ino == live.stat().st_ino:
            raise exc
        return real_fsync(fd)

    monkeypatch.setattr(receipts.os, "fsync", fsync)


class _Killed(BaseException):
    """Stands in for Ctrl-C, a kill or a power cut: no except OSError sees it."""


def test_archive_live_fsync_failure_keeps_the_new_anchor(
        home, receipt_keychain, monkeypatch, capsys):
    # The live file was already shortened when its fsync failed. Putting the
    # old anchor back would no longer match it, so the archive is finished.
    from omna_plugin import vault

    _archive_fixture_dates()
    assert main(["log", "--archive", "2026-12-10"]) == 0
    capsys.readouterr()

    _fail_live_fsync(monkeypatch, home, OSError("invented disk error"))
    assert main(["log", "--archive", "2026-12-11"]) == 1
    _, err = capsys.readouterr()
    assert "could not rewrite" in err and "archive was finished" in err
    monkeypatch.setattr(receipts.os, "fsync", REAL_FSYNC)
    assert vault.load_anchor() == receipts.tail(20)[0]["prev"]
    assert receipts.verify() == (True, 1, "chain intact")
    assert _listed_routes() == ALL_ROUTES


def test_archive_write_failure_then_retry_lists_each_receipt_once(
        home, receipt_keychain, monkeypatch, capsys):
    # Disk full halfway through the archive write: the half-written lines are
    # cut off, so the retry does not put them in the archive twice.
    from omna_plugin import vault

    _archive_fixture_dates()
    archive = home / "receipts-2026-12-10.jsonl"
    real_write = receipts.os.write

    def half_write(fd, data):
        real_write(fd, data[: len(data) // 2])
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(receipts.os, "write", half_write)
    assert main(["log", "--archive", "2026-12-10"]) == 1
    _, err = capsys.readouterr()
    assert "live receipts file was not changed" in err
    monkeypatch.setattr(receipts.os, "write", real_write)
    assert not archive.exists() and vault.load_anchor() is None
    assert receipts.verify() == (True, 4, "chain intact")

    assert main(["log", "--archive", "2026-12-10"]) == 0
    capsys.readouterr()
    assert receipts.verify() == (True, 2, "chain intact")
    assert _listed_routes() == ALL_ROUTES


@pytest.mark.parametrize("stop_at", ["archive fsync", "live fsync"])
def test_archive_killed_part_way_is_finished_or_undone_next_run(
        home, receipt_keychain, monkeypatch, capsys, stop_at):
    # Archive once, then stop the second archive after its new anchor is
    # saved: before the live file is rewritten ("archive fsync"), or after it
    # was rewritten but before it was synced ("live fsync"). The recovery note
    # left on disk lets the next run undo or finish it.
    _archive_fixture_dates()
    assert main(["log", "--archive", "2026-12-10"]) == 0
    capsys.readouterr()
    archive = home / "receipts-2026-12-11.jsonl"
    real_fsync = REAL_FSYNC
    live = home / "receipts.jsonl"

    def fsync(fd):
        is_live = receipts.os.fstat(fd).st_ino == live.stat().st_ino
        is_archive = archive.exists() and receipts.os.fstat(fd).st_ino == archive.stat().st_ino
        if (stop_at == "live fsync" and is_live) or (stop_at == "archive fsync" and is_archive):
            raise _Killed()
        return real_fsync(fd)

    monkeypatch.setattr(receipts.os, "fsync", fsync)
    with pytest.raises(_Killed):
        receipts.archive(date(2026, 12, 11))
    monkeypatch.setattr(receipts.os, "fsync", REAL_FSYNC)
    assert list(home.glob("*.archive-pending.json"))

    # The next run (here --verify) settles it, and later archives still work.
    assert receipts.verify()[0] is True
    assert not list(home.glob("*.archive-pending.json"))
    assert _listed_routes() == ALL_ROUTES
    assert main(["log", "--archive", "2026-12-12"]) == 0
    capsys.readouterr()
    assert receipts.verify() == (True, 0, "chain intact")
    assert _listed_routes() == ALL_ROUTES


def test_archive_killed_between_live_write_and_truncate_is_finished(
        home, receipt_keychain, monkeypatch, capsys):
    # A kill after the kept lines were written over the start of the live
    # file, but before it was cut to length, leaves the old tail behind them.
    _archive_fixture_dates()
    live = home / "receipts.jsonl"
    original = live.read_bytes()
    _fail_live_fsync(monkeypatch, home, _Killed())
    with pytest.raises(_Killed):
        receipts.archive(date(2026, 12, 10))
    monkeypatch.setattr(receipts.os, "fsync", REAL_FSYNC)
    kept = live.read_bytes()
    live.write_bytes(kept + original[len(kept):])
    receipts._HEAD.clear()

    assert receipts.verify() == (True, 2, "chain intact")
    assert live.read_bytes() == kept
    assert _listed_routes() == ALL_ROUTES


def test_archive_plaintext_lines_are_preserved_byte_for_byte(home, monkeypatch, capsys):
    monkeypatch.setenv("OMNA_REGISTRY_ENCRYPTION", "off")
    anchor = {}
    monkeypatch.setattr(receipts.vault, "save_anchor",
                        lambda h: bool(anchor.__setitem__("h", h) or True))
    monkeypatch.setattr(receipts.vault, "load_anchor", lambda: anchor.get("h"))
    _archive_fixture_dates()
    path = home / "receipts.jsonl"
    archive = home / "receipts-2026-12-10.jsonl"
    original = path.read_bytes().splitlines(keepends=True)
    assert b'"omna_registry"' not in original[0]

    assert main(["log", "--archive", "2026-12-10"]) == 0
    capsys.readouterr()
    assert archive.read_bytes() == b"".join(original[:2])
    assert path.read_bytes() == b"".join(original[2:])
    assert receipts.verify() == (True, 2, "chain intact")
    assert receipts.tail(20)[0]["prev"] == anchor["h"]


def test_archive_refuses_a_corrupt_line(home, receipt_keychain, capsys):
    from omna_plugin import vault

    _append_at("2026-12-08T09:00:00+0530", "/old-1")
    path = home / "receipts.jsonl"
    with path.open("a", encoding="utf-8") as f:
        f.write("not a receipt\n")
    _append_at("2026-12-11T09:14:02+0530", "/new-1")
    before = path.read_bytes()

    assert main(["log", "--archive", "2026-12-10"]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "cannot be read" in err
    assert path.read_bytes() == before
    assert list(home.glob("receipts-*.jsonl")) == []
    assert vault.load_anchor() is None


def test_archive_refuses_interleaved_dates(home, receipt_keychain, capsys):
    from omna_plugin import vault

    _append_at("2026-12-08T09:00:00+0530", "/old-1")
    _append_at("2026-12-11T09:14:02+0530", "/new-1")
    _append_at("2026-12-09T09:14:02+0530", "/old-2")
    path = home / "receipts.jsonl"
    before = path.read_bytes()

    assert main(["log", "--archive", "2026-12-10"]) == 1
    out, err = capsys.readouterr()
    assert out == "" and "date order" in err
    assert path.read_bytes() == before
    assert list(home.glob("receipts-*.jsonl")) == []
    assert vault.load_anchor() is None
    assert receipts.verify() == (True, 3, "chain intact")
