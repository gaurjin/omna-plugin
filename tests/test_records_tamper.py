"""Open items 87 and 88: deleted newest records and rebuilt codes are caught.

87: the Keychain remembers the newest record's code and how many records there
are; a record file that no longer holds that record says so.
88: each new record's code is made with a key from the Keychain, so a changed
record cannot be given a matching code by someone who does not have that key.
All values below are made up.
"""

from __future__ import annotations

import errno
import hashlib
import json

import pytest

from omna_plugin import receipts, vault


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def keychain(monkeypatch):
    """A working Keychain in a dict, never this machine's real one."""
    store: dict[str, str] = {}
    monkeypatch.delenv("OMNA_REGISTRY_ENCRYPTION", raising=False)
    monkeypatch.setattr(vault, "_kc_supported", lambda: True)
    monkeypatch.setattr(vault, "_kc_read", lambda a: store.get(a))
    monkeypatch.setattr(vault, "_kc_write", lambda a, v: store.__setitem__(a, v))
    monkeypatch.setattr(vault, "_kc_delete", lambda a: store.pop(a, None) is not None)
    monkeypatch.setattr(receipts, "_SAVE_AFTER", None)      # the test saves the head itself, no timer
    return store


def _write(n: int, start: int = 0) -> None:
    for i in range(start, start + n):
        receipts.append({"route": f"/v1/{i}", "masked": {"EMAIL": i + 1}})
    receipts.save_head()


def _new_process() -> None:
    """What a restart forgets: everything this process kept in memory."""
    for cache in (receipts._HEAD, receipts._KEYS, receipts._RUNS, receipts._FP_KEYS):
        cache.clear()


def _lines(path) -> list[str]:
    return [x for x in path.read_text().splitlines() if x.strip()]


def _keep(path, n: int) -> None:
    path.write_text("".join(x + "\n" for x in _lines(path)[:n]))


# ------------------------------------------------------------------ open item 87
@pytest.mark.parametrize("gone", [1, 50])
def test_deleting_the_newest_records_is_caught(home, keychain, gone):
    _write(60)
    assert receipts.verify() == (True, 60, "chain intact")
    _keep(home / "receipts.jsonl", 60 - gone)
    _new_process()
    ok, n, msg = receipts.verify()
    assert not ok and n == 60 - gone
    assert msg == ("the newest record is missing" if gone == 1 else "the newest 50 records are missing")
    total, bad = receipts.bad_receipts()
    assert total == 60 - gone and bad == [(total + 1, "")]


def test_deleting_all_records_is_caught(home, keychain):
    _write(7)
    (home / "receipts.jsonl").unlink()
    _new_process()
    assert receipts.verify() == (False, 0, "the newest 7 records are missing")


def test_the_alarm_stays_after_omna_writes_on(home, keychain):
    # Omna keeps working and writes new records; what was deleted is still reported.
    _write(10)
    _keep(home / "receipts.jsonl", 6)
    _new_process()
    _write(3, start=20)
    ok, _n, msg = receipts.verify()
    assert not ok and "missing" in msg


def test_a_page_that_stays_open_sees_it_too(home, keychain):
    _write(10)
    follower = receipts.Follower()
    follower.catch_up(lambda rec: None, lambda: None)
    assert follower.verify() == (True, 10, "chain intact")
    _keep(home / "receipts.jsonl", 8)
    follower.catch_up(lambda rec: None, lambda: None)
    assert follower.verify() == (False, 8, "the newest 2 records are missing")


def test_a_normal_restart_gives_no_false_alarm(home, keychain):
    _write(5)
    _new_process()
    _write(5, start=5)
    _new_process()
    assert receipts.verify() == (True, 10, "chain intact")
    assert vault.load_head(receipts._head_account())[0] == 10


def test_records_written_before_the_keychain_was_updated_give_no_false_alarm(home, keychain):
    # A crash, a kill or a power cut: the file is ahead of the Keychain.
    _write(5)
    for i in range(3):
        receipts.append({"route": f"/late/{i}"})
    _new_process()                                           # never saved
    assert receipts.verify() == (True, 8, "chain intact")
    _write(1, start=30)                                      # the next start catches up
    assert vault.load_head(receipts._head_account())[0] == 9
    assert receipts.verify() == (True, 9, "chain intact")


def test_another_program_writing_in_between_gives_no_false_alarm(home, keychain):
    _write(3)
    mine = dict(receipts._RUNS)
    _new_process()
    _write(2, start=10)                                      # "another program": its own memory
    receipts._RUNS.clear()
    receipts._RUNS.update(mine)                              # back in the first one
    _write(2, start=20)
    assert receipts.verify() == (True, 7, "chain intact")
    assert vault.load_head(receipts._head_account())[0] == 7


def test_a_new_months_file_gives_no_false_alarm(home, keychain, monkeypatch):
    monkeypatch.setattr(receipts, "_month", lambda: "2027-01")
    _write(3)
    monkeypatch.setattr(receipts, "_month", lambda: "2027-02")
    _write(3, start=3)
    assert (home / "receipts-2027-02.jsonl").exists()
    _new_process()
    assert receipts.verify() == (True, 6, "chain intact")
    (home / "receipts-2027-02.jsonl").unlink()               # the newest month deleted: caught
    _new_process()
    assert receipts.verify() == (False, 3, "the newest 3 records are missing")


def test_a_reinstall_gives_no_false_alarm(home, keychain):
    _write(4)
    receipts.keep_anchor()                                   # `omna uninstall`
    (home / "receipts.jsonl").unlink()
    _new_process()
    assert receipts.verify() == (True, 0, "chain intact")    # installed again, nothing sent yet
    _write(2, start=4)
    _new_process()
    assert receipts.verify() == (True, 2, "chain intact")
    assert receipts.bad_receipts() == (2, [])


def test_a_full_disk_gives_no_false_alarm(home, keychain, monkeypatch):
    _write(3)
    real = receipts.vault.seal
    monkeypatch.setattr(receipts.vault, "seal", lambda *a: (_ for _ in ()).throw(OSError(errno.ENOSPC, "No space left")))
    with pytest.raises(OSError):
        receipts.append({"route": "/lost"})
    monkeypatch.setattr(receipts.vault, "seal", real)
    receipts.save_head()
    assert receipts.verify() == (True, 3, "chain intact")
    _write(1, start=9)                                       # room again
    _new_process()
    assert receipts.verify() == (True, 4, "chain intact")


def test_a_test_copy_never_touches_the_real_installs_head(home, keychain, tmp_path, monkeypatch):
    _write(2)
    assert receipts._head_account() != vault.HEAD_ACCOUNT
    assert vault.HEAD_ACCOUNT not in keychain
    monkeypatch.delenv("OMNA_HOME")
    assert receipts._head_account() == vault.HEAD_ACCOUNT    # ~/.omna itself


def test_no_keychain_means_no_check_and_no_alarm(home):
    for i in range(3):
        receipts.append({"route": f"/v1/{i}"})
    receipts.save_head()
    _keep(home / "receipts.jsonl", 2)
    assert receipts.verify() == (True, 2, "chain intact")


# ------------------------------------------------------------------ open item 88
def _plain(prev: str, rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


def _rebuild_without_the_key(path, change) -> None:
    """What the owner did on 2026-12-29: read the records, change one, make
    every code again the way anyone can (plain SHA-256), write the file back."""
    recs = [r for r in receipts._iter(path)]
    change(recs)
    prev = receipts.GENESIS
    out = []
    for r in recs:
        r = {k: v for k, v in r.items() if k != "hash"}
        r["prev"] = prev
        r["hash"] = prev = _plain(prev, r)
        out.append(json.dumps(r, sort_keys=True, separators=(",", ":")))
    path.write_text("\n".join(out) + "\n")


def test_new_records_carry_a_keyed_code(home, keychain):
    rec = receipts.append({"route": "/v1/messages", "masked": {"EMAIL": 1}})
    assert rec["keyed"] == 1
    assert rec["hash"] != _plain(rec["prev"], rec)           # not a code anyone can make
    assert receipts.verify() == (True, 1, "chain intact")


def test_editing_a_record_and_rebuilding_without_the_key_is_caught(home, keychain):
    _write(6)

    def change(recs):
        recs[2]["masked"] = {"EMAIL": 999}

    _rebuild_without_the_key(home / "receipts.jsonl", change)
    _new_process()
    ok, n, msg = receipts.verify()
    # Every code was made again without the key, so the very first one is already wrong.
    assert (ok, n, msg) == (False, 1, "line 1: hash does not match its contents")
    total, bad = receipts.bad_receipts()
    assert total == 6 and len(bad) == 7      # all six, and the newest one the Keychain remembers is gone


def test_rebuilding_as_old_style_records_is_caught(home, keychain):
    # Taking the "keyed" mark off every record and making plain codes: the
    # newest code the Keychain remembers is then nowhere in the file.
    _write(6)

    def change(recs):
        recs[2]["masked"] = {"EMAIL": 999}
        for r in recs:
            r.pop("keyed", None)

    _rebuild_without_the_key(home / "receipts.jsonl", change)
    _new_process()
    ok, n, msg = receipts.verify()
    assert not ok and n == 6 and "changed" in msg


def test_old_records_keep_their_old_code_and_still_check_out(home, keychain, monkeypatch):
    # Records written by Omna 1.24 (plain codes), then 1.25 writes on.
    monkeypatch.setattr(receipts, "_chain_key", lambda key: None)
    for i in range(4):
        receipts.append({"route": f"/old/{i}"})
    monkeypatch.undo()
    monkeypatch.setenv("OMNA_HOME", str(home))
    monkeypatch.delenv("OMNA_REGISTRY_ENCRYPTION", raising=False)
    monkeypatch.setattr(vault, "_kc_supported", lambda: True)
    monkeypatch.setattr(vault, "_kc_read", lambda a: keychain.get(a))
    monkeypatch.setattr(vault, "_kc_write", lambda a, v: keychain.__setitem__(a, v))
    monkeypatch.setattr(receipts, "_SAVE_AFTER", None)
    _new_process()
    _write(3, start=4)
    recs = receipts.tail(0)
    assert [r.get("keyed") for r in recs] == [None] * 4 + [1] * 3
    assert receipts.verify() == (True, 7, "chain intact")

    # An OLD record changed and the old codes made again: the first keyed
    # record no longer follows it.
    def change(recs):
        recs[1]["route"] = "/changed"

    path = home / "receipts.jsonl"
    kept = [r for r in receipts._iter(path)]
    old = [dict(r) for r in kept[:4]]
    change(old)
    prev = receipts.GENESIS
    lines = []
    for r in old:
        r = {k: v for k, v in r.items() if k != "hash"}
        r["prev"] = prev
        r["hash"] = prev = _plain(prev, r)
        lines.append(json.dumps(r, sort_keys=True, separators=(",", ":")))
    lines += [json.dumps(r, sort_keys=True, separators=(",", ":")) for r in kept[4:]]
    path.write_text("\n".join(lines) + "\n")
    _new_process()
    ok, n, msg = receipts.verify()
    assert not ok and n == 5 and "line 5" in msg


def test_a_keyed_record_does_not_check_out_with_another_key(home, keychain):
    _write(2)
    path = home / "receipts.jsonl"
    plain = [json.dumps(r, sort_keys=True, separators=(",", ":")) for r in receipts._iter(path)]
    path.write_text("\n".join(plain) + "\n")                 # readable without the key
    keychain.pop(vault.RECEIPTS_ACCOUNT)                     # the key is gone; Omna makes a new one
    _new_process()
    assert receipts.verify()[:2] == (False, 1)


def test_a_keyed_record_where_there_is_no_keychain_says_so(home, keychain, monkeypatch):
    _write(1)
    path = home / "receipts.jsonl"
    plain = [json.dumps(r, sort_keys=True, separators=(",", ":")) for r in receipts._iter(path)]
    path.write_text("\n".join(plain) + "\n")
    monkeypatch.setenv("OMNA_REGISTRY_ENCRYPTION", "off")
    _new_process()
    assert receipts.verify() == (False, 1, "line 1: cannot be checked, this computer's key is not in the Keychain")


def test_the_keyed_vector_is_the_same_in_every_product():
    """The same file is in the Omna Chrome extension's tests."""
    from pathlib import Path
    doc = json.loads((Path(__file__).parent / "fixtures" / "record_vectors.json").read_text())
    item = doc["keyed"]
    key = bytes.fromhex(item["key_hex"])
    assert receipts._canonical(item["record"]) == item["canonical"]
    assert receipts._hash(item["record"]["prev"], item["record"], key) == item["hash"]


def test_the_timer_and_the_exit_only_remember_records_this_process_wrote_here(home, keychain, tmp_path, monkeypatch):
    """Found 2026-12-29: after the whole test suite, the exit step told this
    Mac's real Keychain about this Mac's real records, which no test had touched."""
    receipts.append({"route": "/v1/0"})
    other = tmp_path / "another-omna-home"
    other.mkdir()
    monkeypatch.setenv("OMNA_HOME", str(other))        # what the suite's end looks like: the folder the records went to is no longer "home"
    receipts._save_now()
    assert keychain.keys() <= {"receipts-key"}, keychain.keys()     # nothing remembered for a folder this process wrote nothing in
    monkeypatch.setenv("OMNA_HOME", str(home))
    receipts._save_now()
    assert vault.load_head(receipts._head_account()) == (1, receipts.last_hash())


def test_a_keychain_that_does_not_answer_once_never_leaves_a_wrong_note_behind(home, keychain, monkeypatch):
    """Review 2026-12-29: on the first start, if the records could not be opened
    for one moment, a note of all zeros was saved and every later check raised an alarm."""
    for i in range(4):
        receipts.append({"route": f"/v1/{i}"})
    _new_process()
    receipts._RUNS.clear()
    real = receipts._iter_all
    monkeypatch.setattr(receipts, "_iter_all", lambda: iter([{"_corrupt": "x"}] * 4))      # that one moment: no record can be opened
    receipts.save_head()
    assert vault.load_head(receipts._head_account()) is None, "nothing may be remembered from a read that opened no record"
    monkeypatch.setattr(receipts, "_iter_all", real)
    receipts.save_head()                                                # the next try reads them fine
    assert vault.load_head(receipts._head_account()) == (4, receipts.last_hash())
    assert receipts.verify() == (True, 4, "chain intact")
