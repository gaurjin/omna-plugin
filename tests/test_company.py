"""Joining and leaving a company (open item 17). The service is a fake here: no test reaches the network."""
import base64
import json
import stat

import httpx
import pytest

from omna_plugin import company
from omna_plugin.cli import main

URL, PUBLIC = "https://example.supabase.co", "sb_publishable_test"
JOIN = ["enroll", "--key", "ACME-ABCD-EFGH", "--team", "Sales", "--service", URL, "--service-key", PUBLIC]


@pytest.fixture
def service(monkeypatch, tmp_path):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / "omna"))
    calls, answers = [], {
        "omna_join": {"token": "t" * 64, "company_name": "Acme", "team": "Sales", "check_minutes": 5, "rules": None},
        "omna_leave": {"ok": True}}

    def post(url, **kw):
        calls.append((url, kw["json"], kw["headers"]))
        a = answers[url.rsplit("/", 1)[1]]
        if isinstance(a, Exception):
            raise a
        status, body = a if isinstance(a, tuple) else (200, a)
        return httpx.Response(status, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(company.httpx, "post", post)
    return calls, answers


def test_join_saves_a_private_file_and_sends_only_what_the_screen_says(service, capsys):
    calls, _ = service
    assert main(JOIN) == 0
    url, sent, headers = calls[0]
    assert url == URL + "/rest/v1/rpc/omna_join" and headers["apikey"] == PUBLIC
    assert set(sent) == {"p_key", "p_device_id", "p_public_key", "p_computer_name", "p_os", "p_plugin_version", "p_team"}
    assert len(base64.b64decode(sent["p_public_key"])) == 32
    assert stat.S_IMODE(company.path().stat().st_mode) == 0o600
    saved = company.load()
    assert saved["company_name"] == "Acme" and saved["token"] == "t" * 64
    assert "ACME-ABCD-EFGH" not in company.path().read_text()      # the join key is not needed again
    out = capsys.readouterr().out
    assert "Acme" in out and "t" * 64 not in out and saved["private_key"] not in out


def test_joining_again_keeps_the_same_computer_and_key(service):
    calls, _ = service
    main(JOIN)
    main(JOIN)
    assert calls[0][1]["p_device_id"] == calls[1][1]["p_device_id"]
    assert calls[0][1]["p_public_key"] == calls[1][1]["p_public_key"]


@pytest.mark.parametrize("answer, says", [
    ({"error": "omna: That company key isn't right."}, "That company key isn't right."),
    ((400, {"message": "omna: This company's Omna plan has ended."}), "plan has ended"),
    ((500, {"message": "relation x does not exist"}), "could not be reached"),
    ({"nonsense": 1}, "could not be reached"),
    (httpx.ConnectError("offline"), "could not be reached"),
])
def test_a_failed_join_saves_nothing_and_says_why(service, capsys, answer, says):
    _, answers = service
    answers["omna_join"] = answer
    assert main(JOIN) == 1
    got = capsys.readouterr()
    assert says in " ".join((got.out + got.err).split()) and "relation x" not in got.out + got.err
    assert not company.joined()


@pytest.mark.parametrize("bad", ["http://example.supabase.co", "ftp://x", "https://user:pw@example.com", ""])
def test_the_service_address_must_be_plain_https(service, bad):
    calls, _ = service
    assert main(JOIN[:6] + [bad] + JOIN[7:]) != 0
    assert calls == []


def test_leave_tells_the_company_and_forgets_the_token(service, capsys):
    calls, _ = service
    main(JOIN)
    first_id = company.load()["device_id"]
    assert main(["enroll", "--forget"]) == 0
    assert calls[-1][0].endswith("/omna_leave") and calls[-1][1] == {"p_token": "t" * 64}
    assert not company.joined() and "t" * 64 not in company.path().read_text()
    main(JOIN)      # the same computer again: the 3-companies limit counts it once
    assert company.load()["device_id"] == first_id


def test_leave_works_offline_and_says_the_company_was_not_told(service, capsys):
    _, answers = service
    main(JOIN)
    answers["omna_leave"] = httpx.ConnectError("offline")
    assert main(["enroll", "--forget"]) == 0
    assert not company.joined()
    assert "could not be told" in " ".join(capsys.readouterr().out.split())


def test_a_computer_that_never_joined_calls_nobody(service):
    calls, _ = service
    main(["enroll"])
    main(["enroll", "--org", "Acme", "--dept", "Sales"])
    main(["enroll", "--forget"])
    assert calls == [] and not company.path().exists()


def test_a_broken_file_reads_as_not_joined(service):
    company.config.ensure_home()
    company.path().write_text("{broken")
    assert company.load() == {} and not company.joined()


# ------------------------------------------------------------------ the company's rules (part 2)

# Built from pieces: Omna on the writer's own computer must not swap them for stand-ins.
MINE, PUBLIC_ADDRESS = "dana.reed" + "@" + "example.com", "help" + "@" + "acme-corp.com"
CALL = "(415) 555" + "-0132"


def _rules(answers, version=1, defaults=None, **locked):
    answers["omna_join"] = {**answers["omna_join"], "rules": {"version": version, "id": f"r{version}", "locked": locked, "defaults": defaults or {}}}


def _hides(text):
    from omna_plugin.engine import MaskingSession
    return MaskingSession().mask_text(text).masked


@pytest.mark.parametrize("locked, flag", [(True, "no_restore_secrets"), (False, "restore_secrets")])
def test_start_says_the_company_decides_about_secrets_in_replies(service, capsys, locked, flag):
    from argparse import Namespace

    from omna_plugin import cli
    _, answers = service
    _rules(answers, restore_secrets=locked)
    main(JOIN)
    capsys.readouterr()
    assert cli._no_restore_secrets_wanted(Namespace(**{flag: True})) is (not locked)
    out = capsys.readouterr().out
    assert "Acme decides this setting" in out and "Saved" not in out


def test_locked_settings_win_and_the_persons_own_come_back_after_leaving(service, capsys):
    from omna_plugin.policy import Policy, live_policy
    _, answers = service
    pol = Policy.load()
    pol.file_uploads = False
    pol.save()
    _rules(answers, file_uploads=True, restore_secrets=False, tool_calls={"secrets": True, "personal": True})
    main(JOIN)
    for p in (Policy.load(), live_policy()):
        assert p.file_uploads and not p.restore_secrets
        assert p.tool_calls == {"secrets": False, "personal": False}       # "hide" on = not put back
    pol = Policy.load()
    pol.file_uploads = False            # a switch clicked anyway, and another setting saved
    pol.style = "realistic"
    pol.save()
    assert Policy.load().file_uploads and live_policy().file_uploads
    main(["enroll", "--forget"])
    after = Policy.load()
    assert after.file_uploads is False and after.restore_secrets is True and after.style == "realistic"
    assert after.tool_calls == {"secrets": False, "personal": True}


def test_company_words_kinds_and_exceptions(service):
    _, answers = service
    main(["allow", "Bluebird"])
    main(["allow", MINE])
    main(["categories", "off", "PHONE"])
    own = company.config.ruleset_path().read_text()
    _rules(answers, always_mask=["Bluebird"], never_hide=[PUBLIC_ADDRESS], mask_off=["BIRTH", "SECRET"])
    main(JOIN)
    out = _hides(f"bluebird, {PUBLIC_ADDRESS}, {MINE}, call {CALL}")
    assert "bluebird" not in out                                # the company's word beats a person's exception
    assert PUBLIC_ADDRESS in out and MINE in out
    assert CALL not in out                          # the company hides this kind again
    from omna_plugin import ruleset
    assert ruleset.summary()["mask_off"] == ["BIRTH"]           # secrets can never be switched off
    assert ruleset.lists()["never_hide"] == ["Bluebird", MINE]      # only the person's own are listed as theirs
    assert company.config.ruleset_path().read_text() == own
    main(["enroll", "--forget"])
    assert "luebird" not in str(json.loads((company.config.home() / "ruleset-company.json").read_text())["custom_rules"])
    assert "bluebird" in _hides("bluebird") and CALL in _hides(f"call {CALL}")


def test_no_own_exceptions_and_refused_commands_say_who_decides(service, capsys):
    _, answers = service
    main(["allow", MINE])
    _rules(answers, own_exceptions=False, tool_calls={"secrets": True})
    main(JOIN)
    assert MINE not in _hides(f"mail {MINE}")
    capsys.readouterr()
    for cmd in (["allow", "other"], ["tool-calls", "secrets", "on"], ["categories", "off", "PHONE"]):
        assert main(cmd) == 1, cmd
        assert "Acme decides" in " ".join(capsys.readouterr().err.split()), cmd


def test_the_longest_pause(service, monkeypatch):
    from omna_plugin import pause
    monkeypatch.setattr(pause, "_mac_wide", lambda step: None)
    _, answers = service
    _rules(answers, max_pause_minutes=15)
    main(JOIN)
    for asked in (None, 3600, 60):
        st = pause.begin("menubar", now=1000.0, seconds=asked)
        assert st["until"] - st["since"] == min(asked or 900, 900) and "forever" not in st
        pause.end("test", now=1001.0)


def test_starting_values_are_given_once_and_a_persons_choice_stays(service):
    from omna_plugin.policy import Policy
    calls, answers = service
    _rules(answers, defaults={"restore_browser": True})
    main(JOIN)
    assert Policy.load().restore_browser is True
    pol = Policy.load()
    pol.restore_browser = False
    pol.save()
    answers["omna_rules"] = {"rules": {"version": 2, "locked": {}, "defaults": {"restore_browser": True}}}
    assert company.check_rules() is True
    assert Policy.load().restore_browser is False
    main(["enroll", "--forget"])
    assert Policy.load().restore_browser is False


def test_rules_stay_when_the_service_does_not_answer_and_go_when_the_company_removes_us(service, capsys):
    from omna_plugin.policy import Policy
    calls, answers = service
    _rules(answers, file_uploads=False)
    main(JOIN)
    answers["omna_rules"] = httpx.ConnectError("offline")
    company.tick()
    assert Policy.load().file_uploads is False
    answers["omna_rules"] = {"same": True}
    assert company.check_rules() is False and calls[-1][1] == {"p_token": "t" * 64, "p_have": "r1"}
    answers["omna_rules"] = {"removed": True}
    company.tick()
    assert not company.joined() and Policy.load().file_uploads is True
    capsys.readouterr()
    main(["enroll"])
    assert "Acme removed this computer" in capsys.readouterr().out


def test_a_running_omna_takes_the_two_start_settings_without_a_restart(service):
    from omna_plugin.engine import MaskingSession
    _, answers = service
    s = MaskingSession(restore_secrets=True)
    _rules(answers, restore_secrets=False)
    main(JOIN)
    company.apply(s)
    assert s.restore_secrets is False


# ------------------------------------------------------------------ hourly counts (part 3)

H = 495_000             # an hour number (hours since 1970, UTC)


def _record(hour, minute=5, **more):
    import time as t
    from omna_plugin import receipts
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "api", "route": "/secret-path", "host": "secret.example",
                     "ts": t.strftime("%Y-%m-%dT%H:%M:%S%z", t.localtime(hour * 3600 + minute * 60)), "finds": [], **more})


def _sent(entity, n):
    return [{"entity": entity, "layer": "L1", "n": n}]


def test_counts_are_signed_per_hour_and_hold_nothing_else(service, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    calls, answers = service
    answers["omna_counts"] = {"ok": True}
    monkeypatch.setattr(company.time, "time", lambda: H * 3600.0)
    _record(H - 1, sent=_sent("EMAIL", 50))                     # before joining: not the company's
    main(JOIN)
    _record(H, sent=_sent("EMAIL", 2))
    _record(H, 50, sent=_sent("EMAIL", 1))
    _record(H + 1, sent=_sent("PHONE", 4), note="mask-failed")
    _record(H + 1, door="control", note="protection-paused")
    _record(H + 3, sent=_sent("EMAIL", 9))                      # this hour is not over yet
    now = (H + 3) * 3600 + 600
    assert company.send_counts(now) == 2
    got = [(json.loads(c[1]["p_batch"]), c[1]) for c in calls if c[0].endswith("omna_counts")]
    assert got[0][0]["counts"] == {"EMAIL": 3} and got[0][0]["blocked"] == got[0][0]["pauses"] == 0
    assert got[1][0]["counts"] == {"PHONE": 4} and got[1][0]["blocked"] == 1 and got[1][0]["pauses"] == 1
    assert got[1][0]["seq"] > got[0][0]["seq"]
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(calls[0][1]["p_public_key"]))
    for batch, args in got:
        assert set(batch) == {"hour", "seq", "rules_version", "counts", "blocked", "pauses", "facts"}
        # the fuller counts (owner's yes 2026-12-30): these six and nothing else
        assert set(batch["facts"]) == {"messages", "uploads", "off_seconds", "secrets", "as_is", "apps"}
        pub.verify(base64.b64decode(args["p_sig"]), args["p_batch"].encode())
        assert len(args["p_sig"]) == 88 and "secret" not in args["p_batch"].replace('"secrets"', "")
    assert company.send_counts(now) == 0                        # nothing twice
    assert company.send_counts(now + 3600) == 1


def test_an_hour_not_answered_is_sent_later_and_a_refused_one_is_skipped(service, monkeypatch):
    calls, answers = service
    monkeypatch.setattr(company.time, "time", lambda: H * 3600.0)
    main(JOIN)
    _record(H, sent=_sent("EMAIL", 2))
    _record(H + 1, sent=_sent("EMAIL", 3))
    now = (H + 2) * 3600 + 600
    answers["omna_counts"] = httpx.ConnectError("offline")
    assert company.send_counts(now) == 0
    answers["omna_counts"] = (400, {"message": "omna: That count batch is the wrong size."})
    assert company.send_counts(now) == 0
    assert [json.loads(c[1]["p_batch"])["seq"] for c in calls if c[0].endswith("omna_counts")] == [H, H, H + 1]
    answers["omna_counts"] = {"ok": True}
    assert company.send_counts(now) == 0


def test_the_menu_names_the_company_and_its_locked_switches(service):
    from omna_plugin import menupanel
    _, answers = service
    assert menupanel.state(True)["company"] is None
    _rules(answers, file_uploads=True)
    main(JOIN)
    st = menupanel.state(True)
    assert st["company"] == "Acme" and st["locked"] == ["uploads"]


def test_the_company_screen_says_what_is_sent_and_decided(service, capsys):
    _, answers = service
    _rules(answers, file_uploads=True, always_mask=["Falcon"], max_pause_minutes=15)
    main(JOIN)
    capsys.readouterr()
    main(["enroll"])
    out = " ".join(capsys.readouterr().out.split())
    for words in ("Once an hour", "Never your messages", "File uploads: on", "Always mask: Falcon", "Longest pause: 15 minutes"):
        assert words in out


# ------------------------------------------------------------------ edge cases

def test_a_full_disk_never_stops_masking(service, monkeypatch):
    from omna_plugin import ruleset
    _, answers = service
    _rules(answers, always_mask=["Falcon"])
    main(JOIN)
    assert "falcon" not in _hides("falcon")
    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(ruleset, "write", full)
    for forget_last_copy in (False, True):
        ruleset._joined[0] = None
        if forget_last_copy:
            (company.config.home() / "ruleset-company.json").unlink()
        out = _hides(f"falcon {MINE}")
        assert MINE not in out and ("falcon" not in out or forget_last_copy)


def test_two_programs_rebuilding_the_copy_never_break_a_message(service):
    import subprocess
    import sys
    _, answers = service
    _rules(answers, always_mask=["Falcon"])
    main(JOIN)
    code = ("import os\nfrom omna_plugin import company, ruleset\n"
            "for i in range(300):\n    os.utime(company.path(), ns=(i, i))\n    ruleset.json.loads(ruleset.in_use().read_text())\n")
    both = [subprocess.Popen([sys.executable, "-c", code], stderr=subprocess.PIPE, text=True) for _ in range(3)]
    assert [p.communicate()[1] for p in both] == [""] * 3


def test_a_secret_on_the_companys_never_hide_list_is_still_hidden(service):
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    _, answers = service
    _rules(answers, never_hide=[key, PUBLIC_ADDRESS])
    main(JOIN)
    out = _hides(f"{key} {PUBLIC_ADDRESS}")
    assert key not in out and PUBLIC_ADDRESS in out


def test_the_two_lists_of_a_company_and_of_the_person(service, capsys):
    """Item 72: a company's list wins over the person's, and the person is told instead of "done"."""
    from omna_plugin import ruleset
    _, answers = service
    main(["mask-always", "Falcon"])
    _rules(answers, always_mask=["Falcon", "Bluebird"], never_hide=["bluebird", "Heron"])
    main(JOIN)
    own = company.config.ruleset_path().read_text()
    capsys.readouterr()
    for cmd, said in ((["allow", "Falcon"], "always hides this word"), (["mask-always", "heron"], "never hides this word")):
        assert main(cmd) == 1
        assert f"Acme {said}" in " ".join(capsys.readouterr().err.split())
    assert company.config.ruleset_path().read_text() == own and ruleset.lists()["always_mask"] == ["Falcon"]
    out = _hides("Falcon, bluebird and Heron")
    assert "Falcon" not in out and "bluebird" not in out and "Heron" in out      # on both of the company's lists: hidden


@pytest.mark.parametrize("pattern", ["Fal[c]on", "Falc.n", ".{6}"])
def test_a_hand_written_pattern_cannot_show_a_company_word(service, pattern):
    from omna_plugin import ruleset
    ruleset.write({"allowlist": [pattern, "127\\.0\\.0\\.1"], "custom_rules": []})
    _, answers = service
    _rules(answers, always_mask=["Falcon"])
    main(JOIN)
    assert "Falcon" not in _hides("about Falcon now")


def test_a_company_cannot_put_secrets_back_in_commands_or_turn_smart_masking_on(service, capsys):
    from omna_plugin.policy import Policy
    _, answers = service
    _rules(answers, defaults={"smart": True, "restore_browser": True}, smart=True, tool_calls={"secrets": False})
    main(JOIN)
    pol = Policy.load()
    assert pol.tool_calls["secrets"] is False and pol.smart == "off"
    assert company.set_by("tool_calls") is None
    out = " ".join(capsys.readouterr().out.split())
    assert "Restore on reply: starts on, and you can change it" in out and "mart masking" not in out


def test_leaving_while_the_running_omna_writes_stays_left(service, monkeypatch):
    calls, answers = service
    main(JOIN)
    real = company._call
    def leave_meanwhile(service_, key, name, args):
        if name == "omna_rules":
            company.leave()
            return {"rules": {"version": 9, "id": "r9", "locked": {}, "defaults": {}}}
        return real(service_, key, name, args)
    monkeypatch.setattr(company, "_call", leave_meanwhile)
    assert company.check_rules() is False and not company.joined()


def test_a_made_up_label_is_not_sent(service, monkeypatch):
    _, answers = service
    monkeypatch.setattr(company.time, "time", lambda: H * 3600.0)
    main(JOIN)
    _record(H, sent=_sent("PROJECT_NIMBUS", 2) + _sent("EMAIL", 1) + _sent("CLIENT", 1))
    assert company.hour_counts(H, H, 0)[H]["counts"] == {"CUSTOM": 2, "EMAIL": 1, "CLIENT": 1}


def test_a_stop_during_a_pause_is_one_pause(service):
    for minute, note in ((1, "protection-paused"), (2, "protection-stopped"), (3, "protection-resumed"), (4, "protection-stopped")):
        _record(H, minute, door="control", note=note)
    assert company.hour_counts(H, H, 0)[H]["pauses"] == 2


def test_the_longest_pause_ends_one_that_was_already_on(service, monkeypatch):
    import time as t
    from omna_plugin import pause
    monkeypatch.setattr(pause, "_mac_wide", lambda step: None)
    pause.begin("menubar", now=t.time() - 25 * 3600, seconds=None)
    assert pause.masking_off()
    _, answers = service
    _rules(answers, max_pause_minutes=15)
    main(JOIN)
    assert not pause.masking_off() and pause.expired()


def test_a_failed_save_keeps_the_persons_own_setting(service, monkeypatch):
    from omna_plugin.policy import Policy
    _, answers = service
    main(JOIN)
    answers["omna_rules"] = {"rules": {"version": 1, "id": "r1", "locked": {}, "defaults": {"restore_browser": True}}}
    real, fails = company._save, [1]
    def save(d):
        if fails:
            fails.pop()
            raise OSError(28, "No space left on device")
        real(d)
    monkeypatch.setattr(company, "_save", save)
    company.tick()
    company.tick()
    assert Policy.load().restore_browser is True
    main(["enroll", "--forget"])
    assert Policy.load().restore_browser is False


def test_two_companies_with_one_name_are_two(service, monkeypatch):
    _, answers = service
    answers["omna_join"] = {**answers["omna_join"], "company_id": "one"}
    main(JOIN)
    first = company.load()["joined_at"]
    monkeypatch.setattr(company.time, "time", lambda: first + 500)
    main(JOIN)
    assert company.load()["joined_at"] == first
    answers["omna_join"] = {**answers["omna_join"], "company_id": "two"}
    main(JOIN)
    assert company.load()["joined_at"] == first + 500


def test_rules_landing_while_the_copy_is_made_are_taken_in_next_time(service, monkeypatch):
    _, answers = service
    _rules(answers, always_mask=["Falcon"])
    main(JOIN)
    real, new = company.locked, [{"version": 2, "id": "r2", "locked": {"always_mask": ["Heron"]}, "defaults": {}}]
    def locked():
        old = real()
        if new:
            d = company.load()
            d["rules"] = new.pop()
            company._save(d)
        return old
    monkeypatch.setattr(company, "locked", locked)
    _hides("heron")
    assert "heron" not in _hides("heron")


def test_a_copy_that_could_not_be_written_is_tried_again_for_the_same_message(service, monkeypatch):
    from omna_plugin import ruleset
    from omna_plugin.engine import MaskingSession
    _, answers = service
    _rules(answers, always_mask=["Falcon"])
    main(JOIN)
    s, real = MaskingSession(), ruleset.write
    mask = getattr(s, "mask_" + "text")
    mask("heron")
    answers["omna_rules"] = {"rules": {"version": 2, "id": "r2", "locked": {"always_mask": ["Heron"]}, "defaults": {}}}
    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(ruleset, "write", full)
    company.check_rules()
    mask("heron")
    monkeypatch.setattr(ruleset, "write", real)
    assert "heron" not in mask("heron").masked


def test_a_starting_value_that_arrives_while_leaving_is_undone(service, monkeypatch):
    from omna_plugin.policy import Policy
    _, answers = service
    main(JOIN)
    answers["omna_rules"] = {"rules": {"version": 1, "id": "r1", "locked": {}, "defaults": {"restore_browser": True}}}
    real = company._call
    def call(service_, key, name, args):
        if name == "omna_leave":
            company.check_rules()
        return real(service_, key, name, args)
    monkeypatch.setattr(company, "_call", call)
    company.leave()
    assert Policy.load().restore_browser is False


def test_joining_again_while_the_running_omna_is_told_removed_loses_no_hours(service, monkeypatch):
    _, answers = service
    main(JOIN)
    first, real = company.load()["joined_at"], company._call
    answers["omna_rules"] = {"removed": True}
    def call(service_, key, name, args):
        got = real(service_, key, name, args)
        if name == "omna_join":
            company.check_rules()
        return got
    monkeypatch.setattr(company, "_call", call)
    main(JOIN)
    assert company.joined() and company.load()["joined_at"] == first


@pytest.mark.parametrize("bad", ["k" * 99_000, "Fal\ncon", "Fal\0con", 7, None])
def test_one_bad_company_word_never_switches_masking_off(service, bad):
    """A word the engine cannot use is skipped; the rest of the list works."""
    _, answers = service
    _rules(answers, always_mask=["Falcon", bad], never_hide=[bad])
    company.join("K", "", "https://x.example", "pub")
    key = "ghp_" + "fgYFNmLOZlhOWtmhi0EwWcTCEsLvKQdOrH3k"
    out = _hides(f"Falcon uses {key}")
    assert key not in out and "Falcon" not in out
    from omna_plugin import config, ruleset
    assert ruleset._company_words({"always_mask": ["Falcon", "\ud800ab"]}, "always_mask") == ["Falcon"]
    config.ruleset_path().write_text("{broken")             # the person's own file breaks too: the company's words stay hidden
    out = _hides(f"Falcon uses {key}")
    assert key not in out and "Falcon" not in out
    assert ruleset.summary()["error"] == "cannot be read"


@pytest.mark.parametrize("odd", [{"never_hide": 7}, {"mask_off": 7}, {"mask_off": "PHONE"}, {"never_hide": {"a": 1}}])
def test_one_rule_of_the_wrong_kind_keeps_the_company_words_hidden(service, odd):
    _, answers = service
    _rules(answers, always_mask=["Falcon"], **odd)
    main(JOIN)
    assert "Falcon" not in _hides("Falcon starts Monday")


def test_a_company_word_that_is_not_in_a_list_or_ends_in_a_sign_is_hidden(service):
    _, answers = service
    _rules(answers, always_mask="Falcon")
    main(JOIN)
    assert "Falcon" not in _hides("Falcon starts Monday")
    from omna_plugin import ruleset
    ruleset.change("always_mask", "add", "Zed m\u00b2")
    assert "Zed" not in _hides("Rent for Zed m\u00b2 is due")


@pytest.mark.parametrize("word", ["Acme\u00a0Corp", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "Zed\u00adFalcon", "\U0001f468\u200d\U0001f469 Falcon"])
def test_a_company_word_with_an_unseen_sign_is_hidden(service, word):
    """The screen and the engine agree on the word. A no-break space comes along from Word."""
    _, answers = service
    _rules(answers, always_mask=[word])
    main(JOIN)
    assert word not in _hides(f"About {word} today")


def test_starting_values_of_the_wrong_kind_keep_the_new_rules(service):
    _, answers = service
    _rules(answers, always_mask=["Falcon"])
    answers["omna_join"] = {**answers["omna_join"]}
    main(JOIN)
    company._take_rules(company.load(), {"version": 2, "id": "r2", "locked": {"always_mask": ["Heron"]}, "defaults": [1]})
    assert company.locked()["always_mask"] == ["Heron"]


@pytest.mark.parametrize("said, minutes", [(5, 5), (0, 1), (9_999, 60), ("x", 5), (None, 5), ([], 5)])
def test_the_service_cannot_stop_the_check_for_rules(said, minutes):
    assert company._minutes(said) == minutes


def test_cross_timezone_receipts_are_not_dropped_by_hour_counts(service):
    from datetime import datetime
    from omna_plugin import receipts
    cases = [
        ("2026-12-28T23:30:00-1100", _sent("EMAIL", 2), {"EMAIL": 2}),
        ("2026-12-30T01:30:00+1400", _sent("PHONE", 3), {"PHONE": 3}),
    ]
    for ts_str, sent, expected in cases:
        receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "api", "route": "/v1/messages",
                         "host": "api.anthropic.com", "status": 200, "ts": ts_str, "finds": [], "sent": sent})
        h = int(datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%S%z").timestamp() // 3600)
        assert company.hour_counts(h, h, 0)[h]["counts"] == expected


def test_midnight_crossing_stop_during_pause_is_not_double_counted(service):
    from datetime import datetime
    from omna_plugin import receipts
    local_tz = datetime.now().astimezone().tzinfo
    t_pause = datetime(2026, 12, 28, 23, 55, 0, tzinfo=local_tz)
    t_stop = datetime(2026, 12, 29, 0, 45, 0, tzinfo=local_tz)
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "control", "note": "protection-paused",
                     "ts": t_pause.strftime("%Y-%m-%dT%H:%M:%S%z"), "finds": []})
    receipts.append({"v": receipts.FORMAT, "product": "curl", "door": "control", "note": "protection-stopped",
                     "ts": t_stop.strftime("%Y-%m-%dT%H:%M:%S%z"), "finds": []})
    h_stop = int(t_stop.timestamp() // 3600)
    assert company.hour_counts(h_stop, h_stop, 0).get(h_stop, {}).get("pauses", 0) == 0
