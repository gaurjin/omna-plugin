"""Issue 16 (owner 2026-12-05, final rule): smart masking (L3) leaves alone the
text Claude Code makes itself, the person's folder and file names (fast
masking only), normal web links and code names used inside code. Real names
and secrets in file contents stay masked. The catches below are what the
compact model really returned (omna-pii-mask 0.2.31, issue16_replay.py)."""

import contextvars
import os

import pytest

from omna_plugin import engine
from test_engine import _catches, home  # noqa: F401


@pytest.fixture(autouse=True)
def _first_names_everywhere(monkeypatch):
    """engine._first_names() reads macOS's /usr/share/dict/propernames. Linux has
    no such file, so on Linux CI these checks ran with no first names at all.
    Give them a few of the names macOS lists, so the tests mean the same thing
    on every machine. On a Mac the real file is used, as before."""
    if not os.path.exists("/usr/share/dict/propernames"):
        monkeypatch.setattr(engine, "_NAMES", frozenset({"maria", "john", "jane"}))

TASK = "/private/tmp/claude-501/-Users-gaurav-Developer-Omna-Labs/6d55023e-1d9b-4707-bc38-af202edb1b8f/tasks/biofelb1k.output"
PAD = "/private/tmp/claude-501/s/460636986017/scratchpad"

LEFT_ALONE = [
    ('"PERSON": "names", "EMAIL": "email addresses", "PHONE": "phone numbers",',
     [("PERSON", "GENERIC_SECRET"), ("PHONE", "GENERIC_SECRET")]),
    ("notice shown: False", [("False", "PERSON")]),
    ("False", [("False", "PERSON")]),
    (f"Output is being written to: {TASK}",
     [("Omna-Labs/6d55023e-1d9b-4707-bc38-af202edb1b8f", "GENERIC_SECRET"), ("/tasks/biofelb1k", "PERSONAL_URL")]),
    ("sips -c 400 1400 probe.png --out probe_crop.png >/dev/null && echo ok", [("dev/null && echo", "PERSONAL_URL")]),
    (f"{PAD}/menu/probe_crop.png", [("/scratchpad/menu/probe_crop.png", "PERSONAL_URL")]),
    (f"{PAD}/gem/batch.sh old 4", [("/gem/batch.sh", "PERSONAL_URL")]),
    ("src/content/ui/unavailable.ts", [("src/content/ui/unavailable.ts", "PERSONAL_URL")]),
    ("tests/test_menu_rows.py::test_no_line_is_grey", [("test_no_line_is_grey", "PERSON")]),
    # Owner rule: a person's own folder and file names get fast masking only.
    (f"cat {PAD}/maria_lopez_ssn.txt", [("maria_lopez", "PERSON")]),
    ("open ~/Clients/Acme/report.pdf", [("Acme/report.pdf", "PERSONAL_URL")]),
    ("python3 send(x=1).py", []),
    # Claude Code's own folder: not even fast masking.
    (f"ls {PAD}/", [("460636986017", "PHONE")]),
    ("Command running in background with ID: bq7k2m9xa. Output is being written to: x",
     [("bq7k2m9xa", "PERSON")]),
    ("<task-id>br3xlbcg8</task-id>\n<tool-use-id>toolu_01CkTutGJwoBKujkFDGrF1c8</tool-use-id>",
     [("br3xlbcg8", "PERSON"), ("toolu_01CkTutGJwoBKujkFDGrF1c8", "GENERIC_SECRET")]),
]


@pytest.mark.parametrize("text,found", LEFT_ALONE)
def test_left_alone(home, monkeypatch, text, found):
    assert _catches(monkeypatch, text, found) == text


STAY_MASKED = [
    # Names and secrets in file contents and sentences.
    ("insta: _maria_lopez", [("maria_lopez", "PERSON")], "maria"),
    ("data_maria(x)", [("maria", "PERSON")], "maria"),
    ('owner = "maria_lopez"', [("maria_lopez", "PERSON")], "maria"),
    ('{"name": "Maria Lopez"}', [("Maria Lopez", "PERSON")], "Maria"),
    ("send(to=maria_lopez)", [("maria_lopez", "PERSON")], "maria"),
    ('{"owner": john_smith}', [("john_smith", "PERSON")], "john"),
    ("maria = our new hire", [("maria", "PERSON")], "maria"),
    ("notice shown: False, customer Maria Lopez", [("False", "PERSON"), ("Maria Lopez", "PERSON")], "Maria"),
    ("Falsetto Jones called", [("Falsetto Jones", "PERSON")], "Falsetto"),
    ("pw: null>/dev/null", [("null>/dev/null", "PASSWORD")], "null"),
    ("pw is hunter2 && echo", [("hunter2 && echo", "PASSWORD")], "hunter2"),
    ("email maria@acme.com/reports", [("maria@acme.com", "EMAIL")], "maria@"),
    # Links that are private: a profile, a page naming a person, a share key, a bare site, a query.
    ("see https://www.linkedin.com/in/maria-lopez", [("https://www.linkedin.com/in/maria-lopez", "PERSONAL_URL")], "maria"),
    ("see https://docs.acme.com/hr/maria-lopez-termination",
     [("https://docs.acme.com/hr/maria-lopez-termination", "PERSONAL_URL")], "maria"),
    # "site: https://janedoe.com" moved out (owner rule 2026-12-05: a bare site is a normal
    # web address, never masked by smart masking) — see test_false_alarms_dec03.py.
    ("https://acme.com/@jdoe", [("https://acme.com/@jdoe", "PERSONAL_URL")], "jdoe"),
    # A name glued to Claude Code's folder is the file's name, judged as a path (fast).
    (f"note: Maria Lopez saved {PAD}", [("Maria Lopez", "PERSON")], "Maria"),
    ("task-id: Maria Lopez", [("Maria Lopez", "PERSON")], "Maria"),
    ("running in background with ID: maria.", [("maria", "PERSON")], "maria."),
]


@pytest.mark.parametrize("text,found,value", STAY_MASKED)
def test_stays_masked(home, monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)


def test_a_rule_catch_in_a_path_stays_masked(home, monkeypatch):
    """Fast masking still reads paths: an email or a card in a file name."""
    s = engine.MaskingSession()
    out = s.mask_text("cat /Users/x/Downloads/maria.lopez@acme.com.txt").masked
    assert "maria.lopez@acme.com" not in out


def test_no_names_list_keeps_links_and_code_masked(home, monkeypatch):
    """Off a Mac (no names list) a link or code name can't be cleared."""
    monkeypatch.setattr(engine, "_NAMES", frozenset())
    url = "https://docs.pytest.org/en/stable/how-to/capture-warnings.html"
    assert "pytest" not in _catches(monkeypatch, url, [(url, "PERSONAL_URL")])
    t = "f(target=_poll_forever)"
    assert "poll" not in _catches(monkeypatch, t, [("poll_forever", "PERSON")])


# --- The commands an agent writes (tool calls) are never judged --------------

def _fake_model(monkeypatch, name="Maria Lopez"):
    from omna_plugin import smart as smart_models

    with smart_models.rules_only():      # the switch rules_only() flips
        flags = [v for v in vars(smart_models).values() if isinstance(v, contextvars.ContextVar) and v.get() is True]

    def fake(text, smart, ruleset=None):
        import re
        spans = [{"start": m.start(), "end": m.end(), "entity": "EMAIL", "layer": "L1", "token": "[" + "EMAIL_1]"}
                 for m in re.finditer(r"[\w.]+@[\w.]+\w", text)]     # the email rule (fast)
        if any(v.get() is True for v in flags):
            return {"spans": spans, "audit": []}   # fast masking: the model is not asked
        i = text.find(name)
        while i >= 0:
            a, b = len(text[:i].encode()), len(text[:i + len(name)].encode())
            spans.append({"start": a, "end": b, "entity": "PERSON", "layer": "L3", "token": "[" + "PERSON_1]"})
            i = text.find(name, i + 1)
        return {"spans": spans, "audit": []}
    monkeypatch.setattr(smart_models, "mask", fake)


def _req(*blocks):
    return {"model": "claude-x", "messages": [{"role": "user", "content": "hi"},
                                              {"role": "assistant", "content": list(blocks)}]}


def test_agent_command_gets_fast_masking_only(home, monkeypatch):
    from omna_plugin.body import mask_body
    _fake_model(monkeypatch)
    req = _req({"type": "tool_use", "id": "t1", "name": "Bash",
                "input": {"command": "mkdir '/Users/x/Maria Lopez' && ls"}})
    out, _c, _l = mask_body(engine.MaskingSession(), req)
    assert out["messages"][1]["content"][0]["input"]["command"] == "mkdir '/Users/x/Maria Lopez' && ls"
    req = _req({"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "echo maria@acme.com"}})
    out, _c, _l = mask_body(engine.MaskingSession(), req)
    assert "maria@acme.com" not in str(out)              # a rule catch still counts


def _restore_on():
    from omna_plugin.policy import Policy
    pol = Policy.load()
    pol.restore_browser = True
    pol.save()


def test_value_omna_put_back_gets_its_stand_in_again(home, monkeypatch):
    from omna_plugin.body import mask_body
    _fake_model(monkeypatch)
    _restore_on()   # only then can Omna have put a real value back
    s = engine.MaskingSession()
    first = s.mask_text("Write to Maria Lopez today").masked          # Omna learns the value
    tok = first.split("to ", 1)[1].split(" today")[0]
    assert tok.startswith("[PERSON_")
    req = _req({"type": "tool_use", "id": "t1", "name": "Write",
                "input": {"content": "Dear Maria Lopez,\nthanks"}})
    out, counts, _l = mask_body(s, req)
    assert out["messages"][1]["content"][0]["input"]["content"] == f"Dear {tok},\nthanks"
    assert counts.get("PERSON") == 1


def test_restore_off_a_learned_word_does_not_spread_into_agent_commands(home):
    # A docker-compose file teaches "postgres" as a password
    # (a false alarm); with Restore on reply OFF (the default) Omna put
    # nothing back, so "psql -U postgres" is the agent's own and stays.
    from omna_plugin.body import mask_body
    s = engine.MaskingSession()
    s.mask_text("POSTGRES_PASSWORD: postgres")
    req = _req({"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "psql -U postgres -h db"}})
    out, _c, _l = mask_body(s, req)
    assert out["messages"][1]["content"][0]["input"]["command"] == "psql -U postgres -h db"


def test_tool_results_keep_full_masking(home, monkeypatch):
    from omna_plugin.body import mask_body
    _fake_model(monkeypatch)
    req = {"model": "claude-x", "messages": [{"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": "owner: Maria Lopez"}]}]}
    out, _c, _l = mask_body(engine.MaskingSession(), req)
    assert "Maria" not in str(out)


def test_a_call_that_carries_its_result_keeps_full_masking(home, monkeypatch):
    from omna_plugin.body import mask_body
    _fake_model(monkeypatch)
    req = {"model": "gpt-x", "input": [{"type": "mcp_call", "id": "m1", "name": "crm", "arguments": "{}",
                                        "output": "customer: Maria Lopez"}]}
    out, _c, _l = mask_body(engine.MaskingSession(), req)
    assert "Maria" not in str(out) and out["input"][0]["type"] == "mcp_call"


# --- Owner rule 2026-12-05: folder and file NAMES get fast masking only --------
# Moved here from tests that wanted smart masking on them (security checkers
# 2026-11-21/22). Fast masking still reads these paths: an IP, a MAC address,
# an email or an SSN in a file name is still masked by the rules.
_IP, _MAC = "10.4.2" + ".17", "a4:83:e7:1f:" + "2b:9c"
FILE_NAMES_FAST_ONLY = [
    ("ls /Users/priyar/Sites/johnsmith.com", [("johnsmith.com", "PERSONAL_URL")]),
    ("ls /Users/priyar/mail/john.smith-gmail.com", [("john.smith-gmail.com", "PERSONAL_URL")]),
    ("open /private/tmp/maria_lopez_cv.pdf", [("private/tmp/maria_lopez_cv.pdf", "PERSONAL_URL")]),
    ("open clients/maria/cli.py:12:", [("clients/maria/cli", "PERSONAL_URL")]),
    ("open src/maria_lopez/cli.py:12:", [("src/maria_lopez/cli", "PERSONAL_URL")]),
    ("open src/maria_lopez/engine.py now", [("src/maria_lopez/engine.py", "PERSONAL_URL")]),
    ("open tests/test_maria.py now", [("tests/test_maria.py", "PERSONAL_URL")]),
    ("open /tmp/453c5f18-f8c8-4bb5-91ed-249b915a0566/maria.txt",
     [("tmp/453c5f18-f8c8-4bb5-91ed-249b915a0566/maria.txt", "PERSONAL_URL")]),
    ("open src/acct_48213377/engine.py", [("src/acct_48213377/engine.py", "PERSONAL_URL")]),
]


@pytest.mark.parametrize("text,found", FILE_NAMES_FAST_ONLY)
def test_file_and_folder_names_get_fast_masking_only(home, monkeypatch, text, found):
    assert _catches(monkeypatch, text, found) == text


def test_rules_still_read_paths(home):
    """The fast rules on real paths (the masking engine omna-pii-mask, rules only)."""
    s = engine.MaskingSession()
    for text, value in [("/Users/x/logs/host-" + _IP + ".log", _IP), ("cat /tmp/maria.lopez" + "@acme.com.txt", "@acme.com")]:
        assert value not in s.mask_text(text).masked, text


# --- Fresh reviewer 2026-12-05 (try 3): real details INSIDE file content that
# the path / link / code rules must never let through (owner rule: content
# keeps fast + smart masking).
REVIEW_LEAKS = [
    ("dob: 03/14/1985", [("03/14/1985", "DATE_OF_BIRTH")], "1985"),
    ("born 03/14/1985 in Pune", [("03/14/1985", "DATE")], "1985"),
    ("address: 12/4/B Sector, Noida", [("12/4/B", "ADDRESS")], "12/4/B"),
    ("contact Lopez/Garcia/Kim team", [("Lopez/Garcia/Kim", "PERSON")], "Lopez"),
    ("GET /api/v1/reset/8f3kQ2pLxZ9wT4vBm7 200", [("8f3kQ2pLxZ9wT4vBm7", "GENERIC_SECRET")], "8f3kQ2pLxZ9wT4vBm7"),
    ("password=/tmp/Hunter2xyz", [("/tmp/Hunter2xyz", "PERSON")], "Hunter2xyz"),
    ("https://drive.acme.com/files/1aB2cD3eF4gH5iJ", [("https://drive.acme.com/files/1aB2cD3eF4gH5iJ", "PERSONAL_URL")], "1aB2cD3eF4gH5iJ"),
    ("Kowalski = 'manager'", [("Kowalski", "PERSON")], "Kowalski"),
    ("Kowalski = 555", [("Kowalski", "PERSON")], "Kowalski"),
]


@pytest.mark.parametrize("text,found,value", REVIEW_LEAKS)
def test_review_leaks_stay_masked(home, monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)


def test_a_rule_catch_after_a_status_id_stays_masked(home, monkeypatch):
    """Only smart-masking catches are dropped on Claude Code's status ids."""
    from omna_plugin import smart as sm
    t = "running in background with ID: 123456789"
    monkeypatch.setattr(sm, "mask", lambda x, s, r=None: {"spans": [
        {"start": 31, "end": 40, "entity": "SSN", "layer": "L1", "token": "[" + "SSN_1]"}], "audit": []}
        if x == t else {"spans": [], "audit": []})
    assert "123456789" not in engine.MaskingSession().mask_text(t).masked


# Fresh reviewer, try 3: an IP, MAC, account number, SSN or token in a file
# name keeps smart masking too (only name and link kinds get fast-only).
NUMBERS_IN_PATHS = [
    ("/Users/priyar/logs/host-" + _IP + ".log", [(_IP, "IP_ADDRESS")], _IP),
    ("/Users/priyar/vpn/" + _IP + "/config.ovpn", [(_IP, "IP_ADDRESS")], _IP),
    ("/Users/priyar/dev/" + _MAC + ".cfg", [(_MAC, "DEVICE_ID")], _MAC),
    ("/Users/priyar/clients/acct_48213377/file.txt", [("acct_48213377", "FINANCIAL")], "48213377"),
]


@pytest.mark.parametrize("text,found,value", NUMBERS_IN_PATHS)
def test_numbers_in_paths_stay_masked(home, monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)


# Fresh reviewer 2, try 3: names that are not on the Mac's (mostly Western)
# first-names list, and non-name values in code.
REVIEW2_LEAKS = [
    ("send(to=priya_sharma)", [("priya_sharma", "PERSON")], "priya"),
    ('{"owner": priya_sharma}', [("priya_sharma", "PERSON")], "priya"),
    ("priya_sharma = {'ssn': 1}", [("priya_sharma", "PERSON")], "priya"),
    ("notify(user=gaurav_mehta)", [("gaurav_mehta", "PERSON")], "gaurav"),
    ("assign(reviewer=lopez_garcia)", [("lopez_garcia", "PERSON")], "lopez"),
    ('row = {"manager": wei_zhang, "x": 1}', [("wei_zhang", "PERSON")], "zhang"),
    ("run(id=ssn_123456789)", [("ssn_123456789", "SSN")], "123456789"),
    ("connect(host, Xk92m_Q7zL4vBn8w)", [("Xk92m_Q7zL4vBn8w", "GENERIC_SECRET")], "Xk92m"),
    ('{"note": abc_9f8e7d6c5b4a3f2e1d0c}', [("abc_9f8e7d6c5b4a3f2e1d0c", "GENERIC_SECRET")], "9f8e7d"),
    ("https://files.acme.com/s/qwErtYuiOpAs/report.pdf",
     [("https://files.acme.com/s/qwErtYuiOpAs/report.pdf", "PERSONAL_URL")], "qwErtYuiOpAs"),
    ("https://acme.com/reset/QpZxWvRtYuIo", [("https://acme.com/reset/QpZxWvRtYuIo", "PERSONAL_URL")], "QpZxWvRtYuIo"),
    ("Contact: /u/priya_sharma on the forum", [("/u/priya_sharma", "DIGITAL_ID")], "priya"),
    ("Signed Kim J.H. yesterday", [("Kim J.H", "PERSON")], "J.H"),
    ("Washington, D.C. office", [("D.C", "LOCATION")], "D.C"),
]


@pytest.mark.parametrize("text,found,value", REVIEW2_LEAKS)
def test_review2_leaks_stay_masked(home, monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)



# Owner 2026-12-05 (issue 16, row 1): no guessing whether a word in a file is
# code or a link is ordinary — three fresh reviewers found real names those
# guesses let through. Accepted false alarms: these stay MASKED by smart masking.
ACCEPTED_FALSE_ALARMS = [
    ("threading.Thread(target=_poll_forever, args=(icon, state, port), daemon=True).start()",
     [("poll_forever", "PERSON")]),
    ('chk = {"login": app_bundle.login_item_enabled, "reports": menubar._reports_enabled}',
     [("chk", "PERSON"), ("app_bundle", "PERSON"), ("login_item_enabled", "PERSON"), ("menubar", "PERSON"),
      ("._reports_enabled", "PERSON")]),
]


@pytest.mark.parametrize("text,found", ACCEPTED_FALSE_ALARMS)
def test_accepted_false_alarms_stay_masked(home, monkeypatch, text, found):
    assert _catches(monkeypatch, text, found) != text


# Fresh reviewer 3: names in code and pages about a person (any culture).
REVIEW3_LEAKS = [
    ("send_invoice(to=dev_patel)", [("dev_patel", "PERSON")], "patel"),
    ('owners = {"cardiology": rani_shah, "er": sultan_khan}', [("rani_shah", "PERSON"), ("sultan_khan", "PERSON")], "rani"),
    ("fatima_said = {'dob': 1}", [("fatima_said", "PERSON")], "fatima"),
    ("BOSE_DAS = {'ssn': 1}", [("BOSE_DAS", "PERSON")], "BOSE"),
    ("notify(patients.rose_young)", [("rose_young", "PERSON")], "rose"),
    ("assign(owner=wang_tang, reviewer=ding_song)", [("wang_tang", "PERSON"), ("ding_song", "PERSON")], "wang"),
    ("rosa_flores = load_patient()", [("rosa_flores", "PERSON")], "rosa"),
    ("case(guru_das, pan_wei)", [("guru_das", "PERSON"), ("pan_wei", "PERSON")], "guru"),
    ("refer(doctor=Chang.Wu)", [("Chang.Wu", "PERSON")], "Chang"),
    ("x = dict(name=sahib_singh)", [("sahib_singh", "PERSON")], "sahib"),
    ("https://stmarys.org/patients/rose-young/chart", [("https://stmarys.org/patients/rose-young/chart", "PERSONAL_URL")], "rose"),
    ("https://acme.com/staff-directory/rani-shah", [("https://acme.com/staff-directory/rani-shah", "PERSONAL_URL")], "rani"),
    ("see Dr.Wei.go today", [("Dr.Wei.go", "PERSON")], "Wei"),
]


@pytest.mark.parametrize("text,found,value", REVIEW3_LEAKS)
def test_review3_leaks_stay_masked(home, monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)


# Fresh reviewer 4: a bare word with one dot is a personal site or a name, not a
# file name; a kind name after a secret label is the secret; a status id needs a digit.
REVIEW4_LEAKS = [
    ('My site: marko-petrovic.rs', [('marko-petrovic.rs', 'PERSONAL_URL')], 'petrovic'),
    ('blog: janedoe.md', [('janedoe.md', 'PERSONAL_URL')], 'janedoe'),
    ('portfolio: garcia.py', [('garcia.py', 'URL')], 'garcia'),
    ('CV at petrovic.rs/cv.pdf', [('petrovic.rs/cv.pdf', 'PERSONAL_URL')], 'petrovic'),
    ('Signed: Kim.H', [('Kim.H', 'PERSON')], 'Kim.H'),
    ('Approved by Tanaka.H on Monday', [('Tanaka.H', 'PERSON')], 'Tanaka'),
    ('wifi password: PHONE', [('PHONE', 'PASSWORD')], 'PHONE'),
    ('running in background with ID: Jennifer.', [('Jennifer', 'PERSON')], 'Jennifer'),
    ('<task-id>Oluwaseun</task-id>', [('Oluwaseun', 'PERSON')], 'Oluwaseun'),
]

@pytest.mark.parametrize("text,found,value", REVIEW4_LEAKS)
def test_review4_leaks_stay_masked(home, monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)


# Fresh reviewer 5: a //link is a link; a secret label anywhere earlier on the line counts.
REVIEW5_LEAKS = [
    ('site //maria-lopez.com/about', [('//maria-lopez.com/about', 'PERSONAL_URL')], 'lopez'),
    ('my password for the office router we set up last week is: DIGITAL', [('DIGITAL', 'PASSWORD')], 'DIGITAL'),
]


@pytest.mark.parametrize("text,found,value", REVIEW5_LEAKS)
def test_review5_leaks_stay_masked(home, monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)


# Owner item 41 (2026-12-09): a normal web link is never masked — the owner's
# report showed 51 "Personal profile links" that were GitHub, docs and PyPI
# links. These were kept masked before (reviewer cases and one accepted false
# alarm); they are ordinary pages, a query, or a name not on the names list
# (names are grey: a false alarm is worse than a leak). A real share id (mixed
# case + digits) stays masked: see REVIEW_LEAKS.
NOW_LEFT_ALONE = [
    "see https://docs.google.com/document/d/abcdefghijklmnopqrstuvwxyz_abcdefghijklmnop/edit",
    "https://acme.com/reset?u=jdoe",
    "https://acme.com/blog/priya-sharma-joins",
    "-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html",
    "see acme.com:8080/x now",
]


@pytest.mark.parametrize("text", NOW_LEFT_ALONE)
def test_item41_ordinary_links_are_left_alone(home, monkeypatch, text):
    url = next(w for w in text.split() if "." in w and "/" in w)
    assert _catches(monkeypatch, text, [(url, "PERSONAL_URL")]) == text
