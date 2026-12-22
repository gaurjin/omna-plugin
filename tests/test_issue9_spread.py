"""Issue 9 (owner 2026-12-07): one wrong smart guess ("open" as a person's
name, "next" as an email, "12" as an address) was kept for good and hidden
again in every command Claude Code wrote, in every chat. Now a value spreads
only if it fits its kind (shape.py), and old junk is left out when the list
is loaded. Installed-build check: omna-workspace/scripts/issue9_global_replay.py."""
import json

from omna_plugin.config import boot_id as _boot   # the list is for this Mac start (rebuild 2026-12-07)

import pytest

from omna_plugin import shape
from omna_plugin.engine import MaskingSession

WORDS = frozenset("open next menu check pause master view road new rose baker store web chrome month smith "
                  "infinite loop flat park lane".split())
NAMES = frozenset("maria priya mark rose".split())


@pytest.fixture(autouse=True)
def word_lists(monkeypatch):
    # Never this computer's own dictionary (lesson 61).
    monkeypatch.setattr(shape, "_COMMON", WORDS | shape._EXTRA_COMMON)
    monkeypatch.setattr(shape, "_NAMES", NAMES)


@pytest.mark.parametrize("kind,value", [
    ("PERSON", "open"), ("PERSON", "Menu"), ("PERSON", "MASTER"), ("PERSON", "False"), ("PERSON", "ext_l3"),
    ("PERSON", "claude.ai"), ("PERSON", "Chrome Web Store"), ("PERSON", "IP"), ("PERSON", "mark"),
    ("EMAIL", "next"), ("EMAIL", "claude"), ("EMAIL", "@pytest.mark"),
    ("PHONE", "22"), ("PHONE", "+7"), ("PHONE", "1"),
    ("ADDRESS", "12"), ("ADDRESS", "MASTER"), ("ADDRESS", "Seattle"), ("ADDRESS", "New"), ("ADDRESS", "94607"),
    ("FINANCIAL", "10"), ("FINANCIAL", "IBAN"), ("GOV_ID", "45"), ("GOV_ID", "HTTP/1.1"),
    ("DIGITAL", "/chat"), ("DIGITAL", "plugin/"), ("DIGITAL", "src/omna_plugin/engine.py"),
    ("DIGITAL", "https://docs"), ("DIGITAL", "linkedin.com"), ("DIGITAL", "https://docs.pytest.org/en/stable"),
    ("DIGITAL", "https://github.com/janedoe/tool/releases/latest/download/install.sh"),
    # a link is never spread, a person's page included (owner 2026-12-21)
    ("DIGITAL", "linkedin.com/in/maria-lopez"), ("DIGITAL", "github.com/janedoe"), ("DIGITAL", "https://www.linkedin.com/in/maria-lopez/"),
    ("BIRTH", "/14/1985"), ("BIRTH", "09-08"),
])
def test_junk_does_not_fit(kind, value):
    assert not shape.fits(kind, value)


@pytest.mark.parametrize("kind,value", [
    ("PERSON", "Priya Natarajan"), ("PERSON", "Hera"), ("PERSON", "Rose Baker"), ("PERSON", "maria_lopez"),
    ("PERSON", "James O'Connor"), ("PERSON", "Mark"),
    ("EMAIL", "priya.natarajan@meridian-mail.com"),
    ("PHONE", "+1 646 555 0142"), ("PHONE", "(646) 555-0142"),
    ("ADDRESS", "1 Maple Street, Springfield, IL 62701"), ("ADDRESS", "New York"),
    ("FINANCIAL", "4111 1111 1111 1111"), ("FINANCIAL", "GB82WEST12345698765432"),
    ("GOV_ID", "123-45-6789"), ("GOV_ID", "ABCDE1234F"),
    ("DIGITAL", "a4:83:e7:1f:2b:9c"),
    ("BIRTH", "03/14/1985"), ("BIRTH", "March 14, 1985"),
    ("CLIENT", "acme"), ("HEALTH", "R11.9"),
    # fresh reviewer 2026-12-07: real values the first rules stopped spreading
    ("ADDRESS", "1 Infinite Loop"), ("ADDRESS", "Flat 4, Park Lane"), ("PHONE", "+1-800-FLOWERS"),
])
def test_real_values_fit(kind, value):
    assert shape.fits(kind, value) and not shape.junk(kind, value)


@pytest.mark.parametrize("kind,value", [
    ("PERSON", "open"), ("PERSON", "next month"), ("PERSON", "False"),
    ("EMAIL", "next"), ("EMAIL", "claude"), ("PHONE", "22"), ("ADDRESS", "12"), ("ADDRESS", "94607"),
    ("FINANCIAL", "10"), ("GOV_ID", "45"), ("GOV_ID", "x"), ("BIRTH", "Monday"),
])
def test_provable_junk_is_deleted_on_load(kind, value):
    assert shape.junk(kind, value)


@pytest.mark.parametrize("kind,value", [
    # Doubtful, not provable (lesson 98): kept in the list, only not spread.
    ("PERSON", "Smith"), ("PERSON", "Menu"), ("PERSON", "maria"), ("PERSON", "Lopez/Garcia/Kim"), ("PERSON", "ext_l3"),
    ("ADDRESS", "Seattle"), ("ADDRESS", "MASTER"), ("DIGITAL", "/chat"), ("DIGITAL", "src/omna_plugin/engine.py"),
    ("DIGITAL", "johnsmith.me"), ("DIGITAL", "https://www.muse.ai/"), ("DIGITAL", "sessions.jsonl"),
])
def test_doubtful_values_are_kept_but_do_not_spread(kind, value):
    assert not shape.junk(kind, value) and not shape.fits(kind, value)


@pytest.mark.parametrize("kind,value", [
    # Second fresh review 2026-12-07: real values the first junk rules deleted.
    ("PERSON", "\u674e\u4f1f"), ("PERSON", "\u0410\u043d\u043d\u0430"), ("PERSON", "lopez"),
    ("FINANCIAL", "priya" + "@okaxis"), ("FINANCIAL", "IBAN"), ("GOV_ID", "AB12"), ("GOV_ID", "HTTP/1.1"),
    ("EMAIL", "john" + "@localhost"), ("PHONE", "1-800-Flowers"), ("PHONE", "+1 646 555 0142,"),
    ("PHONE", "+1 646 555 0142 (cell)"), ("PHONE", "tel:+16465550142"),
])
def test_real_values_are_never_deleted_on_load(kind, value):
    assert not shape.junk(kind, value)


def T(kind, n):
    """A stand-in, built from pieces: written whole in this file, a running
    Omna would put the real value back into it (issue 9)."""
    return "[" + kind + "_" + str(n) + "]"


P, E, A = "PER" + "SON", "EM" + "AIL", "ADD" + "RESS"
PRIYA, PRIYA_MAIL = "Priya Nata" + "rajan", "priya.natarajan" + "@meridian-mail.com"


def _seed(home, tokens):
    counters = {}
    for tok in tokens:
        kind, n = tok[1:-1].rsplit("_", 1)
        counters[kind] = max(counters.get(kind, 0), int(n))
    (home / "registry.json").write_text(json.dumps({"tokens": tokens, "counters": counters, "fakes": {},
                                                    "fake_salt": "", "meta": {}, "boot": _boot()}))


def test_old_junk_leaves_the_list_on_load(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    _seed(tmp_path, {T(P, 1): "open", T(E, 1): "next", T(A, 1): "12", T(P, 2): PRIYA, T(E, 2): PRIYA_MAIL,
                     T(P, 4): "Smith"})
    s = MaskingSession()
    assert s.lookup(T(P, 1)) is None and s.lookup(T(E, 1)) is None and s.lookup(T(A, 1)) is None
    assert s.lookup(T(P, 2)) == PRIYA
    on_disk = json.loads((tmp_path / "registry.json").read_text())["tokens"]
    assert set(on_disk) == {T(P, 2), T(E, 2), T(P, 4)}            # the file is cleaned too; doubtful "Smith" stays
    assert s.lookup(T(P, 4)) == "Smith"                           # ... and still restores
    assert s.mask_known("ssh Smith@host").masked == "ssh Smith@host"   # ... but does not spread
    # A stand-in Omna can no longer map back goes through as it is.
    assert s.restore_text("run " + T(P, 1) + " now") == "run " + T(P, 1) + " now"
    # Numbers are never given out twice.
    assert MaskingSession()._counters[P] == 4


def test_commands_keep_ordinary_words_but_real_values_are_hidden_again(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    _seed(tmp_path, {T(P, 2): PRIYA, T(E, 2): PRIYA_MAIL})
    s = MaskingSession()
    # A wrong guess caught during this run (not from the file): it stays
    # where it was caught but never spreads.
    for kind, value, tok in ((P, "open", T(P, 3)), (E, "next", T(E, 3))):
        s._value_to_token[kind + "\x00" + value] = tok
        s._token_to_value[tok] = value
    cmd = "open notes.md && python3 send.py --to " + PRIYA_MAIL + " --name '" + PRIYA + "' --when next"
    out = s.mask_known(cmd).masked
    assert out.startswith("open notes.md") and out.endswith("--when next")
    assert "Priya" not in out and "priya.natarajan@" not in out
    assert T(P, 2) in out and T(E, 2) in out
