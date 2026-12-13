"""Overnight QA bug 2 (2026-12-13): smart masking hid ordinary words in the
owner's own Claude Code chat. Each text below is the exact tool output of that
chat; each catch is what the compact model really reported (recorded with
qa/cc_spans.py, omna-pii-mask 0.2.34). Fast masking (rules) caught none of them.

Owner rules: a false alarm is worse than a leak; names are grey. Every check
here only DROPS a model (L3) catch; the leak probes at the bottom stay masked.
"""
from __future__ import annotations

import pytest
from test_engine import _catches

needs_word_lists = pytest.mark.skipif(
    not (__import__("os").path.exists("/usr/share/dict/propernames")),
    reason="the name checks use macOS's first-names list")

MOD = "open" + "pyxl"

REAL = [
    (f"ModuleNotFoundError: No module named '{MOD}'", [(MOD, "PERSON")]),
    ('[{"tag":"TEXT' + 'AREA","ce":null,"aria":"Chat with ChatGPT","id":"mobile-composer-prompt"}]',
     [("TEXT" + "AREA", "GENERIC_SECRET"), ("ChatGPT", "GENERIC_SECRET")]),
    ('"matches":["https://x.' + 'com/*","https://copilot.com/*"]',
     [("https://x." + "com/", "PERSONAL_URL"), ("https://copilot.com/", "PERSONAL_URL")]),
    ("ok\n/System/Library/Fonts/Supplemental/Arial.ttf",
     [("ok\n/System/Library/Fonts/Supplemental/Arial.ttf", "PERSONAL_URL")]),
    ("txt key ok len52 True\npdf iban ok False", [("False", "PERSON")]),
    ("restore_" + "browser: bool = False", [("restore", "PERSON")]),
    ('"file_' + 'uploads": true, "pdf", "pptx", "image"',
     [("file", "PERSON"), ("uploads", "PERSON"), ("pdf", "PERSON"), ("pptx", "PERSON"), ("image", "PERSON")]),
]


@needs_word_lists
@pytest.mark.parametrize("text,found", REAL, ids=[r[0][:30] for r in REAL])
def test_ordinary_code_output_is_left_alone(monkeypatch, text, found):
    assert _catches(monkeypatch, text, found) == text


# Leak probes: the same shapes holding a real value stay masked.
LEAKS = [
    ("Please send the contract to Priya Raman today.", [("Priya Raman", "PERSON")], "Raman"),
    ("user = 'jane'", [("jane", "PERSON")], "jane"),                      # a first name in quotes
    ("owner_jane_doe: true", [("jane", "PERSON")], "jane"),               # a first name in an identifier
    ("wifi password: sunshine", [("sunshine", "GENERIC_SECRET")], "sunshine"),
    ("the ChatGPT login token is Textarea", [("Textarea", "GENERIC_SECRET")], "Textarea"),
    ("ok\n/Users/" + "ma" + "ria.lopez/notes/ssn.txt", [("ok\n/Users/" + "ma" + "ria.lopez/notes/ssn.txt", "PERSONAL_URL")], "lopez"),
    ("profile: https://x." + "com/janedoe", [("https://x." + "com/janedoe", "PERSONAL_URL")], "janedoe"),
    ("Mr. False Brightwater called", [("False Brightwater", "PERSON")], "Brightwater"),
    ("uploads_priya = 1", [("priya", "PERSON")], "priya"),            # a name next to a setting word
    ("rani_shah = load()", [("rani", "PERSON")], "rani"),              # a name in an identifier (issue 16 review)
    ("assign(owner='[PERSON_270]')", [("[PERSON_270]", "PERSON")], "[PERSON_270]"),        # a quoted name, not on the names list
    ("No module named " + "x; ask priya", [("priya", "PERSON")], "priya"),  # only the module name itself is spared
]


@needs_word_lists
@pytest.mark.parametrize("text,found,value", LEAKS, ids=[r[2] for r in LEAKS])
def test_a_real_value_in_the_same_shape_stays_masked(monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)
