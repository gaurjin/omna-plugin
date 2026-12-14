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
    ("assign(owner='" + "dar" + "shan" + "')", [("dar" + "shan", "PERSON")], "dar" + "shan"),        # a quoted name, not on the names list
    ("No module named " + "x; ask priya", [("priya", "PERSON")], "priya"),  # only the module name itself is spared
]


@needs_word_lists
@pytest.mark.parametrize("text,found,value", LEAKS, ids=[r[2] for r in LEAKS])
def test_a_real_value_in_the_same_shape_stays_masked(monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)


# Overnight QA bug 4: normal text the smart model hid (master QA tracker Tab 3).
WEATHER = "Batt" + "ery 84% | " + "Sun" + "ny 48F"
MEDS = "Type 2 diabetes, " + "Met" + "formin 500 mg, zip " + "073" + "02"
XCOM = "x." + "com removed without"
NORMAL = [
    (WEATHER, [("Sun" + "ny", "PERSON")]),
    (MEDS, [("Met" + "formin", "PERSON"), ("073" + "02", "ADDRESS")]),
    (XCOM, [("com", "EMAIL")]),
]


@pytest.mark.parametrize("text,found", NORMAL, ids=["weather", "drug-dose-zip", "x-com"])
def test_widget_health_and_link_text_is_left_alone(monkeypatch, text, found):
    assert _catches(monkeypatch, text, found) == text


BUG4_LEAKS = [
    ("Sun" + "ny Deol called about the refund", [("Sun" + "ny Deol", "PERSON")], "Deol"),   # a name, no temperature after it
    ("Sun" + "ny called, said 48F was too cold", [("Sun" + "ny", "PERSON")], "Sun" + "ny"),
    ("Dr " + "Pat" + "el prescribed it", [("Pat" + "el", "PERSON")], "Pat" + "el"),
    ("ship to 12 Elm Street, Austin 787" + "01", [("12 Elm Street, Austin 787" + "01", "ADDRESS")], "Elm"),
    ("mail ana.ruiz" + "@" + "example.com", [("ana.ruiz" + "@" + "example.com", "EMAIL")], "ana.ruiz"),
]


@pytest.mark.parametrize("text,found,value", BUG4_LEAKS, ids=[r[2] for r in BUG4_LEAKS])
def test_bug4_real_values_stay_masked(monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)


# Fresh reviewer, 2026-12-13: a name right before a dose is still a person.
DOSE_LEAKS = [
    ("Patient " + "Pri" + "ya 40 units insulin", "Pri" + "ya"),
    ("Gave " + "Rah" + "ul 2 g of the sample", "Rah" + "ul"),
    ("Mr " + "Jon" + "es 20 mg daily", "Jon" + "es"),
    # Security review: names that end like a drug and are not on the Mac's names list.
    ("Gave " + "Jas" + "vir 40 units of insulin at 9pm", "Jas" + "vir"),
    ("Nurse note: " + "Kul" + "vir 10 mg morphine given", "Kul" + "vir"),
    ("Gave " + "Emma" + "line 5 mg", "Emma" + "line"),
    ("Gave " + "Ap" + "ril 5 mg", "Ap" + "ril"),
]


@pytest.mark.parametrize("text,name", DOSE_LEAKS, ids=[r[1] for r in DOSE_LEAKS])
def test_a_name_before_a_dose_stays_masked(monkeypatch, text, name):
    assert name not in _catches(monkeypatch, text, [(name, "PERSON")])


@pytest.mark.parametrize("drug", ["Met" + "formin", "Ator" + "vastatin", "Lisin" + "opril", "Amox" + "icillin"])
def test_a_drug_before_its_dose_is_left_alone(monkeypatch, drug):
    text = drug + " 500 mg twice a day"
    assert _catches(monkeypatch, text, [(drug, "PERSON")]) == text


# Owner's photo on claude.ai (2026-12-14): the compact model called a line of a
# pending-items table a personal link and the picture's cell was blacked out.
# Exact OCR line from the photo; the catch's exact edges were not recorded,
# so every plausible edge is tried. A plain path in a sentence is not private.
LINE = "Footer link to /api/extension/" + "feedback - easy wiring once backend is ready"
PHOTO = [LINE[i:j] for i, j in ((0, len(LINE)), (7, 37), (15, 37), (15, len(LINE)))]


@needs_word_lists
@pytest.mark.parametrize("catch", PHOTO)
def test_a_path_inside_a_sentence_in_a_picture_is_left_alone(monkeypatch, catch):
    assert _catches(monkeypatch, LINE, [(catch, "PERSONAL_URL")]) == LINE


@needs_word_lists
@pytest.mark.parametrize("text,value", [
    ("Footer link to /in/" + "maria-" + "lopez - easy wiring", "lopez"),
    ("Visit /in/" + "garcia", "garcia"),                      # no first name in it (fresh reviewer)
    ("my profile /in/" + "jsmith1987", "jsmith1987"),
    ("see /u/" + "lopez and smith", "lopez"),
    ("contact jdoe at /var/mail/" + "jdoe", "/var/mail/jdoe"),
    ("Homepage: /~" + "jsmith/papers", "jsmith"),               # second fresh reviewer
    ("personal page at /~" + "garcia/cv.pdf", "garcia"),
    ("Profile /linkedin/" + "garcia-lopez", "garcia"),
])
def test_a_profile_path_inside_a_sentence_stays_masked(monkeypatch, text, value):
    assert value not in _catches(monkeypatch, text, [(text, "PERSONAL_URL")])


# Live on claude.ai (2026-12-14, 6 of 6 sends): claude.ai shrinks the photo, the
# picture reader splits the cell in two lines, and the catch starts mid-word.
SPLIT = "Footer link to /api/exten" + "sion/feedback\n- easy wiring once backend is ready"


@needs_word_lists
def test_a_catch_starting_mid_word_in_a_path_is_left_alone(monkeypatch):
    assert _catches(monkeypatch, SPLIT, [("sion/feedback\n- easy wiring o", "PERSONAL_URL")]) == SPLIT


@needs_word_lists
def test_a_path_in_quote_marks_is_left_alone(monkeypatch):   # fresh reviewer 2026-12-14
    text = "Footer link to `/api/extension/" + "feedback` - easy wiring"
    assert _catches(monkeypatch, text, [("/api/extension/" + "feedback` - easy wiring", "PERSONAL_URL")]) == text


@pytest.mark.parametrize("text,catch,value", [
    ("Visit /in/" + "garcia", "n/" + "garcia", "garcia"),
    ("see /u/" + "lopez and smith", "u/" + "lopez and", "lopez"),
])
def test_a_profile_path_caught_mid_word_stays_masked(monkeypatch, text, catch, value):
    assert value not in _catches(monkeypatch, text, [(catch, "PERSONAL_URL")])


@pytest.mark.parametrize("text,value", [
    ("my secret token is /x/" + "q8w7e6r5t4y3u2i1o0", "q8w7e6r5t4y3u2i1o0"),
    ("login: /x/" + "zq9w8e7r6t5y", "zq9w8e7r6t5y"),
    ("the password is /vault/" + "hunterhunter", "hunterhunter"),
])
def test_a_path_next_to_a_secret_word_stays_masked(monkeypatch, text, value):   # fresh reviewer 2026-12-14
    assert value not in _catches(monkeypatch, text, [(text, "PERSONAL_URL")])


@needs_word_lists
@pytest.mark.parametrize("text", [
    "see code in /src/app/main", "shopping cart at /api/cart/items", "author page /docs/guide/intro",
    "access /var/log/system", "backup to /opt/data/archive",
])
def test_a_path_next_to_an_ordinary_word_is_left_alone(monkeypatch, text):   # fresh reviewer 2026-12-14
    assert _catches(monkeypatch, text, [(text, "PERSONAL_URL")]) == text
