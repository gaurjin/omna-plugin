"""Owner's Mappings page, 2026-12-15: wrong catches he found in his own list
(`omna mappings`). Smart masking (the compact model, L3) hid code words as
people and a digit of 127.0.0.1 as an ID number; one email row held no "@".

Each check only DROPS a catch; the leak probes at the bottom stay masked.
"""
from __future__ import annotations

import pytest
from test_engine import _catches
from test_false_alarms_dec13 import needs_word_lists

from omna_plugin import smart as smart_models
from omna_plugin.engine import MaskingSession

P, N = "PERSON", "NATIONAL_ID"
CODE_WORDS = [
    ("totals: restore_secrets, calls, rows", [("restore_secrets", P), ("calls", P), ("rows", P)]),
    ("secrets_held_in_memory and requests_this_run", [("secrets_held_in_memory", P), ("requests_this_run", P)]),
    ("distinct_secrets_this_run = 4", [("secrets", P)]),
    ("def test_x(monkeypatch):\n    cmd = ['omna']\n    user_id = 5", [("monkeypatch", P), ("cmd", P), ("user_id", P)]),
    ("import omna_pii_mask as m", [("omna_pii_mask", P)]),
    ("run `omna_pii_mask` from py-`", [("omna_pii_mask`", P), ("py-`", P)]),
    ("700 kinds of secrets", [("secrets", P)]),
    ("| Last sent | Never |", [("Never", P)]),
]


@needs_word_lists
@pytest.mark.parametrize("text,found", CODE_WORDS, ids=[r[0][:28] for r in CODE_WORDS])
def test_code_words_are_not_people(monkeypatch, text, found):
    assert _catches(monkeypatch, text, found) == text


NUMBERS = [
    ("the proxy is on 127.0.0.1 now", [("1", N)]),
    ("bound to 10.0.0.1, then", [("1", N)]),
    ("open 127.0.0.1:7788/omna/health", [("7788", N)]),
]


@pytest.mark.parametrize("text,found", NUMBERS, ids=[r[0][:28] for r in NUMBERS])
def test_part_of_an_ip_address_is_not_an_id(monkeypatch, text, found):
    assert _catches(monkeypatch, text, found) == text


def test_an_email_with_no_at_sign_is_dropped_whichever_layer_caught_it(monkeypatch):
    text = "the exam went well"
    a = text.index("exam")
    fake = {"spans": [{"start": a, "end": a + 4, "entity": "EMAIL", "layer": "L1", "token": "[EMAIL_1]"}], "audit": []}
    monkeypatch.setattr(smart_models, "mask", lambda t, sm, r=None: fake if t == text else {"spans": [], "audit": []})
    assert MaskingSession().mask_text(text).masked == text


LEAKS = [
    ("user = 'jane'", [("jane", P)], "jane"),
    ("rani_shah = load()", [("rani", P)], "rani"),
    ("owner_jane_doe: true", [("jane", P)], "jane"),
    ("assign(owner='" + "dar" + "shan" + "')", [("dar" + "shan", P)], "dar" + "shan"),
    ("ask maria about rows", [("maria", P)], "maria"),
    ("Please ask Priya Raman today", [("Priya Raman", P)], "Raman"),
    ("my SSN is 078-05-1120 ok", [("078-05-1120", N)], "078-05-1120"),
    ("id 4471 belongs to her", [("4471", N)], "4471"),
    ("cvv 123 now", [("123", N)], "123"),
    ("notes.csv:12:44718823", [("44718823", N)], "44718823"),          # grep -n output (fresh reviewer)
    ("employee 4471:2", [("4471", N)], "4471"),
    ("my account is 12.34.56.789", [("789", N)], "789"),               # not an IP address (code review)
    ("patient_rani_shah = load()", [("shah", P)], "shah"),
    ("owner_" + "dar" + "shan" + "_file = 1", [("dar" + "shan", P)], "dar" + "shan"),
    ("salary_of_kowalczyk = 5", [("kowalczyk", P)], "kowalczyk"),
    ("pin: 10.4471 ok", [("4471", N)], "4471"),
]


@needs_word_lists
@pytest.mark.parametrize("text,found,value", LEAKS, ids=[r[2] for r in LEAKS])
def test_a_real_value_in_the_same_shape_stays_masked(monkeypatch, text, found, value):
    assert value not in _catches(monkeypatch, text, found)
