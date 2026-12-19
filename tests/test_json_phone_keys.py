"""Eval set 2026-12-19: a phone number under a phone-named JSON field.

Each JSON value is masked on its own, so the engine never saw the field's
name. A local number ("020 7946 0958") is masked only next to a phone word,
so {"phone": "020 7946 0958"} went out as it was. The field's name is now
that word. Fields that only talk about phones ("phone_type") and numbers
that are not phone-shaped stay as they are.
"""

import pytest

from omna_plugin.body import mask_body
from omna_plugin.engine import MaskingSession

UK = "020 7946 0958"
JP = "090-1234-5678"


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return MaskingSession()


def engine_reads_local_numbers(session) -> bool:
    """Local numbers next to a phone word need omna-pii-mask after 1.18.0."""
    return UK not in session.mask_text(f"phone: {UK}").masked


def body(record):
    return {"model": "m", "messages": [{"role": "user", "content": [{"type": "text", "text": "see record"}]}],
            "metadata": None, "input": [record]}


def test_a_local_number_under_a_phone_field_is_masked(session):
    if not engine_reads_local_numbers(session):
        pytest.skip("this omna-pii-mask has no local-number rule yet")
    for key, value in (("phone", UK), ("mobile_number", JP), ("contactPhone", UK), ("tel", JP),
                       ("phone_number", JP), ("mobilePhone", UK), ("cellNumber", JP), ("cell", UK)):
        masked, _, _ = mask_body(session, body({key: value, "status": "active"}))
        out = str(masked)
        assert value not in out, (key, out)
        assert "active" in out


def test_fields_that_only_talk_about_phones_stay(session):
    record = {"phone_type": "mobile", "phone_verified": "2026-12-18", "order": "1734567890",
              "phone_id": "PH-1042", "phone": "N/A"}
    masked, _, _ = mask_body(session, body(record))
    out = masked["input"][0]
    assert out == record, out


@pytest.mark.parametrize("key,value", [
    # Release review of 1.19: "phone" inside a longer word, "mobile" and "cell"
    # as part of another name, and dotted versions and decimals.
    ("mobileVersion", "17.2.1.1234"), ("microphone_gain", "1.000000"),
    ("smartphone_build", "120.0.6099.109"), ("headphone_serial", "3391-2207-88"),
    ("cellular_signal", "020 7946 0958"), ("phone_version", "17.2.1.1234"), ("phone", "1.000000"),
])
def test_a_word_that_only_contains_phone_or_a_version_stays(session, key, value):
    """A false alarm is worse than a leak (owner rule): even in the agent's own tool call."""
    body = {"model": "m", "messages": [{"role": "assistant", "content": [
        {"type": "tool_use", "id": "t", "name": "device_settings", "input": {key: value}}]}]}
    masked, _, _ = mask_body(session, body)
    assert masked["messages"][0]["content"][0]["input"][key] == value
