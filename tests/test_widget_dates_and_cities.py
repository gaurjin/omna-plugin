"""Owner 2026-12-12 (a screenshot of the Mac's calendar, clock and weather widgets sent
to Claude): smart masking hid 19 calendar days as phone numbers and the clock's
cities as addresses. The spans below are what the smart model really returned for
that text (recorded on this Mac); the filter is the real one."""
import pytest

from omna_plugin.engine import _drop_not_values

A = lambda *p: "".join(p)


def _spans(text, pieces, entity):
    out, start = [], 0
    for p in pieces:
        i = text.index(p, start)
        out.append({"start": i, "end": i + len(p), "entity": entity, "layer": "L3", "token": f"[{entity}_1]"})
        start = i + len(p)
    return out


def _kept(text, pieces, entity):
    raw = {"spans": _spans(text.encode().decode(), pieces, entity), "audit": []}
    return [text[s["start"]:s["end"]] for s in _drop_not_values(text, raw)["spans"]]


def test_calendar_days_are_not_phone_numbers():
    text = "December 2026\nSun Mon Tue\n14 15 16 17 18 19 20\n"
    assert _kept(text, ["14", "15", "16", "17", "18"], "PHONE") == []


def test_cities_and_temperatures_are_not_addresses():
    text = A("New York 4:32 PM\nLondon 9:32 PM\nTokyo 6:32 AM\nWeather: Cuper", "tino, Cali", "fornia 58°F\nMumbai 27°C")
    pieces = ["York", "London", "Tokyo", A("Cuper", "tino"), A("Cali", "fornia"), "58°F", "Mumbai"]
    assert _kept(text, pieces, "ADDRESS") == []


@pytest.mark.parametrize("text, pieces", [
    (A("She lives at ", "221B Baker", " Street, London"), ["221B", "Baker", "Street", "London"]),   # in pieces, as the model gives it
    (A("Ship to ", "1600 Amphi", "theatre Parkway"), [A("1600 Amphi", "theatre Parkway")]),
    (A("My flat is on Park", " Lane"), [A("Park", " Lane")]),
])
def test_a_real_address_is_still_hidden(text, pieces):
    assert _kept(text, pieces, "ADDRESS") == pieces


def test_a_real_phone_is_still_hidden():
    text = A("call ", "415 555 ", "0134")
    assert _kept(text, [A("415 555 ", "0134")], "PHONE") == [A("415 555 ", "0134")]


def test_a_screenshot_gets_the_same_filters_as_typed_text(tmp_path, monkeypatch):
    # The picture and PDF path (Pipeline._detect) took the model's guesses raw:
    # calendar days and cities in a screenshot were blacked out.
    monkeypatch.setenv("[SECRET_GENERIC_SECRET_242]", str(tmp_path))
    from omna_plugin import pipeline as pl
    from omna_plugin.engine import MaskingSession
    text = "December 2026\n14 15 16\nLondon 9:32 PM\ncall " + "415 555 " + "0134"
    found = _spans(text, ["14", "15", "16"], "PHONE") + _spans(text, ["London"], "ADDRESS") \
        + _spans(text, ["415 555 " + "0134"], "PHONE")
    monkeypatch.setattr(pl.smart_models, "detect", lambda *a, **k: found)
    kept = [text[s["start"]:s["end"]] for s in pl.Pipeline(MaskingSession())._detect(text)]
    assert kept == ["415 555 " + "0134"]
