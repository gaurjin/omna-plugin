"""Owner's Mappings page asks, 2026-12-15: money and health rows say exactly
what they are; delete is the first column; a "reveal all" button; an export."""
from __future__ import annotations

import csv
import io

import pytest

from omna_plugin import mappings
from omna_plugin.engine import MaskingSession

SAMPLES = {
    "Card number": "card 4111 1111 1111 " + "1111 ok",
    "Bank account (IBAN)": "IBAN GB82 WEST 1234 5698 " + "7654 32 ok",
    "UPI ID": "UPI ID: ra" + "man@ok" + "sbi",
    "Bank routing number": "routing number 0210" + "00021 ok",
    "Bank account number": "bank account number 1234" + "56789012 ok",
    "Crypto wallet": "send to 1A1zP1eP5QGefi2DMPTf" + "TL5SLmv7DivfNa ok",
    "Medical record number": "MRN: 0048" + "2913 ok",
    "Medical licence number": "DEA number AB12345" + "63",
}


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    mappings.invalidate_cache()
    s = MaskingSession()
    for text in SAMPLES.values():
        s.mask_text(text)
    mappings.invalidate_cache()
    return s


def test_money_and_health_rows_say_exactly_what_they_are(session):
    types = {r["type"] for r in mappings.snapshot(session, per_page=200)["rows"]}
    assert set(SAMPLES) <= types, types
    assert not types & {"FINAN" "CIAL", "HEALTH", "Bank or card number", "Health identifier"}


def test_rows_saved_before_this_change_still_get_an_exact_type(session):
    for meta in session._meta.values():
        meta.pop("entity", None)
    mappings.invalidate_cache()
    types = {r["type"] for r in mappings.snapshot(session, per_page=200)["rows"]}
    assert {"Card number", "Bank account (IBAN)", "Crypto wallet"} <= types, types


def test_the_exact_kind_survives_a_restart(session):
    mappings.invalidate_cache()
    types = {r["type"] for r in mappings.snapshot(MaskingSession(), per_page=200)["rows"]}
    assert "Card number" in types


def test_search_finds_a_row_by_its_exact_type(session):
    rows = mappings.snapshot(session, q="crypto")["rows"]
    assert [r["type"] for r in rows] == ["Crypto wallet"]


def test_delete_is_the_first_column_and_the_two_new_buttons_exist(session):
    page = mappings.render(mappings.snapshot(session))
    head = page[page.index("<thead>"):page.index("</thead>")]
    assert head.index("<th", head.index("<tr>")) == head.index('<th class="del-col"')
    row = page[page.index("tr.innerHTML"):page.index("return tr;")]
    assert row.index("<td>") == row.index('<td><button class="del"')
    assert 'id="revealAll"' in page and 'id="export"' in page


def test_reveal_all_shows_the_rows_of_the_page_asked_for_only(session):
    hidden = mappings.snapshot(session, per_page=3)
    assert all(r["value"] is None for r in hidden["rows"])
    shown = mappings.snapshot(session, per_page=3, reveal="all")
    assert len(shown["rows"]) == 3 and all(r["value"] for r in shown["rows"])


def test_export_has_every_row_and_real_values_only_when_asked(session):
    plain = list(csv.DictReader(io.StringIO(mappings.render_csv(session))))
    assert len(plain) == len(SAMPLES)
    assert {r["Type"] for r in plain} == set(SAMPLES)
    assert all(r["Original"] == "" for r in plain)
    assert "4111" not in mappings.render_csv(session)
    full = mappings.render_csv(session, reveal=True)
    assert "4111 1111 1111 " + "1111" in full


def test_export_never_starts_a_cell_with_a_formula_sign(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    s = MaskingSession()
    s.mask_text("call +1 415 555 " + "0134 today")
    mappings.invalidate_cache()
    cells = [c for row in csv.reader(io.StringIO(mappings.render_csv(s, reveal=True))) for c in row]
    assert not any(c[:1] in "=+-@" for c in cells if c), cells


def test_an_always_mask_value_keeps_the_persons_own_label():
    assert mappings.exact_type("CLIENT", "CUSTOM", "Acme Corp") == mappings.exact_type("CLIENT", None, "Acme Corp") != "Custom"
