"""Validate the sample ruleset JSON files under examples/.

The JSON checks are cheap; the behaviour tests below load a sample the way
the proxy does (as ``~/.omna/ruleset.json``) and mask a sentence with it, so
a file cannot claim something in its comment that the engine does not do.
Every value in them is invented.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from omna_plugin import ruleset as ruleset_file
from omna_plugin.engine import MaskingSession

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
VALID_CATEGORIES = {
    "PERSON",
    "EMAIL",
    "PHONE",
    "ADDRESS",
    "GOV_ID",
    "FINANCIAL",
    "HEALTH",
    "EMPLOYMENT",
    "DIGITAL",
    "BIRTH",
}


SAMPLE_RULESETS = (
    "ruleset-fintech-strict.json",
    "ruleset-solo-relaxed.json",
    "ruleset-legal.json",
    "ruleset-healthcare-strict.json",
    "ruleset-support.json",
)


def _load(name: str) -> dict:
    return json.loads((EXAMPLES_DIR / name).read_text(encoding="utf-8"))


def _session(tmp_path, monkeypatch, name: str) -> MaskingSession:
    """Load one sample the way the proxy does: as the person's ruleset.json."""
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    ruleset_file.write(_load(name))
    session = MaskingSession()
    session._cache.clear()
    return session


def test_sample_rulesets_are_valid_json_and_schema() -> None:
    for filename in SAMPLE_RULESETS:
        data = _load(filename)
        assert isinstance(data, dict)
        assert isinstance(data.get("_comment"), str) and data["_comment"].strip()
        assert isinstance(data.get("allowlist"), list)
        assert isinstance(data.get("custom_rules"), list)
        assert isinstance(data.get("mask_off"), list)

        for pattern in data["allowlist"]:
            assert isinstance(pattern, str) and pattern
            re.compile(pattern)

        for rule in data["custom_rules"]:
            assert isinstance(rule, dict)
            assert isinstance(rule.get("label"), str) and rule["label"]
            assert isinstance(rule.get("pattern"), str) and rule["pattern"]
            re.compile(rule["pattern"])

        for category in data["mask_off"]:
            assert category in VALID_CATEGORIES


def test_solo_relaxed_ruleset_tradeoffs() -> None:
    relaxed = _load("ruleset-solo-relaxed.json")
    strict = _load("ruleset-fintech-strict.json")

    assert strict["mask_off"] == []
    assert "FINANCIAL" not in relaxed["mask_off"]
    assert "GOV_ID" not in relaxed["mask_off"]
    assert len(relaxed["mask_off"]) > 0
    assert any(rule.get("label") == "API_KEY" for rule in relaxed["custom_rules"])


@pytest.mark.parametrize(
    ("ruleset", "keep_contact_details"),
    [
        ("ruleset-fintech-strict.json", False),
        ("ruleset-solo-relaxed.json", True),
    ],
)
def test_fintech_and_solo_mask_the_same_card_but_differ_on_contact_details(
    tmp_path, monkeypatch, ruleset, keep_contact_details
):
    text = "Email dev@example.org about order ORD-0042 on 127.0.0.1. Test card: 4111 1111 1111 1111."
    masked = _session(tmp_path, monkeypatch, ruleset).mask_text(text).masked

    assert ("dev@example.org" in masked) is keep_contact_details
    assert ("127.0.0.1" in masked) is keep_contact_details
    assert "4111" not in masked
    assert "ORD-0042" in masked


def test_fintech_masks_bank_details_but_keeps_the_order_reference(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, "ruleset-fintech-strict.json")
    # The same digits in a separate order message have no banking context.
    order = "Order 70000123456789."
    assert session.mask_text(order).masked == order

    text = "Order ORD-0042, account number 70000123456789, IFSC TEST0001234."
    masked = session.mask_text(text).masked
    assert "70000123456789" not in masked
    assert "TEST0001234" not in masked
    assert "[BANK_ACCOUNT_" in masked
    assert "[IFSC_" in masked
    assert "ORD-0042" in masked


# ----------------------------------------------- the legal sample (new issue)
# A legal team needs the matter number to stay readable and nothing else about
# the client. Invented values only.
LEGAL_TEXT = (
    "Client Alex Example (alex.example@example.org, +1 555 010 0199) at "
    "12 Example Street asked about matter MAT-2026-0142, client ref CL-2026-0187."
)


def test_legal_ruleset_keeps_the_matter_number_and_masks_the_client(tmp_path, monkeypatch):
    masked = _session(tmp_path, monkeypatch, "ruleset-legal.json").mask_text(LEGAL_TEXT).masked
    assert "MAT-2026-0142" in masked
    for value in ("alex.example@example.org", "+1 555 010 0199", "12 Example Street", "CL-2026-0187"):
        assert value not in masked, f"{value} must be masked in the legal sample"


def test_legal_ruleset_allowlist_entry_is_accepted_not_ignored(tmp_path, monkeypatch):
    _session(tmp_path, monkeypatch, "ruleset-legal.json")
    summary = ruleset_file.summary()
    assert summary["allowlist"] == 1
    assert summary["ignored_allowlist"] == []


def test_legal_ruleset_still_masks_a_card_next_to_a_matter_number(tmp_path, monkeypatch):
    masked = _session(tmp_path, monkeypatch, "ruleset-legal.json").mask_text(
        "Matter MAT-2026-0142, the retainer card is 4111 1111 1111 1111."
    ).masked
    assert "MAT-2026-0142" in masked
    assert "4111" not in masked


def test_legal_ruleset_works_in_any_capitalisation(tmp_path, monkeypatch):
    """A pasted note is not always typed in capitals; the rule and the allowlist both ignore case."""
    masked = _session(tmp_path, monkeypatch, "ruleset-legal.json").mask_text(
        "matter mat-2026-0142, client ref cl-2026-0187"
    ).masked
    assert "mat-2026-0142" in masked
    assert "cl-2026-0187" not in masked


def test_legal_ruleset_handles_empty_unicode_and_long_input(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, "ruleset-legal.json")
    assert session.mask_text("").masked == ""
    unicode_masked = session.mask_text("Matter MAT-2026-0142, client जॉन डो, alex@example.org.").masked
    assert "MAT-2026-0142" in unicode_masked
    assert "alex@example.org" not in unicode_masked
    long_masked = session.mask_text(("filler " * 20000) + "MAT-2026-0142 " + ("filler " * 20000) + "CL-2026-0187").masked
    assert "MAT-2026-0142" in long_masked
    assert "CL-2026-0187" not in long_masked


# ----------------------------------------------- the healthcare sample
# Patient details behind a label or field name must be masked with the rules
# alone (smart masking off). Invented values only.
@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("Patient Alex Example was seen today.", "Alex Example"),
        ("patient name: alex example", "alex example"),
        ('{"last_name": "Example"}', "Example"),
        ("D.O.B. 3-Mar-75", "3-Mar-75"),
        ('"birthDate": "1980-02-01"', "1980-02-01"),
        ("address: Flat 3, Example Nagar", "Example Nagar"),
        ("ZIP: 00000", "00000"),
        ("PO Box 000", "PO Box 000"),
        ("tel 020 7946 0000", "020 7946 0000"),
        ("MRN-000000", "000000"),
        ('"mrn": "000000"', "000000"),
        ("UHID: 000000", "000000"),
        ("Health plan beneficiary number: 1EG4-TE5-MK73", "1EG4-TE5-MK73"),
    ],
)
def test_healthcare_ruleset_masks_patient_details(tmp_path, monkeypatch, text, value):
    masked = _session(tmp_path, monkeypatch, "ruleset-healthcare-strict.json").mask_text(text).masked
    assert value not in masked, f"{value} must be masked in the healthcare sample"


def test_healthcare_ruleset_leaves_ordinary_text_alone(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, "ruleset-healthcare-strict.json")
    text = "name: my-service\nThe patient was stable. Mobile app 2026 release."
    assert session.mask_text(text).masked == text


def test_healthcare_ruleset_lets_nothing_through_on_purpose() -> None:
    data = _load("ruleset-healthcare-strict.json")
    assert data["allowlist"] == [] and data["mask_off"] == []
    assert all(rule.get("note") for rule in data["custom_rules"])
    assert "not medical or legal advice" in data["_comment"]


# ----------------------------------------------- the support sample
# A support team needs the ticket ID readable and everything else about the
# customer masked. Invented values only.
SUPPORT_TEXT = (
    "customer name: Alex Example\n"
    "Reach them at alex.example@example.org or +1 555 010 0199, 12 Example Street, about ticket TKT-000123."
)


def test_support_ruleset_keeps_the_ticket_id_and_masks_the_customer(tmp_path, monkeypatch):
    masked = _session(tmp_path, monkeypatch, "ruleset-support.json").mask_text(SUPPORT_TEXT).masked
    assert "TKT-000123" in masked
    for value in ("Alex Example", "alex.example@example.org", "+1 555 010 0199", "12 Example Street"):
        assert value not in masked, f"{value} must be masked in the support sample"


def test_support_ruleset_allowlist_entry_is_accepted_not_ignored(tmp_path, monkeypatch):
    _session(tmp_path, monkeypatch, "ruleset-support.json")
    summary = ruleset_file.summary()
    assert summary["allowlist"] == 1
    assert summary["ignored_allowlist"] == []


def test_support_ruleset_still_masks_a_card_next_to_a_ticket_id(tmp_path, monkeypatch):
    masked = _session(tmp_path, monkeypatch, "ruleset-support.json").mask_text(
        "Ticket TKT-000123, the customer's card is 4111 1111 1111 1111."
    ).masked
    assert "TKT-000123" in masked
    assert "4111" not in masked
