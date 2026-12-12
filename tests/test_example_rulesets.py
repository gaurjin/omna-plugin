"""Validate the sample ruleset JSON files under examples/."""

from __future__ import annotations

import json
import re
from pathlib import Path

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


def _load(name: str) -> dict:
    return json.loads((EXAMPLES_DIR / name).read_text(encoding="utf-8"))


def test_sample_rulesets_are_valid_json_and_schema() -> None:
    for filename in ("ruleset-fintech-strict.json", "ruleset-solo-relaxed.json"):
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
