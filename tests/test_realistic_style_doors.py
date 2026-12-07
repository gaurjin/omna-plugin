"""Issue #22: realistic style is refused for coding-tool/API door but allowed for system/browser door."""

from __future__ import annotations

from omna_plugin.style import REALISTIC, TOKENS, style_for_door


def test_realistic_style_refused_for_api_door():
    decision = style_for_door("api", REALISTIC)
    assert decision.style == TOKENS
    assert decision.refused is True
    assert "refused" in decision.reason


def test_realistic_style_allowed_for_system_door():
    decision = style_for_door("system", REALISTIC)
    assert decision.style == REALISTIC
    assert decision.refused is False
    assert decision.reason == ""
