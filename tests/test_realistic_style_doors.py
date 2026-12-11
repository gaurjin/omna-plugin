"""Issue #22: realistic style is refused for coding tools.

Realistic masking style is refused for the API/coding-tool door, but
allowed for the browser/system door.
"""

from __future__ import annotations

import pytest

from omna_plugin import style


def test_realistic_style_refused_for_coding_tool_door():
    with pytest.raises(ValueError):
        style.validate_style_for_door("realistic", door="api")


def test_realistic_style_allowed_for_browser_door():
    assert style.validate_style_for_door("realistic", door="browser") == "realistic"
