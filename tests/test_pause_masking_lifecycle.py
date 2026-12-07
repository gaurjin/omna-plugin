"""Issue #25: pause disables masking and resumes when pause ends.

All example values are invented, never real emails or personal data.
"""

from __future__ import annotations

import json

import pytest

from omna_plugin import pause
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_pause_disables_masking_and_resumes_on_end(home):
    fake_email = "priya@example.com"
    pipeline = Pipeline(MaskingSession())

    assert pause.masking_off() is False
    masked_before, _ = pipeline.mask_json({"text": f"Contact {fake_email}"})
    assert fake_email not in json.dumps(masked_before)

    pause.begin("menubar")
    try:
        assert pause.masking_off() is True
        assert pause.status_line() is not None
    finally:
        pause.end("test")

    assert pause.masking_off() is False
    masked_after, _ = pipeline.mask_json({"text": f"Contact {fake_email}"})
    assert fake_email not in json.dumps(masked_after)
