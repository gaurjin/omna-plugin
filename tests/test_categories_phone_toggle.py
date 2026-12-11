"""Issue #15: omna categories off PHONE then on again.

Turning PHONE off lets a fake phone number through, and turning it back
on masks it again; secrets must stay masked throughout. All values
below are fake test values.
"""

from __future__ import annotations

import pytest

from omna_plugin import cli
from omna_plugin.engine import MaskingSession

FAKE_PHONE = "+1-555-019-2834"
FAKE_SECRET = "sk-test-phone-toggle-1234567890abcdef"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_categories_off_phone_then_on_again(home):
    cli.main(["categories", "off", "PHONE"])

    session_off = MaskingSession()
    res_off = session_off.mask_text(f"Call {FAKE_PHONE} with {FAKE_SECRET}")
    assert FAKE_PHONE in res_off.masked
    assert FAKE_SECRET not in res_off.masked

    cli.main(["categories", "on", "PHONE"])

    session_on = MaskingSession()
    res_on = session_on.mask_text(f"Call {FAKE_PHONE} with {FAKE_SECRET}")
    assert FAKE_PHONE not in res_on.masked
    assert FAKE_SECRET not in res_on.masked
