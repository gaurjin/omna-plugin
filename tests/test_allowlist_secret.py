"""Issue #16: an allowlist pattern must never spare a secret.

A broad allowlist pattern (e.g. a wildcard or regex pattern) must never
spare a secret token, while an exact-value allow entry can spare that
single specific value. All secrets below are fake test values.
"""

from __future__ import annotations

import pytest

from omna_plugin import config
from omna_plugin.engine import MaskingSession

FAKE_SECRET = "sk-test-allowlist-99887766554433221100"
FAKE_OTHER_SECRET = "sk-test-allowlist-11223344556677889900"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_broad_allowlist_pattern_does_not_spare_secret(home):
    cfg = config.load_config()
    cfg.allowlist = ["sk-test-*"]
    config.save_config(cfg)

    session = MaskingSession()
    result = session.mask_text(f"token={FAKE_SECRET}")
    assert FAKE_SECRET not in result.masked


def test_exact_allowlist_entry_spares_only_that_value(home):
    cfg = config.load_config()
    cfg.allowlist = [FAKE_SECRET]
    config.save_config(cfg)

    session = MaskingSession()
    spared = session.mask_text(f"token={FAKE_SECRET}")
    masked = session.mask_text(f"token={FAKE_OTHER_SECRET}")
    assert FAKE_SECRET in spared.masked
    assert FAKE_OTHER_SECRET not in masked.masked
