"""What the curl command and Omna for Chrome must agree on — read from
shared.json, the ONE home (issue 21, 2026-12-08). Omna for Chrome's build reads
the same file; omna-workspace CI fails when the two sides differ."""

from __future__ import annotations

import json
from pathlib import Path

DATA: dict = json.loads((Path(__file__).parent / "shared.json").read_text())

EXTENSION_SITES: dict[str, list[str]] = DATA["extension_sites"]
CHROME_RECORD_KINDS: tuple[str, ...] = tuple(DATA["chrome_record_kinds"])
COUNT_WORDS: tuple[str, ...] = tuple(DATA["count_words"])
NOT_READ_REASONS: tuple[str, ...] = tuple(DATA["not_read_reasons"])
DEFAULTS: dict = DATA["settings_defaults"]
