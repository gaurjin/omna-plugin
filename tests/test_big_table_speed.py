"""A big table must not take minutes: the text is searched once, not once per value. Fake data only."""

import time

from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline


def test_a_table_with_thousands_of_values_is_masked_quickly():
    rows = "\n".join(f"{i},visit{i}@nordlys.example,pump cleaned" for i in range(8000))
    started = time.monotonic()
    out, stats = Pipeline(MaskingSession()).mask_file(f"id,contact,note\n{rows}\n".encode(), "text/csv")
    assert time.monotonic() - started < 10      # under a second; 20 s and more when it searched per value
    assert stats.counts["EMAIL"] == 8000 and b"@nordlys" not in out
