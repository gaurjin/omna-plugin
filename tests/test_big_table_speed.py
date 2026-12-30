"""A big table must not take minutes: the text is searched once, not once per value. Fake data only."""

import json
import threading
import time

from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline


def test_a_table_with_thousands_of_values_is_masked_quickly():
    rows = "\n".join(f"{i},visit{i}@nordlys.example,pump cleaned" for i in range(8000))
    started = time.monotonic()
    out, stats = Pipeline(MaskingSession()).mask_file(f"id,contact,note\n{rows}\n".encode(), "text/csv")
    assert time.monotonic() - started < 10
    assert stats.counts["EMAIL"] == 8000 and b"@nordlys" not in out


def _emails(name: str, n: int) -> bytes:
    return json.dumps([{"id": i, "mail": f"{name}{i}@nordlys.example"} for i in range(n)]).encode()


def test_a_json_file_with_thousands_of_values_is_masked_quickly_and_saved():
    started = time.monotonic()
    out, stats = Pipeline(MaskingSession()).mask_file(_emails("visit", 6000), "application/json")
    assert time.monotonic() - started < 10
    assert stats.counts["EMAIL"] == 6000 and b"@nordlys" not in out
    again, _ = Pipeline(MaskingSession()).mask_file(_emails("visit", 6000), "application/json")
    assert again == out                         # another program reads the same list: everything was saved


def test_two_programs_masking_json_at_once_never_share_a_number():
    a, b = MaskingSession(), MaskingSession()   # two programs on one Mac: one list file
    out = {}
    run = lambda name, s: out.__setitem__(name, json.loads(Pipeline(s).mask_file(_emails(name, 3000), "application/json")[0]))
    threads = [threading.Thread(target=run, args=x) for x in (("lena", a), ("tomas", b))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    first, second = ({row["mail"] for row in out[n]} for n in ("lena", "tomas"))
    assert len(first) == len(second) == 3000 and first.isdisjoint(second)
    assert MaskingSession().registry_size == 6000
