import json
"""Owner decision 16 (2026-12-07): `omna report` on one computer looks like
omna.dev/sample-report — same design and sections (AI tools used, catches by
kind, sent unread, one example record) with real numbers; nothing loads from
the internet."""
import re

import pytest

from omna_plugin import receipts, report


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_the_report_has_the_sample_reports_sections_with_real_numbers():
    receipts.append({"door": "system", "app": "Google Chrome", "host": "chatgpt.com", "route": "/backend-api/f/conversation",
                     "status": 200, "masked": {"EMAIL": 2}, "secrets": 0, "pii": 2,
                     "finds": [{"entity": "EMAIL", "layer": "L1", "risk": "direct_identifier", "action": "tokenized",
                                "n": 2, "fp": ["aaaaaaaaaaaaaaaa"]}], "files": 1})
    receipts.append({"door": "system", "app": "Google Chrome", "host": "chatgpt.com", "route": "/upload", "status": 200,
                     "masked": {}, "secrets": 0, "pii": 0, "note": "file-not-masked:pdf", "files_unread": 1})
    d = report.build(7)
    page = report.render_html(d)
    for section in ("AI tools on this Mac", "Private details, by kind", "Sent as-is", "One record, in plain words"):
        assert section in page, section
    assert "--teal:#0E9594" in page, "the sample report's colours"
    assert "ChatGPT in Chrome" in page
    p = d["plain"]
    assert p["uploads_protected"] == 1 and p["sent_as_is"] == 1 and p["fields_masked"] == 1
    assert re.search(r"Uploads protected</div><div class=k-big>1<", page)
    assert "aaaaaaaaaaaaaaaa" not in page and "&quot;hash&quot;" not in page   # issue 10: no raw record dump
    assert "<svg class=logo" in page                                           # the wordmark, drawn (issue 10a)
    assert not re.search(r"""(?:src|href)\s*=\s*["']?https?:""", page), "nothing loads from the internet"
    assert "fonts.googleapis" not in page
    csv_text = report.to_csv(d)
    assert csv_text.startswith("Omna Proof Report,This Mac") and "True" not in csv_text and ",yes" in csv_text
    x = json.loads(report.to_export_json(d))
    assert x["summary"]["fields_masked"] == p["fields_masked"] and "home" not in x
    assert "L1" not in json.dumps(x) and "fp" not in json.dumps(x)
