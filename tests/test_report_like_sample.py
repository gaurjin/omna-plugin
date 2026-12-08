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
    for section in ("AI tools used", "Catches by kind", "Sent unread", "One example record"):
        assert section in page, section
    assert "--teal:#0E9594" in page, "the sample report's colours"
    assert "ChatGPT (web) in Google Chrome" in page
    assert d["uploads_protected"] == 1 and d["sent_as_is"] == 1
    assert re.search(r"Uploads protected</div><div class=k-big>1<", page)
    assert '&quot;hash&quot;' in page and "aaaaaaaaaaaaaaaa" in page        # the example record, fingerprint only
    assert not re.search(r"""(?:src|href)\s*=\s*["']?https?:""", page), "nothing loads from the internet"
    assert "fonts.googleapis" not in page
    assert report.to_csv(d).startswith("section,name,value")
