from contextlib import contextmanager
from datetime import date, datetime
import json
import os
import time

import pytest

from omna_plugin import receipts, report
from omna_plugin.policy import Policy


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def test_report_aggregates_receipts():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "stream": True, "masked": {"EMAIL": 2, "AWS_KEY": 1}, "secrets": 1, "pii": 2, "ms": 900, "mask_ms": 12, "tokens": ["EMAIL_1", "EMAIL_2", "SECRET_AWS_KEY_1"], "session": "s1"})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "stream": True, "masked": {}, "secrets": 0, "pii": 0, "ms": 300, "mask_ms": 4, "tokens": ["EMAIL_1", "SECRET_AWS_KEY_1"], "session": "s1"})
    receipts.append({"route": "/v1/chat/completions", "upstream": "api.openai.com", "status": 400, "stream": False, "masked": {}, "secrets": 0, "pii": 0, "ms": 5, "note": "unparseable"})
    d = report.build(days=7)
    assert d["requests"] == 3 and d["requests_ok"] == 2 and d["requests_refused"] == 1
    assert d["secrets_caught"] == 1 and d["pii_caught"] == 2
    assert d["distinct_secrets"] == 1 and d["distinct_pii"] == 2 and d["avg_mask_ms"] == 8
    assert d["by_kind"] == {"EMAIL": 2, "AWS_KEY": 1}
    assert d["by_upstream"] == {"api.anthropic.com": 2, "api.openai.com": 1}
    assert d["sessions"] == 1 and d["requests_with_catch"] == 1
    assert d["chain"]["intact"] is True and d["chain"]["receipts"] == 3
    text = report.render_text(d)
    assert "1 secret and 2 personal details" in text and "3 records on this" in text and "none changed" in text
    page = report.render_html(d)
    assert "<html" in page and "AWS key" in page and "@" not in page   # plain kind words (issue 10)


def test_report_on_empty_receipts():
    d = report.build(days=7)
    assert d["requests"] == 0 and d["by_kind"] == {}
    assert "There were no messages in this time." in report.render_text(d)


def test_report_by_app_counts():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system", "app": "Google Chrome", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system", "app": "Google Chrome", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "deep", "app": "Claude", "masked": {}, "secrets": 0, "pii": 0})
    d = report.build(days=7)
    assert d["by_app"] == {"Google Chrome": 2, "Claude": 1}


def test_report_by_door_backward_compat():
    # New-format receipts: explicit door.
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system", "app": "Google Chrome", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "deep", "app": "Claude", "masked": {}, "secrets": 0, "pii": 0})
    # Old-format receipt: no "door" key and no "app" key at all (pre-Stage-2).
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {}, "secrets": 0, "pii": 0})
    d = report.build(days=7)
    assert d["requests"] == 3
    assert d["by_door"]["api"] == 1
    assert d["by_door"]["system"] == 1
    assert d["by_door"]["deep"] == 1
    assert "None" not in d["by_app"]
    assert "none" not in {k.lower() for k in d["by_app"]}
    assert len(d["by_app"]) == 2  # the door-less/app-less receipt contributes no key


def test_report_bypassed_count():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system", "app": "Slack", "note": "bypassed-by-policy", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system", "app": "Slack", "note": "bypassed-by-policy", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system", "app": "Google Chrome", "masked": {}, "secrets": 0, "pii": 0})
    d = report.build(days=7)
    assert d["bypassed"] == 2


def test_report_refused_is_distinct_from_requests_refused():
    # Existing meaning: requests_refused counts "unparseable"/"mask-failed" notes.
    receipts.append({"route": "/v1/messages", "upstream": "api.openai.com", "status": 400, "masked": {}, "secrets": 0, "pii": 0, "note": "unparseable"})
    # New meaning: refused counts "tls-refused" notes, broken down by (app, host).
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "host": "api.anthropic.com", "status": 0, "door": "deep", "app": "Claude Desktop", "masked": {}, "secrets": 0, "pii": 0, "note": "tls-refused"})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "host": "api.anthropic.com", "status": 0, "door": "deep", "app": "Claude Desktop", "masked": {}, "secrets": 0, "pii": 0, "note": "tls-refused"})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "host": "api.anthropic.com", "status": 0, "door": "deep", "app": "Claude Desktop", "masked": {}, "secrets": 0, "pii": 0, "note": "tls-refused"})
    d = report.build(days=7)
    assert d["requests_refused"] == 1
    assert d["refused"]["count"] == 3
    assert d["refused"]["by_app_host"] == [{"app": "Claude Desktop", "host": "api.anthropic.com", "count": 3}]


def test_render_text_shows_apps_door_and_refused():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system", "app": "Google Chrome", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "deep", "app": "Claude", "note": "bypassed-by-policy", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "host": "api.anthropic.com", "status": 0, "door": "deep", "app": "Claude Desktop", "masked": {}, "secrets": 0, "pii": 0, "note": "tls-refused"})
    d = report.build(days=7)
    text = report.render_text(d)
    assert "Where your messages went" in text
    assert "These apps skipped Omna, because you said so: Claude\n" in text   # named, not just a global count
    assert "closed the connection themselves" in text and "Claude Desktop: 1 time" in text
    assert "door" not in text                                                  # our own word, never on a screen


def test_render_html_shows_apps_and_door_and_stays_safe():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system", "app": "Google Chrome", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "host": "api.anthropic.com", "status": 0, "door": "deep", "app": "Claude Desktop", "masked": {}, "secrets": 0, "pii": 0, "note": "tls-refused"})
    d = report.build(days=7)
    page = report.render_html(d)
    assert "Chrome → Anthropic" in page
    assert "Claude Desktop 1" in page                       # a closed connection: named in Good to know
    assert "door" not in page.lower() and "(system)" not in page   # issue 10: no inside words
    assert "@" not in page


def test_render_html_escapes_a_hostile_app_or_host_name():
    # A malicious/renamed app or host string must never break out of its <td>.
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "system",
                     "app": "<script>evil</script>", "masked": {}, "secrets": 0, "pii": 0})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "host": "<img src=x onerror=evil()>",
                     "status": 200, "door": "deep", "app": "Claude Desktop", "masked": {}, "secrets": 0, "pii": 0})
    d = report.build(days=7)
    page = report.render_html(d)
    assert "<script>evil</script>" not in page
    assert "&lt;script&gt;evil&lt;/script&gt;" in page
    assert "<img src=x onerror=evil()>" not in page
    # Owner item 39 (2026-12-09): a raw web address is never shown as a tool name at all.
    assert "onerror" not in page


# ------------------------------------------------- company rollup (share/merge)
def _share(org="Acme Inc", dept="engineering", device="dev1", generated="2026-09-20 10:00", **over):
    base = {
        "format": "omna-share-1", "org": org, "dept": dept, "device_id": device,
        "generated": generated, "period_days": 7, "since": "2026-09-13",
        "requests": 10, "requests_ok": 9, "requests_refused": 1, "requests_failed": 0,
        "requests_with_catch": 4, "sessions": 2,
        "secrets_caught": 3, "pii_caught": 5, "distinct_secrets": 2, "distinct_pii": 4,
        "bypassed": 0, "by_kind": {"EMAIL": 5}, "by_day": {"2026-09-19": 10},
        "by_door": {"api": 10},
    }
    base.update(over)
    return base


def test_share_carries_counts_and_the_org_tags():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {"EMAIL": 2}, "secrets": 0, "pii": 2, "ms": 10, "mask_ms": 2, "tokens": ["EMAIL_1", "EMAIL_2"]})
    pol = Policy.load()
    pol.enroll(org="Acme Inc", dept="engineering")
    pol.save()
    s = report.share(report.build(days=7))
    assert s["format"] == "omna-share-1"
    assert s["org"] == "Acme Inc" and s["dept"] == "engineering" and s["device_id"]
    assert s["requests"] == 1 and s["pii_caught"] == 2 and s["by_kind"] == {"EMAIL": 2}


def test_share_drops_every_field_that_could_identify_the_person():
    # The whole point of the export is that it can be handed to an admin. A new
    # key added to build() later must NOT ride along by default — share() is an
    # allowlist, and this test is what keeps it one.
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {"EMAIL": 1}, "secrets": 0, "pii": 1, "ms": 10, "mask_ms": 2, "app": "Cursor", "tokens": ["EMAIL_1"]})
    d = report.build(days=7)
    d["secret_new_field"] = "/Users/someone/private"     # pretend a future key
    s = report.share(d)
    assert "home" not in s, "the home path carries the username"
    assert "by_app" not in s, "which apps someone runs is not the company's business"
    assert "by_upstream" not in s
    assert "secret_new_field" not in s, "share() must be an allowlist, not a blocklist"
    blob = report.to_json(s)
    assert "/Users/" not in blob and "Cursor" not in blob


def test_merge_totals_company_and_departments():
    m = report.merge([
        _share(dept="engineering", device="d1"),
        _share(dept="engineering", device="d2"),
        _share(dept="sales", device="d3", requests=4, secrets_caught=1, pii_caught=2),
    ])
    assert m["devices"] == 3
    assert m["company"]["requests"] == 24 and m["company"]["secrets_caught"] == 7
    assert m["departments"]["engineering"]["devices"] == 2
    assert m["departments"]["engineering"]["requests"] == 20
    assert m["departments"]["sales"]["requests"] == 4
    text = report.render_merge_text(m)
    assert "engineering" in text and "sales" in text and "Acme Inc" in text


def test_merge_counts_the_same_device_once_keeping_the_newer_file():
    # An admin collecting the same machine's export twice must not double the
    # company's numbers — a plausible-looking wrong total nobody would catch.
    m = report.merge([
        _share(device="d1", generated="2026-09-19 10:00", requests=10),
        _share(device="d1", generated="2026-09-20 10:00", requests=99),
        _share(device="d2", requests=1),
    ])
    assert m["devices"] == 2 and m["duplicates_dropped"] == 1
    assert m["company"]["requests"] == 100, "newer file wins, older is dropped entirely"


def test_share_exports_precise_utc_generated_at_alongside_human_label(monkeypatch):
    with _local_tz("IST-5:30"):
        _freeze_now(monkeypatch, datetime(2026, 12, 18, 15, 40, 12, 345678).astimezone())
        s = report.share(report.build(days=7))
    assert s["generated"] == "2026-12-18 15:40 IST"
    assert s["generated_at"] == "2026-12-18T10:10:12.345678Z"


def test_merge_selects_latest_same_minute_export_regardless_of_order():
    earlier = _share(device="d1", generated="2026-12-18 10:10 UTC", generated_at="2026-12-18T10:10:05.100000Z", requests=1)
    later = _share(device="d1", generated="2026-12-18 10:10 UTC", generated_at="2026-12-18T10:10:42.654321Z", requests=2)

    forward = report.merge([earlier, later])
    reverse = report.merge([later, earlier])
    assert forward["devices"] == reverse["devices"] == 1
    assert forward["duplicates_dropped"] == reverse["duplicates_dropped"] == 1
    assert forward["company"]["requests"] == reverse["company"]["requests"] == 2


def test_merge_mixed_exports_across_daylight_saving_fall_back():
    earlier = _share(device="d1", generated="2026-11-01 01:55 EDT", requests=1)
    later = _share(device="d1", generated="2026-11-01 01:05 EST",
                   generated_at="2026-11-01T06:05:20Z", requests=2)
    for exports in ([earlier, later], [later, earlier]):
        assert report.merge(exports)["company"]["requests"] == 2


@pytest.mark.parametrize(("daylight", "standard", "precise"), [
    ("AEDT", "AEST", "2026-04-04T16:05:20Z"),
    ("NZDT", "NZST", "2026-04-04T14:05:20Z"),
])
def test_merge_mixed_exports_across_oceania_fall_back(daylight, standard, precise):
    earlier = _share(device="d1", generated=f"2026-04-05 02:55 {daylight}", requests=1)
    later = _share(device="d1", generated=f"2026-04-05 02:05 {standard}",
                   generated_at=precise, requests=2)
    for exports in ([earlier, later], [later, earlier]):
        assert report.merge(exports)["company"]["requests"] == 2


def test_merge_legacy_export_can_be_newer_across_daylight_saving_fall_back():
    earlier = _share(device="d1", generated="2026-11-01 01:55 EDT",
                     generated_at="2026-11-01T05:55:30Z", requests=1)
    later = _share(device="d1", generated="2026-11-01 01:30 EST", requests=2)
    for exports in ([earlier, later], [later, earlier]):
        assert report.merge(exports)["company"]["requests"] == 2


def test_merge_compares_legacy_timestamps_across_timezones():
    ist_earlier = _share(device="d1", generated="2026-12-10 15:00 IST", requests=3)   # 09:30 UTC
    utc_later = _share(device="d1", generated="2026-12-10 10:00 UTC", requests=6)     # 10:00 UTC

    assert report.merge([ist_earlier, utc_later])["company"]["requests"] == 6
    assert report.merge([utc_later, ist_earlier])["company"]["requests"] == 6


def test_merge_still_reads_older_exports_from_every_time_zone():
    """Exports made by Omna 1.20 and earlier carry the Mac's own time zone name (Sydney: AEDT)."""
    for zone in ("AEDT", "NZDT", "HKT", "SAST", "PKT", "AKST", "HST", "EET"):
        earlier = _share(device="d1", generated=f"2026-12-10 15:00 {zone}", requests=3)
        later = _share(device="d1", generated=f"2026-12-10 16:00 {zone}", requests=6)
        assert report.merge([later, earlier])["company"]["requests"] == 6, zone


def test_merge_an_export_made_after_the_update_beats_the_one_made_before_it():
    """The older export only names the Mac's zone (AEDT, or CST in China), the newer one has the exact instant."""
    for zone, exact in (("AEDT", "05:00"), ("CST", "08:00"), ("EST", "21:00")):
        before = _share(device="d1", generated=f"2026-12-10 15:00 {zone}", requests=3)
        after = _share(device="d1", generated=f"2026-12-10 16:00 {zone}", generated_at=f"2026-12-10T{exact}:00.000000Z", requests=6)
        for files in ([before, after], [after, before]):
            assert report.merge(files)["company"]["requests"] == 6, zone
        same_minute = _share(device="d1", generated=f"2026-12-10 16:00 {zone}", requests=5)
        assert report.merge([same_minute, after])["company"]["requests"] == 6, zone


def test_merge_deduplicates_identical_legacy_exports_and_rejects_ambiguous_ones():
    copy_a = _share(device="d1", generated="2026-12-18 10:10 UTC", requests=5)
    copy_b = _share(device="d1", generated="2026-12-18 10:10 UTC", requests=5)
    deduped = report.merge([copy_a, copy_b])
    assert deduped["devices"] == 1 and deduped["duplicates_dropped"] == 1 and deduped["company"]["requests"] == 5

    other = _share(device="d1", generated="2026-12-18 10:10 UTC", requests=9)
    with pytest.raises(ValueError, match="ambiguous exports"):
        report.merge([copy_a, other])
    with pytest.raises(ValueError, match="ambiguous exports"):
        report.merge([other, copy_a])

    # When a genuinely newer export supersedes an ambiguous pair, it wins cleanly.
    newer = _share(device="d1", generated="2026-12-18 10:11 UTC", requests=12)
    assert report.merge([copy_a, other, newer])["company"]["requests"] == 12


@pytest.mark.parametrize("bad", [
    {"generated_at": "not-a-timestamp"},
    {"generated_at": "2026-12-18T10:10:12"},
    {"generated": "not-a-timestamp"},
])
def test_merge_rejects_malformed_or_naive_timestamps(bad):
    with pytest.raises(ValueError, match="timestamp"):
        report.merge([_share(**bad)])


def test_merge_keeps_unenrolled_machines_but_cannot_dedupe_them():
    m = report.merge([_share(device="", org="", dept=""), _share(device="", org="", dept="")])
    assert m["devices"] == 2
    assert m["departments"]["(no department)"]["devices"] == 2


def test_merge_refuses_a_plain_json_report_with_a_clear_message():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {}, "ms": 1})
    with pytest.raises(ValueError, match="not Omna share exports"):
        report.merge([report.build(days=7)])


def test_percentiles_expose_the_tail_an_average_hides():
    # 18 fast requests and 2 slow ones. Nearest-rank p95 over 20 samples is the
    # 19th value, so the slow tail has to be at least 5% of the data to show up
    # there at all — which is exactly the point: one freak request is noise, a
    # consistent slow 10% is a real experience the mean still reads past.
    for _ in range(18):
        receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {}, "ms": 100, "mask_ms": 2})
    for _ in range(2):
        receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {}, "ms": 5000, "mask_ms": 2})
    d = report.build(days=7)
    assert d["avg_ms"] == 590          # the mean still looks survivable
    assert d["p50_ms"] == 100          # the typical request really is fast
    assert d["p95_ms"] == 5000, "p95 must surface the slow tail the average buried"


def test_percentiles_on_no_data_are_zero_not_a_crash():
    d = report.build(days=7)
    assert d["p50_ms"] == 0 and d["p95_ms"] == 0 and d["p95_mask_ms"] == 0


def test_report_surfaces_checksum_proven_catches_and_the_layer_that_found_them():
    # We deliberately do NOT publish an average confidence score. L1/L2
    # confidences are fixed per-rule weights; averaging them with L3's real
    # model probabilities yields a number that looks meaningful and isn't.
    # "A checksum proved it" is the honest statistic, so it must survive into
    # the report — this test is what stops it being quietly dropped again.
    receipts.append({"route": "/api/chat", "upstream": "claude.ai", "status": 200,
                     "masked": {"CREDIT_CARD": 1, "IBAN": 1, "EMAIL": 1}, "secrets": 0, "pii": 3,
                     "validated": 2, "by_layer": {"L1": 3}, "ms": 100, "mask_ms": 3})
    receipts.append({"route": "/api/chat", "upstream": "claude.ai", "status": 200,
                     "masked": {"AWS_KEY": 1}, "secrets": 1, "pii": 0,
                     "validated": 0, "by_layer": {"L2": 1}, "ms": 100, "mask_ms": 2})
    d = report.build(days=7)
    assert d["validated"] == 2, "checksum-proven count must survive into the report"
    assert d["by_layer"] == {"L1": 3, "L2": 1}


def test_report_tolerates_old_receipts_written_before_these_fields_existed():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200,
                     "masked": {"EMAIL": 1}, "secrets": 0, "pii": 1, "ms": 10, "mask_ms": 1})
    d = report.build(days=7)
    assert d["validated"] == 0 and d["by_layer"] == {}


def test_report_explains_speed_doors_and_provider_errors():
    """Muse QA 2026-11-17: two unexplained speed numbers (151 ms vs 11 ms),
    "door" jargon, and provider errors counted with no reason."""
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "api", "masked": {}, "secrets": 0, "pii": 0, "ms": 900, "mask_ms": 12})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 401, "door": "system", "masked": {}, "secrets": 0, "pii": 0, "ms": 11, "mask_ms": 3})
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 429, "door": "system", "masked": {}, "secrets": 0, "pii": 0, "ms": 11, "mask_ms": 3})
    d = report.build(days=7)
    text = report.render_text(d)
    assert "round trip" not in text
    assert "Masking took" in text and "The AI then took" in text
    assert "provider" not in text
    assert "sign-in refused by the AI service: 1" in text and "AI service rate limit: 1" in text
    html_out = report.render_html(d)
    assert "round trip" not in html_out and "sign-in refused by the AI service" in html_out
    assert "provider" not in html_out


def test_report_says_medical_facts_stay_visible_when_health_data_was_caught():
    """Hera pilot (owner 2026-11-17): Omna hides who the patient is, never the
    medical facts — the report says so plainly when health data was masked."""
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "api", "masked": {"HEALTH": 2}, "secrets": 0, "pii": 2})
    d = report.build(days=7)
    line = "Health data: Omna hid who the patient is. Illnesses, medicines, lab results and visit dates were left visible on purpose."
    assert line in " ".join(report.render_text(d).split())
    assert "Health data: Omna hid who the patient is." in report.render_html(d)


def test_no_health_line_without_health_data():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "api", "masked": {"EMAIL": 1}, "secrets": 0, "pii": 1})
    assert "Health data" not in report.render_text(report.build(days=7))


def test_the_terminal_report_uses_the_agreed_counts_and_the_real_period():
    """Reviewer F17/F16 (2026-12-12): "weekly report" for one day, "last 1 days", no agreed counts."""
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {"EMAIL": 1}, "secrets": 0, "pii": 1, "ms": 5})
    one = report.render_text(report.build(days=1))
    assert "weekly" not in one and "last 1 days" not in one and "Today" in one
    assert "Fields masked" in one and "Uploads protected" in one and "Sent as-is" in one
    assert "Last 7 days" in report.render_text(report.build(days=7))
    assert "Last 3 days" in report.render_text(report.build(days=3))


# ------------------------------------------------- issue #206: whole calendar-day report windows


@contextmanager
def _local_tz(spec: str):
    prev = os.environ.get("TZ")
    os.environ["TZ"] = spec
    time.tzset()
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = prev
        time.tzset()


def _freeze_now(monkeypatch, fixed_now: datetime) -> None:
    real_dt = datetime

    class FrozenDatetime(real_dt):
        @classmethod
        def now(cls, tz=None):
            return fixed_now if tz is None else fixed_now.astimezone(tz)

    monkeypatch.setattr(report, "datetime", FrozenDatetime)


def _rec_at(ts: str, fp: str = "0123456789abcdef") -> None:
    finds = [{"entity": "EMAIL", "layer": "L1", "risk": "direct_identifier", "action": "tokenized", "n": 1, "fp": [fp]}]
    receipts.append({
        "door": "api",
        "host": "api.example.com",
        "upstream": "api.example.com",
        "route": "/v1/messages",
        "status": 200,
        "ts": ts,
        "finds": finds,
        **receipts.totals_of(finds),
        "ms": 10,
        "mask_ms": 2,
    })


def test_seven_day_report_includes_morning_receipt_on_first_named_date(monkeypatch):
    with _local_tz("IST-5:30"):
        _freeze_now(monkeypatch, datetime(2026, 12, 17, 17, 56).astimezone())
        for ts in (
            "2026-12-10T09:00:00+0530",
            "2026-12-11T09:00:00+0530",
            "2026-12-14T09:00:00+0530",
            "2026-12-17T09:00:00+0530",
        ):
            _rec_at(ts)
        d = report.build(7)
    assert d["since"] == "2026-12-11"
    assert report.period_range(d).startswith("from 2026-12-11 to 2026-12-17 17:56")
    assert d["plain"]["messages_checked"] == 3
    assert "2026-12-10" not in d["by_day"]


@pytest.mark.parametrize("days", [1, 7, 30])
def test_report_matches_omna_log_since_for_same_window(monkeypatch, days):
    with _local_tz("IST-5:30"):
        _freeze_now(monkeypatch, datetime(2026, 12, 17, 17, 56).astimezone())
        for ts in (
            "2026-11-17T12:00:00+0530",
            "2026-11-18T08:00:00+0530",
            "2026-11-30T15:00:00+0530",
            "2026-12-10T10:00:00+0530",
            "2026-12-11T09:00:00+0530",
            "2026-12-16T23:30:00+0530",
            "2026-12-17T08:15:00+0530",
        ):
            _rec_at(ts)
        d = report.build(days)
    assert d["plain"]["messages_checked"] == len(receipts.tail(0, since=date.fromisoformat(d["since"])))


def test_midnight_exact_boundary_inclusive_and_prior_second_excluded(monkeypatch):
    with _local_tz("IST-5:30"):
        _freeze_now(monkeypatch, datetime(2026, 12, 17, 17, 56).astimezone())
        _rec_at("2026-12-10T23:59:59+0530")
        _rec_at("2026-12-11T00:00:00+0530")
        d = report.build(7)
    assert d["plain"]["messages_checked"] == 1
    assert d["by_day"] == {"2026-12-11": 1}


def test_window_calendar_date_counts_for_1_7_30_and_zero(monkeypatch):
    with _local_tz("IST-5:30"):
        _freeze_now(monkeypatch, datetime(2026, 12, 17, 17, 56).astimezone())
        assert report.build(1)["since"] == "2026-12-17"
        assert report.build(7)["since"] == "2026-12-11"
        assert report.build(30)["since"] == "2026-11-18"
        assert report.build(0)["since"] == "2026-12-17"


def test_by_day_histogram_spans_seven_whole_dates_without_partial_first_bar(monkeypatch):
    with _local_tz("IST-5:30"):
        _freeze_now(monkeypatch, datetime(2026, 12, 17, 17, 56).astimezone())
        for ts in (
            "2026-12-10T22:00:00+0530",
            "2026-12-11T00:30:00+0530",
            "2026-12-11T09:00:00+0530",
            "2026-12-17T10:00:00+0530",
        ):
            _rec_at(ts)
        d = report.build(7)
    assert d["by_day"]["2026-12-11"] == 2
    assert "2026-12-10" not in d["by_day"]
    assert d["by_day"] == {"2026-12-11": 2, "2026-12-17": 1}


def test_dst_spring_forward_does_not_leak_previous_day_receipt(monkeypatch):
    with _local_tz("EST5EDT,M3.2.0,M11.1.0"):
        _rec_at("2026-03-03T23:30:00-0500")
        _rec_at("2026-03-07T23:30:00-0500")
        _freeze_now(monkeypatch, datetime(2026, 3, 10, 17, 56).astimezone())
        d7 = report.build(7)
        assert d7["since"] == "2026-03-04"
        assert "2026-03-03" not in d7["by_day"]
        assert d7["by_day"] == {"2026-03-07": 1}

        _freeze_now(monkeypatch, datetime(2026, 3, 8, 17, 56).astimezone())
        d1 = report.build(1)
        assert d1["since"] == "2026-03-08"
        assert d1["plain"]["messages_checked"] == 0


def test_dst_fall_back_includes_first_hour_of_start_date(monkeypatch):
    with _local_tz("EST5EDT,M3.2.0,M11.1.0"):
        _rec_at("2026-10-28T00:30:00-0400")
        _rec_at("2026-11-01T00:30:00-0400")
        _freeze_now(monkeypatch, datetime(2026, 11, 3, 17, 56).astimezone())
        d7 = report.build(7)
        assert d7["since"] == "2026-10-28"
        assert d7["by_day"] == {"2026-10-28": 1, "2026-11-01": 1}
        assert d7["plain"]["messages_checked"] == 2

        _freeze_now(monkeypatch, datetime(2026, 11, 1, 17, 56).astimezone())
        d1 = report.build(1)
        assert d1["since"] == "2026-11-01"
        assert d1["plain"]["messages_checked"] == 1


def test_non_integer_timezone_offset_and_utc_receipt_boundary(monkeypatch):
    with _local_tz("IST-5:30"):
        _freeze_now(monkeypatch, datetime(2026, 12, 17, 17, 56).astimezone())
        _rec_at("2026-12-10T18:29:59+0000")
        _rec_at("2026-12-10T18:30:00+0000")
        d = report.build(7)
    assert d["since"] == "2026-12-11"
    assert d["plain"]["messages_checked"] == 1


def test_renderers_and_exports_reflect_midnight_window(monkeypatch):
    with _local_tz("IST-5:30"):
        _freeze_now(monkeypatch, datetime(2026, 12, 17, 17, 56).astimezone())
        _rec_at("2026-12-10T23:00:00+0530")
        _rec_at("2026-12-11T09:00:00+0530")
        _rec_at("2026-12-17T10:00:00+0530")
        d = report.build(7)

    text = report.render_text(d)
    html_out = report.render_html(d)
    raw_json = json.loads(report.to_json(d))
    exp_json = json.loads(report.to_export_json(d))
    csv_out = report.to_csv(d)
    shared_out = report.share(d)
    expected_range = report.period_range(d)

    assert "Last 7 days (since 2026-12-11)" in text
    assert expected_range in html_out
    assert raw_json["since"] == "2026-12-11" and raw_json["plain"]["messages_checked"] == 2
    assert exp_json["period"]["from"] == "2026-12-11"
    assert exp_json["period"]["shown_as"] == expected_range
    assert exp_json["summary"]["messages_checked"] == 2
    assert expected_range in csv_out and "AI messages checked,2" in csv_out
    assert shared_out["since"] == "2026-12-11" and shared_out["requests"] == 2


# ------------------------------------------------ one layout for one person and a team (open item 84)
def test_the_words_file_the_team_report_uses_matches_this_report():
    """omna-website's team report reads these words from a copy of this file."""
    from pathlib import Path
    doc = json.loads((Path(report.__file__).parent / "assets" / "report-words.json").read_text())
    assert doc["kinds"] == report.KIND_WORDS
    assert doc["upper"] == sorted(report._UPPER)
    assert doc["secret_hints"] == list(report.SECRET_KINDS_HINT)


def test_the_layout_the_words_and_the_laws_are_the_files_the_team_report_uses():
    """The same three codes are in omna-website src/lib/company/report-layout.test.ts. A change
    to one of these files goes into both repos, then the code is updated in both tests."""
    import hashlib
    from pathlib import Path
    assets = Path(report.__file__).parent / "assets"
    assert hashlib.sha256((assets / "report.html").read_bytes()).hexdigest() == "b3edcc24b1a40d54e50dce8f3bd98e780e10b8572fe79c6d61a190fd10ebe7f2"
    assert hashlib.sha256((assets / "report-words.json").read_bytes()).hexdigest() == "7cb065067183f76df8002be608a8b9428e3cce9d00d8bfb0286efaaf68ea3667"
    assert hashlib.sha256((assets / "report-laws.json").read_bytes()).hexdigest() == "246978755781e7cd718c6bc7c716f30b3e181d5654261ab8eea48a3decd09d51"


def test_fill_follows_the_few_rules_the_layout_needs():
    tpl = "{{a}}|{{{raw}}}|{{#rows}}<{{x}}{{a}}>{{/rows}}{{^rows}}none{{/rows}}|{{#on}}yes{{/on}}{{^on}}no{{/on}}|{{missing}}"
    assert report.fill(tpl, {"a": "<&\"'>", "raw": "<b>", "rows": [{"x": 1}, {"x": 2, "a": "in"}], "on": True}) == \
        "&lt;&amp;&quot;&#x27;&gt;|<b>|<1&lt;&amp;&quot;&#x27;&gt;><2in>|yes|"
    assert report.fill(tpl, {"a": 0, "raw": "", "rows": [], "on": False}) == "0||none|no|"


# ------------------------------------------------ open item 90: the report names the AI app
def test_the_sites_the_owner_saw_as_an_ai_service_are_named():
    """Tested 2026-12-29 on the installed 1.24: Lovable (through the Mac-wide
    door) and Grok on x.com (the Omna Chrome extension) were both "an AI service"."""
    receipts.append({"door": "system", "app": "Google Chrome", "host": "api.lovable.dev", "upstream": "api.lovable.dev",
                     "route": "/projects/abc/chat", "status": 200, "masked": {"EMAIL": 1}})
    receipts.append({"door": "chrome", "product": "chrome", "kind": "sent", "host": "x.com", "upstream": "x.com", "status": 200})
    receipts.append({"door": "system", "app": "Google Chrome", "host": "llm.made-up.example", "route": "/chat", "status": 200,
                     "masked": {"EMAIL": 1}})
    d = report.build(days=7)
    tools = {t["tool"] for t in d["plain"]["tools"]}
    assert tools == {"Lovable in Chrome", "Grok on X in Chrome", "an AI service in Chrome"}
    page = report.render_html(d)
    assert "Lovable in Chrome" in page and "Grok on X in Chrome" in page


def test_every_listed_ai_site_has_a_name_and_an_unknown_one_keeps_the_plain_words():
    from omna_plugin import sites
    for host in sites.all_hosts():
        assert report._site_words(host) != "an AI service", host
        assert report._site_words("app." + host) != "an AI service", host
    assert report._site_words("x.com") == "Grok on X"
    assert report._site_words("llm.made-up.example") == "an AI service"
    assert report._site_words("unknown") == "an AI service"
    assert report._site_words("") == "an AI service"
    assert report._site_words("notlovable.dev") == "an AI service"       # a name is never given by a look-alike address


# ------------------------------------------------ open item 86: the laws page
def _boxes(page):
    import re
    return dict(re.findall(r"<div class=k-label>([^<]+)</div><div class=\"?k-big[^>]*>([^<]+)<", page))


def test_the_laws_page_has_one_switch(monkeypatch):
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "api", "masked": {"EMAIL": 2}, "pii": 2})
    assert report.LAWS_ON is True                   # on since the owner's yes of 2026-12-30
    monkeypatch.setattr(report, "LAWS_ON", False)
    assert "Laws and standards" not in report.render_html(report.build(days=7))
    monkeypatch.setattr(report, "LAWS_ON", True)
    assert "Laws and standards" in report.render_html(report.build(days=7))


def test_every_line_of_the_laws_page_points_to_a_number_in_the_same_report(monkeypatch):
    import re
    monkeypatch.setattr(report, "LAWS_ON", True)
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "api", "masked": {"EMAIL": 2}, "pii": 2})
    receipts.append({"route": "/backend-api/files/process_upload_stream", "host": "chatgpt.com", "status": 200, "door": "system",
                     "app": "Google Chrome", "note": "file-not-masked:pdf", "files_unread": 1})
    page = report.render_html(report.build(days=7))
    boxes = _boxes(page)
    assert boxes["Fields masked"] == "2" and boxes["Sent as-is"] == "1"
    laws = page.split("Laws and standards")[1]
    rows = re.findall(r"<tr><td class=toolname>(.*?)</td></tr>", laws)
    assert len(rows) == 10
    assert rows[0].startswith("SEC Regulation S-P")                      # first, as the owner asked
    for row in rows:
        cited = re.findall(r"([A-Z][A-Za-z -]+): ([^·<]+?)(?: ·|$)", row.rsplit("<td>", 1)[1])
        assert cited, row
        for label, value in cited:
            if label == "Times protection was off":
                assert value == "0"
            else:
                assert boxes[label] == value, (label, value)
    for rule in ("HIPAA", "GDPR", "SOC 2", "ISO/IEC 27001"):
        assert rule in laws
    assert "supports" in laws and "compliant" not in page.lower() and "complian" not in laws.lower()


# ------------------------------------------------ open item 89: the outside stamp in the report
def test_the_report_shows_the_stamps_and_the_days_without_one_only_when_the_stamp_is_on(monkeypatch):
    from omna_plugin import stamp
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "api", "masked": {"EMAIL": 2}, "pii": 2})
    assert "Outside stamp" not in report.render_html(report.build(days=7))          # off: nothing in the report
    monkeypatch.setattr(stamp, "STAMPS_ON", True)
    monkeypatch.delenv("OMNA_NO_TELEMETRY", raising=False)      # the tests' own "send nothing" setting also keeps the stamp off
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.setattr(stamp, "summary", lambda since, until: {"on": True, "days_without": ["2026-12-26", "2026-12-27"], "stamps": [
        {"day": "2026-12-25", "n": 40, "at": "2026-12-25T14:03:11Z", "ok": True},
        {"day": "2026-12-28", "n": 52, "at": "2026-12-28T09:00:02Z", "ok": False}]})
    page = report.render_html(report.build(days=7))
    assert "Outside stamp" in page
    assert "Sent to DigiCert" in page and "one 32-byte code" in page           # what leaves the Mac is listed
    assert "<td class=num>2026-12-25</td><td class=num>40</td><td class=num>2026-12-25 14:03:11 UTC</td><td><span class='pill fixed'>AS STAMPED</span>" in page
    assert "DOES NOT CHECK OUT" in page
    assert "No stamp on 2 days: 2026-12-26, 2026-12-27." in page
