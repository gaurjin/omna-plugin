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
    assert "3 AI requests enabled" in text and "1 distinct secrets hidden" in text and "INTACT" in text
    page = report.render_html(d)
    assert "<html" in page and "AWS key" in page and "@" not in page   # plain kind words (issue 10)


def test_report_on_empty_receipts():
    d = report.build(days=7)
    assert d["requests"] == 0 and d["by_kind"] == {}
    assert "no requests" in report.render_text(d)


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
    assert "apps:" in text
    assert "Google Chrome" in text
    assert "Claude 1 (bypassed)" in text   # per-app bypass tag, not just a global count
    assert "refused:" in text
    assert "Claude Desktop" in text and "api.anthropic.com" in text
    assert "by door:" in text
    assert "system" in text and "deep" in text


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
    assert "before the request leaves this computer" in text and "the AI provider then took" in text
    assert "coding tools (api)" in text and "browsers and desktop apps (system)" in text
    assert "sign-in refused by the provider ×1" in text and "provider rate limit ×1" in text
    html_out = report.render_html(d)
    assert "round trip" not in html_out and "sign-in refused by the AI service" in html_out
    assert "provider" not in html_out


def test_report_says_medical_facts_stay_visible_when_health_data_was_caught():
    """Hera pilot (owner 2026-11-17): Omna hides who the patient is, never the
    medical facts — the report says so plainly when health data was masked."""
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "api", "masked": {"HEALTH": 2}, "secrets": 0, "pii": 2})
    d = report.build(days=7)
    line = "health: Omna hid who the patient is; illnesses, medicines, lab results and visit dates were left visible on purpose"
    assert line in report.render_text(d)
    assert line in report.render_text(d)
    assert "Health data: Omna hid who the patient is." in report.render_html(d)


def test_no_health_line_without_health_data():
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "door": "api", "masked": {"EMAIL": 1}, "secrets": 0, "pii": 1})
    assert "health:" not in report.render_text(report.build(days=7))


def test_the_terminal_report_uses_the_agreed_counts_and_the_real_period():
    """Reviewer F17/F16 (2026-12-12): "weekly report" for one day, "last 1 days", no agreed counts."""
    receipts.append({"route": "/v1/messages", "upstream": "api.anthropic.com", "status": 200, "masked": {"EMAIL": 1}, "secrets": 0, "pii": 1, "ms": 5})
    one = report.render_text(report.build(days=1))
    assert "weekly" not in one and "last 1 days" not in one and "Today" in one
    assert "Fields masked" in one and "Uploads protected" in one and "Sent as-is" in one
    assert "Last 7 days" in report.render_text(report.build(days=7))
    assert "Last 3 days" in report.render_text(report.build(days=3))
