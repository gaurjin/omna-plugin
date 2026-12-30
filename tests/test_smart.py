"""The automatic smart-model choice (smart.py): people never pick a model.

No real model here: the engine's functions are replaced by fakes that record
what they were asked for."""

from __future__ import annotations

import omna_pii_mask
import pytest

from omna_plugin import smart


@pytest.fixture
def calls(monkeypatch):
    seen: list[tuple] = []

    def fake_mask(text, model=False, ruleset=None, **kw):
        seen.append(("mask", model, kw.get("smart_model")))
        return {"masked": text, "spans": [], "tokens": {}}

    def fake_detect(text, model=False, ruleset=None, **kw):
        seen.append(("detect", model, kw.get("smart_model")))
        return []

    monkeypatch.setattr(omna_pii_mask, "mask", fake_mask)
    monkeypatch.setattr(omna_pii_mask, "detect", fake_detect)
    return seen


@pytest.fixture(autouse=True)
def fresh_models(monkeypatch):
    """Each test starts with no model downloaded on a 16 GB machine, with the
    OpenAI privacy filter turned ON (`omna privacy-filter on`): these tests
    cover the opt-in "both models" path. The default (off) is covered by
    test_privacy_filter.py."""
    monkeypatch.setenv("OMNA_RAM_GB", "16")
    monkeypatch.setattr(smart, "privacy_filter_on", lambda: True)
    for e in smart._ready.values():
        e.clear()
    yield
    for e in smart._ready.values():
        e.clear()


def _arrive(*names):
    for n in names:
        smart._ready[n].set()


def test_the_curl_commands_own_doors_use_both_models_at_every_size(calls):
    _arrive(smart.COMPACT, smart.PRIVACY_FILTER)
    # The compact model alone missed a first name on a 19 KB live test (2026-11-01),
    # and 0.6.13 read every text with the privacy filter: never worse than that.
    smart.mask("short", True)
    smart.mask("x" * 200_000, True)
    smart.detect("y" * 200_000, True)
    assert calls == [("mask", True, smart.BOTH), ("mask", True, smart.BOTH), ("detect", True, smart.BOTH)]


def test_a_long_file_never_runs_out_of_time_because_of_the_models(calls, tmp_path, monkeypatch):
    """A file not finished in time goes out unchecked (owner 2026-12-30): masking a very
    long one with the models takes minutes, so it steps down to the compact model, then to
    fast masking. A message or an agent's request never does."""
    from omna_plugin import filecheck
    from omna_plugin.engine import MaskingSession
    from omna_plugin.pipeline import Pipeline
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    _arrive(smart.COMPACT, smart.PRIVACY_FILTER)
    pipe = Pipeline(MaskingSession(smart=True))

    def used(chars, file=True):
        calls.clear()
        text = "ab " * (chars // 3)
        pipe.mask_file(text.encode(), "text/plain") if file else pipe.mask_text(text)
        return {c[2] for c in calls}
    assert used(60_000) == {smart.BOTH}
    assert used(300_000) == {smart.COMPACT}
    assert used(1_200_000) == {None}
    assert used(1_500_000, file=False) == {smart.BOTH}
    monkeypatch.setattr(filecheck, "late", lambda: True)
    assert used(30_000) == {None}


def test_chrome_gets_both_for_short_text_and_the_compact_model_for_long(calls):
    _arrive(smart.COMPACT, smart.PRIVACY_FILTER)
    assert smart.model_for_chrome("Priya Raman, 42 Elm Road") == smart.BOTH
    assert smart.model_for_chrome("x" * smart.BOTH_UP_TO_CHARS) == smart.BOTH
    assert smart.model_for_chrome("x" * (smart.BOTH_UP_TO_CHARS + 1)) == smart.COMPACT
    smart.detect("short", True, for_chrome=True)
    smart.detect("y" * (smart.BOTH_UP_TO_CHARS + 1), True, for_chrome=True)
    assert calls == [("detect", True, smart.BOTH), ("detect", True, smart.COMPACT)]


def test_smart_off_never_names_a_model(calls):
    smart.mask("short", False)
    smart.detect("short", False)
    assert calls == [("mask", False, None), ("detect", False, None)]


def test_a_smaller_machine_runs_the_compact_model_only(calls, monkeypatch):
    # The OpenAI privacy filter needs ~2 GB while running: below 16 GB it never
    # downloads or runs, and every text gets the compact model.
    monkeypatch.setenv("OMNA_RAM_GB", "8")
    assert smart.models_here() == [smart.COMPACT]
    _arrive(smart.COMPACT)
    smart.mask("Priya Raman", True)
    smart.detect("short", True, for_chrome=True)
    assert calls == [("mask", True, smart.COMPACT), ("detect", True, smart.COMPACT)]


def test_nothing_waits_on_a_download_fast_masking_until_a_model_arrives(calls):
    # Smart is on but no model has arrived yet: fast masking, never a blocking download.
    smart.mask("Priya Raman", True)
    _arrive(smart.COMPACT)              # the 64 MB one lands first
    smart.mask("Priya Raman", True)
    _arrive(smart.PRIVACY_FILTER)       # then the big one joins
    smart.mask("Priya Raman", True)
    assert calls == [("mask", False, None), ("mask", True, smart.COMPACT), ("mask", True, smart.BOTH)]


def test_a_failed_download_leaves_the_other_model_working(monkeypatch, calls):
    def flaky(smart_model=None):
        if smart_model == smart.PRIVACY_FILTER:
            raise OSError("network down")
    monkeypatch.setattr(omna_pii_mask, "download_model", flaky)
    smart.download_models()
    assert smart.ready_models() == [smart.COMPACT]
    smart.mask("Priya Raman", True)
    assert calls == [("mask", True, smart.COMPACT)]


def test_download_and_verify_cover_both_models(monkeypatch):
    got: list[str] = []
    monkeypatch.setattr(omna_pii_mask, "download_model", lambda smart_model=None: got.append(smart_model))
    monkeypatch.setattr(omna_pii_mask, "verify_model",
                        lambda smart_model=None: [{"file": "f", "ok": True, "detail": "h"}])
    smart.download_models()
    assert got == [smart.COMPACT, smart.PRIVACY_FILTER]
    assert [r["model"] for r in smart.verify_models()] == ["openai-privacy-filter", "compact"]


# --- security review 2026-11-11: "no sign of whether fast or smart masking was used"
def test_the_record_says_which_masking_a_request_really_got(tmp_path, monkeypatch):
    from omna_plugin import menubar, receipts, report, smart
    from omna_plugin.engine import MaskingSession
    from omna_plugin.pipeline import MaskStats, Pipeline

    monkeypatch.setenv("OMNA_HOME", str(tmp_path))

    def receipt(session_smart, ready):
        monkeypatch.setattr(smart, "ready_models", lambda: ready)
        pipe = Pipeline(MaskingSession())
        pipe.session.smart = session_smart
        pipe.receipt(door="api", route="/v1/messages", host="x", status=200, stats=MaskStats(), nbytes=1, ms=1,
                     stream=False, app=None, note=None, session_id=None)
        return receipts.tail(1)[0]["masking"]

    assert receipt(False, []) == "fast"
    assert receipt(True, []) == "fast-smart-not-ready"        # on, but the model has not arrived: said, not silent
    assert receipt(True, [smart.COMPACT]) == "smart"
    d = report.build(7)
    assert d["by_masking"] == {"fast": 1, "fast-smart-not-ready": 1, "smart": 1}
    text = report.render_text(d)
    text = " ".join(text.split())
    assert "Masking used: smart for 1 request, fast for 1 request." in text
    assert "FAST ONLY for 1 request: smart masking was on, but its model had not arrived yet." in text


def test_status_says_failed_when_the_smart_model_did_not_download(monkeypatch):
    """Muse QA B4 (2026-11-17): status said smart masking was "on" (loading)
    forever when the model never arrived. It must say FAILED and that only
    fast masking (rules) is running."""
    from omna_plugin import cli, menubar

    def block(*a, **k):
        s = cli.Screen()
        cli._smart_block(s, *a, **k)
        return " ".join(s.text().split())

    failed = block(True, [], {"compact": "connection refused"})
    assert "Smart masking is NOT working" in failed and "is ON" not in failed
    assert "Fast masking still works" in failed and "connection refused" in failed
    # still downloading, nothing failed: say downloading, not failed
    assert "downloading now" in block(True, [], {}) and "NOT working" not in block(True, [], {})
    # one model ready, the other failed: on, and the failure named
    monkeypatch.setenv("OMNA_RAM_GB", "16")
    mixed = block(True, ["compact"], {"openai-privacy-filter": "disk full"}, pf_wanted=True)
    assert "Smart masking is ON" in mixed and "OpenAI privacy filter: did not download (disk full)" in mixed
    assert "Smart masking is OFF" in block(False, [], {})


def test_a_failed_download_is_forgotten_once_it_succeeds(monkeypatch):
    calls = {"n": 0}

    def flaky(smart_model):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("offline")

    monkeypatch.setattr(smart, "models_here", lambda: [smart.COMPACT])
    monkeypatch.setattr(smart.omna_pii_mask, "download_model", flaky)
    smart._ready[smart.COMPACT].clear()
    smart.download_models()
    assert smart.failed_models() == {smart.SHOWN_AS[smart.COMPACT]: "offline"}
    smart.download_models()
    assert smart.failed_models() == {}
