"""Owner 2026-[GOV_ID_11]: the folder "Claude Duet" was hidden as a person by the FAST name rule.
Real name lists on purpose (no fixture trimming them), so this fails on the code before the fix."""


def test_an_ai_product_name_is_not_hidden_by_the_fast_rules():
    from omna_plugin.pipeline import MaskingSession, Pipeline
    p = Pipeline(MaskingSession())
    d = "Claude " + "Duet"
    for t in (f"I used {d} today", f"{d}\tDataset\tViral 1.png", "Gemini Diagnose  Muse Pro"):
        assert p.mask_text(t)[0] == t, t
