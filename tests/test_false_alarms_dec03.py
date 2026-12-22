"""False alarms from the owner's own chats, 2026-12-02 (MASTER §7b issues 14, 15, 17).

Every catch below was recorded live from the installed curl command 1.6
(omna-pii-mask 0.2.31, both smart models): layer and kind as listed. Each
false alarm has a twin that must STAY masked, so the filters stay narrow.
"""

from __future__ import annotations

import omna_pii_mask
import pytest

from omna_plugin import ext_l3
from omna_plugin.engine import MaskingSession

needs_names_list = pytest.mark.skipif(
    not __import__("os").path.exists("/usr/share/dict/propernames"),
    reason="needs macOS's first-names list: without it a link with a path is kept masked on purpose (engine._first_names)")


def _catches(monkeypatch, text, found, layer="L3"):
    """The engine reports ``found`` = [(value, entity), ...] as catches of ``layer``."""
    from omna_plugin import smart as smart_models
    spans, start = [], 0
    for value, entity in found:
        a = text.index(value, start)
        start = a + len(value)
        a, b = len(text[:a].encode()), len(text[:start].encode())
        spans.append({"start": a, "end": b, "entity": entity, "layer": layer, "token": "[" + entity + "_1]"})
    fake = {"spans": spans, "audit": []}
    monkeypatch.setattr(smart_models, "mask", lambda t, sm, r=None: fake if t == text else {"spans": [], "audit": []})
    return MaskingSession().mask_text(text).masked


def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


# --- Issue 15: a short code with "?" or "!" right after it -------------------

def test_15_short_code_before_question_or_exclamation_mark(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    for text, value in [("What is T2-12? x", "T2-12"), ("Fixed T2-11! done", "T2-11"),
                        ("Is L3?? on", "L3"), ("(see G17?)", "G17"), ("What about T2-12?", "T2-12")]:
        assert _catches(monkeypatch, text, [(value, "GENERIC_SECRET")]) == text, text


def test_15_twins_stay_masked(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    for text, value in [("the door code is AB12? ok", "AB12"),     # a secret label nearby
                        ("pin AB12!", "AB12"),
                        ("use AB12! now", "AB12!"),                # the model kept "!" in its catch
                        ("use AB12?x now", "AB12"),                # glued to more text
                        ("use AB12!x now", "AB12")]:
        assert value not in _catches(monkeypatch, text, [(value, "GENERIC_SECRET")]), text


# --- Issue 17: public web pages are no private data ---------------------------

@needs_names_list
def test_17_public_pages_are_not_masked(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    cases = [
        ("Incorporate via https://every.io/incorporation or https://stripe.com/atlas please",
         [("https://every.io/incorporation", "PERSONAL_URL"), ("https://stripe.com/atlas", "PERSONAL_URL")]),
        ("Compare every.io/incorporation and stripe.com/atlas.",
         [("every.io/incorporation", "PERSONAL_URL"), ("stripe.com/atlas", "PERSONAL_URL")]),
        ("Docs: www.stripe.com/docs/api", [("www.stripe.com/docs/api", "URL")]),
        ("Is it https://every.io/incorporation?", [("https://every.io/incorporation", "PERSONAL_URL")]),
        # Owner rule 2026-12-05: a normal web address is never masked, a bare site
        # included (the 2026-12-08 chat lost "https://claude.ai/" and the store link).
        ('SITES = ["https://chat' 'gpt.com/", "https://clau' 'de.ai/"]',
         [("https://chat" "gpt.com/", "PERSONAL_URL"), ("https://clau" "de.ai/", "PERSONAL_URL")]),
        ("get it at chromewebstore.google.com/detail/omna/nnkjconloimokalfdghmhifcangdbmnc now",
         [("chromewebstore.google.com/detail/omna/nnkjconloimokalfdghmhifcangdbmnc", "PERSONAL_URL")]),
        ("see https://janedoe.com/ now", [("https://janedoe.com/", "URL")]),
    ]
    for text, found in cases:
        assert _catches(monkeypatch, text, found) == text, text


# Owner 2026-12-21 (open item 51): a link is never masked, whoever it points at.
# Site and path are kept apart so Omna on this Mac cannot rewrite them here.
LINKS = ["https://www." + site + "/" + path for site, path in [
    ("facebook.com", "share/r/1AbCdEfGhJ/"), ("facebook.com", "share/p/1XyZwVuTsR/?mibextid=wwXIfr"),
    ("instagram.com", "reel/DAbCdEfGhIj/"), ("instagram.com", "jane_doe/"), ("x.com", "janedoe"),
    ("x.com", "janedoe/status/812345"), ("tiktok.com", "@janedoe/video/812345"), ("medium.com", "@maria/my-post"),
    ("linkedin.com", "in/maria-lopez"), ("github.com", "janedoe"), ("calendly.com", "maria"),
    ("acme.com", "team/maria-lopez"), ("acme.com", "files/1aB2cD3eF4gH5iJ"), ("acme.com", "s/qwErtYuiOpAs/report.pdf"),
]] + ["https://acme.com/auth/callback", "https://acme.com/tokens/overview", "https://acme.com/équipe/zoé",
     "//maria-lopez" + ".com/about", "janedoe.wordpress" + ".com/about", "https://jsmith.github" + ".io/blog", "x" + ".com/janedoe"]


@pytest.mark.parametrize("smart", [False, True])
@pytest.mark.parametrize("link", LINKS)
def test_51_a_link_is_never_masked(tmp_path, monkeypatch, link, smart):
    _home(tmp_path, monkeypatch)
    text = f"see {link} now"
    if not smart:
        assert MaskingSession().mask_text(text).masked == text      # the real rules
        return
    name = link.rstrip("/").rsplit("/", 1)[-1]
    for value, entity in ((link, "PERSONAL_URL"), (link, "URL"), (name, "PERSON"), (name, "DIGITAL_ID")):
        assert _catches(monkeypatch, text, [(value, entity)]) == text, (value, entity)


def test_51_something_private_inside_a_link_stays_masked(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    mail = "maria.lopez" + "@acme-mail.com"
    for link in ("https://acme.com/reset?token=abc", "https://acme.com/reset/QpZxWvRtYuIo",
                 "https://acme.com/invite/qzxvkwpmrtyb",
                 "https://acme.com/page?email=" + mail, "https://acme.com/u/" + mail):
        text = f"see {link} now"
        assert link not in _catches(monkeypatch, text, [(link, "PERSONAL_URL")]), link
    text = f"see https://acme.com/page?email={mail} now"
    monkeypatch.undo()
    _home(tmp_path, monkeypatch)
    assert mail not in MaskingSession().mask_text(text).masked


_KEY = "aB3dE5gH7jK9" + "mN2pQ4rS"
INSIDE = [("https://www.linkedin" + ".com/in/", "ana.ruiz" + "@corp-mail.com"), ("https://github" + ".com/", "ana.ruiz" + "@corp-mail.com"),
          ("https://github" + ".com/", "gh" + "p_" + "R7kQ2mZx9LpW4vTn" + "8YcB3sHd6JfG1aEu5NoK"),
          ("https://acme.com/hooks/", _KEY), ("https://acme.com/x%3Ftoken%3D", "k7f3q9x2m8w4"),
          ("https://acme.com/magic-link/", _KEY), ("https://acme.com/api-key/", _KEY), ("https://acme.com/secret/", _KEY)]


@pytest.mark.parametrize("site,value", INSIDE, ids=[str(i) for i in range(len(INSIDE))])
def test_51_a_private_value_in_any_link_stays_masked(tmp_path, monkeypatch, site, value):
    """Re-review 2026-12-21: engine 1.20's profile-link find swallowed the email in it."""
    _home(tmp_path, monkeypatch)
    text = f"see {site}{value} now"
    if "@" in value or "github" in site:
        assert value not in MaskingSession().mask_text(text).masked
    for entity in ("PERSONAL_URL", "PERSON", "DIGITAL_ID"):
        assert value not in _catches(monkeypatch, text, [(site + value, entity)]), entity


CODE = "Qx7Zk2Wv9" + "RtYuIoP4s"
CODED = [f"https://acme.com/{p}/{CODE}" for p in ("key", "keys", "reset_password", "resetPassword", "verify-email", "magic_link", "accept-invite")] + [
    "https://acme.com/password-reset/1b922a93-fabc-4d80-b50c-4acdf5333d7d", "https://join.slack.com/t/acme/shared_invite/zt-1a2b3c4d5-" + CODE]


@pytest.mark.parametrize("word", ["login", "otp", "recover", "session", "signup", "join", "resetPassword", "resetpassword"])
@pytest.mark.parametrize("code", [CODE, "a1b2c3" + "d4e5f6", "A1B2C3" + "D4E5F6", "ab12-" + "cd34-ef56", "839" + "2017"])
def test_51_every_shape_of_code_stays_masked(tmp_path, monkeypatch, word, code):
    """Code review of 1.21: shown after these words, hidden in 1.20."""
    _home(tmp_path, monkeypatch)
    link = f"https://acme.com/{word}/{code}"
    assert code not in _catches(monkeypatch, f"open {link} now", [(link, "PERSONAL_URL")])


@pytest.mark.parametrize("link", [
    "https://github.com/acme/key-vault/releases/tag/v1.21.0", "https://docs.acme.com/session/v1.2",
    "https://docs.acme.com/login/v2.1/guide", "https://acme.com/sessions/day1-track2",
    "https://jobs.acme.com/join-us/openings/4417230", "https://acme.com/login/2026-12-20-update",
    "https://github.com/acme/login-service/commit/" + "0123456789abcdef0123" * 2])
def test_51_a_version_or_page_after_these_words_stays_visible(tmp_path, monkeypatch, link):
    _home(tmp_path, monkeypatch)
    assert link in _catches(monkeypatch, f"open {link} now", [(link, "PERSONAL_URL")])


@pytest.mark.parametrize("site", ["linkedin.com/in/", "github.com/"])
def test_51_an_always_mask_word_in_a_link_stays_masked(tmp_path, monkeypatch, site):
    _home(tmp_path, monkeypatch)
    session = MaskingSession()
    session.mask_always("zorbanix", "CLIENT")
    text = f"see https://{site}zorbanix now"
    assert "zorbanix" not in session.mask_text(text).masked
    assert "zorbanix" not in _catches(monkeypatch, text, [(f"https://{site}zorbanix", "PERSONAL_URL")])


@pytest.mark.parametrize("link", CODED)
def test_51_a_code_after_a_secret_word_stays_masked(tmp_path, monkeypatch, link):
    """Security review 2026-12-22: 1.20 hid these with smart masking."""
    _home(tmp_path, monkeypatch)
    assert link.rsplit("/", 1)[1] not in _catches(monkeypatch, f"open {link} now", [(link, "PERSONAL_URL")])


@pytest.mark.parametrize("link", [
    "https://acme.com/blog/reset-password/faq", "https://acme.com/invite-friends/how-to-do-it-in-2024", "https://docs.acme.com/api-keys-guide/getting-started",
    "https://acme.com/key-features/overview-2026", "https://acme.com/docs/verify-email/step-2",
    "https://docs.google.com/document/d/" + CODE + "/edit"])
def test_51_a_page_about_passwords_is_still_only_a_link(tmp_path, monkeypatch, link):
    _home(tmp_path, monkeypatch)
    text = f"see {link} now"
    assert _catches(monkeypatch, text, [(link, "PERSONAL_URL")]) == text


needs_percent_40 = pytest.mark.skipif(not omna_pii_mask.detect("ana.ruiz" + "%40" + "corp-mail.com", model=False),
                                      reason="needs the masking engine 1.21")


@needs_percent_40
@pytest.mark.parametrize("site", ["github" + ".com/", "x" + ".com/", "linkedin" + ".com/in/", "acme.com/u/", "acme.com/unsub?email="])
def test_51_an_email_written_with_percent_40_in_a_link_is_hidden(tmp_path, monkeypatch, site):
    """Security review 2026-12-22: 1.20 hid its name part on profile sites."""
    _home(tmp_path, monkeypatch)
    mail = "maria.lopez" + "%40" + "acme-mail.com"
    text = f"see https://{site}{mail} now"
    s = MaskingSession()
    out = s.mask_text(text).masked
    assert "maria.lopez" not in out and "acme-mail" not in out and s.restore_text(out) == text
    assert "maria.lopez" not in _catches(monkeypatch, text, [(f"https://{site}{mail}", "PERSONAL_URL")])


def test_51_a_link_hidden_before_the_update_is_not_spread():
    from omna_plugin import shape
    assert not shape._link_or_device("https://www.x" + ".com/janedoe")


@pytest.mark.parametrize("name", ["Maria.Lopez/HR", "Kim.Hansen/Maria.Lopez", "//john.smith"])
def test_51_names_joined_by_a_dot_are_not_a_link(tmp_path, monkeypatch, name):
    _home(tmp_path, monkeypatch)
    assert name not in _catches(monkeypatch, f"ask {name} today", [(name, "PERSON")])


def test_17_a_bare_name_with_a_dot_stays_masked(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    for entity in ("PERSONAL_URL", "URL", "PERSON"):
        assert "maria.lopez" not in _catches(monkeypatch, "see maria.lopez now", [("maria.lopez", entity)]), entity


def test_17_only_model_catches_are_judged(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    text = "see every.io/incorporation now"
    assert "every.io" not in _catches(monkeypatch, text, [("every.io/incorporation", "URL")], layer="L2")


@needs_names_list
def test_17_chrome_gets_the_same_filter():
    # Omna for Chrome's smart masking (ext_l3) used to skip every false-alarm
    # filter: the Gemini links were underlined there too.
    text = "Incorporate via https://every.io/incorporation, ask Maria Lopez"
    b = text.encode()

    def at(v: bytes, entity: str) -> dict:
        i = b.index(v)
        return {"start": i, "end": i + len(v), "entity": entity, "layer": "L3", "confidence": 0.9}

    def fake_detect(t, model=False, ruleset=None):
        return [at(b"https://every.io/incorporation", "PERSONAL_URL"), at(b"Maria Lopez", "PERSON")]

    spans = ext_l3.model_spans(text, fake_detect)
    assert [text[s["start"]:s["end"]] for s in spans] == ["Maria Lopez"]


def test_17_chrome_filter_never_trusts_typed_stand_ins():
    # A text that LOOKS like an Omna stand-in but was typed by the person holds
    # a real value: Chrome's filter must not skip catches inside it.
    text = "id [SSN_123456789] here"
    b = text.encode()

    def fake_detect(t, model=False, ruleset=None):
        i = b.index(b"123456789")
        return [{"start": i, "end": i + 9, "entity": "SSN", "layer": "L3", "confidence": 0.9}]

    assert len(ext_l3.model_spans(text, fake_detect)) == 1


# --- Issue 14: code names, git lines and grep paths ---------------------------

def test_14_code_names_are_not_names(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    cases = [
        ("The function _work_code checks the shape.", [("function _work_code", "PERSON")]),
        ("def _secret_fingerprint(value: str) -> str:", [("def _secret_fingerprint", "PERSON")]),
        ("_home_dirs and _drop_not_values and vault.open_sealed",
         [("home_dirs", "PERSON"), ("and", "PERSON"), ("drop_not_values", "PERSON"), ("and", "PERSON"),
          ("open_sealed", "PERSON")]),
        ("call self.load_key() first", [("load_key", "PERSON")]),
        ("then run_in_threadpool(x) later", [("run_in_threadpool", "PERSON")]),
    ]
    for text, found in cases:
        assert _catches(monkeypatch, text, found) == text, text


def test_14_grep_and_build_paths(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    cases = [
        ("src/omna_plugin/cli.py:886:        return bool(r)", [("omna_plugin/cli", "PERSONAL_URL")]),
        ("tests/test_engine.py:712:def x", [("tests/test_engine.py:712", "PERSONAL_URL")]),
        ("./omna-workspace/extension/dist/content/content-script.js",
         [("workspace/extension/dist/content/content-script", "PERSONAL_URL")]),
        ("src/content/ui/highlighter.ts:246:    // x", [("src/content/ui", "PERSONAL_URL")]),
    ]
    for text, found in cases:
        assert _catches(monkeypatch, text, found) == text, text


def test_14_git_trailer_is_not_a_name(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    text = "    Co-Authored-By: Claude\n    Claude-Session: https://claude.ai/code/x"
    assert _catches(monkeypatch, text, [("Claude-Session", "PERSON")], layer="L1") == text


def test_14_twins_stay_masked(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    cases = [
        ("user maria_lopez joined", "maria_lopez", "PERSON"),
        ("call _maria now", "_maria", "PERSON"),
        ("ping @_maria_lopez now", "maria_lopez", "PERSON"),
        ("ask Maria and Ana", "Maria and Ana", "PERSON"),
        ("john.smith_88 called", "john.smith_88", "PERSON"),
        ("maria.lopez_cv sent", "maria.lopez_cv", "PERSON"),
        # "acme.com:8080/x" moved out: an ordinary link with a port is left alone (owner item 41,
        # 2026-12-09) — see test_issue16.py::test_item41_ordinary_links_are_left_alone.
        ("def maria_lopez(x):", "maria_lopez", "PERSON"),
        ("class Maria_Lopez now", "Maria_Lopez", "PERSON"),
    ]
    for text, value, entity in cases:
        assert value not in _catches(monkeypatch, text, [(value, entity)]), text
    for text, value in [("Maria-Session called", "Maria-Session"), ("Claude-Sessions met", "Claude-Sessions")]:
        assert value not in _catches(monkeypatch, text, [(value, "PERSON")], layer="L1"), text


def test_51_reviewer_personal_links_are_left_alone(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    for value in ["meetings.hubspot.com/janedoe", "sites.google.com/view/janedoe", "acme.com/team/janedoe",
                  "pypi.org/user/janedoe", "huggingface.co/janedoe", "kaggle.com/janedoe", "fiverr.com/janedoe",
                  "dev.to/janedoe", "janedoe.wordpress.com/about", "janedoe.wixsite.com/portfolio",
                  "bit.ly/janesresume", "acme.com/people/jane", "acme.com/in/jane", "acme.com/u/jane",
                  "acme.com/author/jane", "acme.com/profile/jane", "janedoe.vercel.app/blog",
                  "janedoe.netlify.app/cv", "janedoe.blogspot.com/about", "janedoe.github.io/blog"]:
        text = f"see {value} now"
        assert _catches(monkeypatch, text, [(value, "PERSONAL_URL")]) == text, value


# --- 2026-12-08: a path on a line that merely mentions "Code" or "backup" -----
# Owner rule 2026-12-05: file and folder names get fast masking only. The label
# check read the WHOLE line, so "Claude Code wired via /Users/x/..." (the word
# "code") and "backup of your previous settings: /..." kept the model's catch.
# Only the word right before the path is a label ("login admin/Ab12x").

def test_path_after_ordinary_words_is_not_judged_by_the_model(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    for text, value in [
        ("omna: Claude Code wired via /Users/someone/.claude/settings.json",
         "Users/someone/.claude/settings.json"),             # the model's catch starts one late
        ("      backup of your previous settings: /srv/app/settings.json.omna-backup",
         "/srv/app/settings.json.omna-backup"),
    ]:
        assert _catches(monkeypatch, text, [(value, "PERSONAL_URL")]) == text, text


def test_path_right_after_a_secret_label_stays_with_the_model(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    for text, value in [("router login admin/Ab12x", "admin/Ab12x"),
                        ("use password=/tmp/Qx7pLm2 now", "/tmp/Qx7pLm2")]:
        assert value not in _catches(monkeypatch, text, [(value, "PERSON")]), text


# --- Owner 2026-12-13: a list of public repo links underlined in Chrome ------
# Real compact-model output (curl command 1.14, omna-pii-mask 0.2.34): ONE link
# catch that starts inside a link ("//github.com…", "https:" cut off) and runs
# over several lines, list dashes included. Each link is a normal public page.

_REPOS = ("https://github.com/newmean-ai/pii", "https://github.com/dataiku/kiji-proxy",
          "https://github.com/rehydra-ai/rehydra-sdk", "https://github.com/mongodb/kingfisher",
          "https://github.com/praetorian-inc/titus", "https://www.oconeerruntime.com/#product")
_LIST = "Review these against our CONSTITUTION.md and tell me what we can learn:\n" + "\n".join("- " + u for u in _REPOS)


def _model_catch(text: str, start_at: str, end_after: str) -> dict:
    """A link catch from the first `start_at` to the end of the first `end_after` after it, in bytes."""
    b = text.encode()
    a = b.index(start_at.encode())
    e = b.index(end_after.encode(), a) + len(end_after.encode())
    return {"start": a, "end": e, "entity": "PERSONAL_URL", "layer": "L3", "confidence": 0.9}


@needs_names_list
def test_owner_1213_a_catch_over_several_public_links_is_dropped():
    cases = [
        # the two catches the model really returned for _LIST
        (_LIST, [("//github.com/newmean", "kingfisher\n-"), ("//github.com/praetorian", "#product")]),
        # one line, " - " between links: "/github.com/praetorian-inc/titus -"
        ("Competitors - " + " - ".join(_REPOS), [("//github.com/praetorian", "titus -")]),
    ]
    for text, catches in cases:
        found = [_model_catch(text, s, e) for s, e in catches]
        assert ext_l3.model_spans(text, lambda t, model=False, ruleset=None: found) == [], text


def test_owner_1213_a_run_with_a_secret_stays_masked():
    text = "Look at these:\n- https://github.com/dataiku/kiji-proxy\n- https://linkedin.com/in/priya-raman\n- done"
    found = [_model_catch(text, "//github.com/dataiku", "priya-raman")]
    assert len(ext_l3.model_spans(text, lambda t, model=False, ruleset=None: found)) == 0
    text2 = "see https://github.com/dataiku/kiji-proxy - https://acme.com/reset?token=Zk29fQpL3x now"
    found2 = [_model_catch(text2, "//github.com/dataiku", "Zk29fQpL3x")]
    assert len(ext_l3.model_spans(text2, lambda t, model=False, ruleset=None: found2)) == 1
    text3 = "the key - sk-live-Zk29fQpL3xRtYw8 - https://github.com/dataiku/kiji-proxy"
    found3 = [_model_catch(text3, "sk-live", "kiji-proxy")]
    assert len(ext_l3.model_spans(text3, lambda t, model=False, ruleset=None: found3)) == 1


@needs_names_list
def test_owner_1213_curl_doors_drop_it_too(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    from omna_plugin import smart as smart_models
    fake = {"spans": [dict(_model_catch(_LIST, "//github.com/newmean", "kingfisher\n-"), token="[" + "DIGI" + "TAL_1]")],
            "audit": []}
    monkeypatch.setattr(smart_models, "mask", lambda t, sm, r=None: fake if t == _LIST else {"spans": [], "audit": []})
    assert MaskingSession().mask_text(_LIST).masked == _LIST


def test_owner_1213_a_value_glued_to_a_public_link_stays_masked():
    # Fresh reviewer 2026-12-13: a key or email glued on with "," or ";" made
    # the whole word look like one public link, and the catch on it was dropped.
    for glued in ("sk-live-Zk29fQpL3xRtYw8", "maria.lopez" + "@" + "acme.com"):
        for sep in (",", ";"):
            text = f"see https://github.com/mongodb/kingfisher{sep}{glued} now"
            found = [_model_catch(text, glued, glued)]
            assert len(ext_l3.model_spans(text, lambda t, model=False, ruleset=None: found)) == 1, text


def test_owner_1213_one_word_link_with_a_glued_value_or_signed_query_stays_masked():
    # Fresh reviewer 2026-12-13, the older one-word check: "link,key" read as
    # one public link, and an S3 signed link ("X-Amz-Signature=") as a page.
    for value in ("https://github.com/mongodb/kingfisher,sk-live-Zk29fQpL3xRtYw8",
                  "https://github.com/mongodb/kingfisher;ghp_Zk29fQpL3xRtYw8aBcDe1234567890ab",
                  "https://bucket.s3.amazonaws.com/x.pdf?X-Amz-Signature=abcdef0123456789abcdef"):
        text = f"see {value} now"
        found = [_model_catch(text, value, value)]
        assert len(ext_l3.model_spans(text, lambda t, model=False, ruleset=None: found)) == 1, value
