"""JWT-shaped tokens are masked (issue 111).

A JSON Web Token is three base64url parts joined by dots -
``header.payload.signature`` - and it turns up in logs, config files and pasted
API responses. It is a bearer credential: whoever holds it is treated as the
account it was issued for, so it has to become a stand-in before the prompt
leaves the machine.

Every token below was invented for these tests. None of them was issued by a
real service; the signature part is arbitrary filler that no server would
accept.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession

# An invented HS256 header and payload, then a made-up signature. Shaped like a
# real token so the JWT rule sees it, issued by nobody.
TOKEN = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
    ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
OTHER_TOKEN = (
    "eyJhbGciOiJIUzI1NiJ9"
    ".eyJzdWIiOiJmYWtlLXVzZXItMiIsInJvbGUiOiJkZW1vIn0"
    ".ZmFrZS1zaWduYXR1cmUtZm9yLXRlc3Rz"
)


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_a_jwt_in_a_prompt_is_masked(home):
    """The AI still gets the question and the words around the token; only the
    token itself is replaced."""
    s = MaskingSession()
    r = s.mask_text(f"Please decode this token for me: {TOKEN} and tell me what it says.")
    assert r.masked == "Please decode this token for me: [SECRET_JWT_1] and tell me what it says."
    assert r.counts == {"JWT": 1}
    assert TOKEN not in r.masked


def test_the_token_comes_back_in_the_reply(home):
    """A secret is put back only on the way back to the person, so the answer
    can quote the token they pasted while the provider never saw it."""
    s = MaskingSession()
    r = s.mask_text(f"Please decode this token for me: {TOKEN} and tell me what it says.")
    assert TOKEN not in r.masked
    assert TOKEN in s.restore_text(r.masked)


def test_a_jwt_in_a_pasted_log_line_is_masked(home):
    """A token pasted inside a log line is masked in place, and the rest of the
    line stays readable so the AI can still see what the person was asking."""
    s = MaskingSession()
    line = f"2026-12-11 09:00:00 INFO request ok token={TOKEN} status=200"
    r = s.mask_text(line)
    assert TOKEN not in r.masked
    assert r.masked.startswith("2026-12-11 09:00:00 INFO request ok token=")
    assert r.masked.endswith(" status=200")
    assert r.counts == {"JWT": 1}


def test_two_tokens_in_one_message_each_get_their_own_stand_in(home):
    """Two different tokens must not collapse into one stand-in, or the AI
    would answer about the wrong credential."""
    s = MaskingSession()
    r = s.mask_text(f"first {TOKEN} second {OTHER_TOKEN}")
    assert TOKEN not in r.masked
    assert OTHER_TOKEN not in r.masked
    assert r.counts == {"JWT": 2}
    assert r.masked.startswith("first [SECRET_JWT_")
    assert " second [SECRET_JWT_" in r.masked


def test_a_dotted_string_that_is_not_a_token_is_left_alone(home):
    """Version numbers and file names are dotted strings too, and the same
    pasted log carries them: a rule that ate those would make the log useless."""
    s = MaskingSession()
    for text in ("Upgraded to version 1.2.3, no errors", "the file names.txt is here", "abc.def"):
        r = s.mask_text(text)
        assert r.masked == text
        assert r.counts == {}
