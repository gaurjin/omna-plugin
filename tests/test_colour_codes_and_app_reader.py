"""Owner item 8 (status 2026-12-09): a test for the Claude desktop app reader with a
secret next to control bytes inside a nested message. Writing it found a real leak,
in the app reader AND in Claude Code: a terminal colour code glued to a key
("ESC[32m" + an Anthropic key, as `git` or a test runner prints it) hid the key from
the rules, because the code's last letter ran into it. Real engine, real formats."""
import json
import random
import string

import pytest

from omna_plugin import protobuf
from omna_plugin.engine import MaskingSession
from omna_plugin.pipeline import Pipeline

_R = random.Random(7)
_A = string.ascii_letters + string.digits
ANT = "sk-" + "ant-api03-" + "".join(_R.choice(_A + "-_") for _ in range(93)) + "AA"
GH = "gh" + "p_" + "".join(_R.choice(_A) for _ in range(36))
EM = "lee.tester" + chr(64) + "example-mail.com"
ESC = "\x1b"
TEXTS = [ESC + "[32m" + ANT + ESC + "[0m", "KEY=" + ESC + "[1;33m" + ANT + ESC + "[0m failed",
         ESC + "[31m" + GH + ESC + "[0m", "token:\x01" + GH + "\x02 end", "\x0c" + EM + "\x0c"]


def _v(n: int) -> bytes:
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _f(num: int, val) -> bytes:
    val = val.encode() if isinstance(val, str) else val
    return _v(num << 3 | 2) + _v(len(val)) + val


@pytest.fixture
def pipe():
    p = Pipeline(MaskingSession())
    p.session.forget()
    return p


@pytest.mark.parametrize("text", TEXTS)
@pytest.mark.parametrize("depth", [1, 3])
def test_claude_app_reader_masks_a_value_next_to_control_bytes(pipe, text, depth):
    body = _f(1, text)
    for _ in range(depth - 1):
        body = _f(2, _f(5, "x") + body)                 # nested inside the app's own parts
    out = protobuf.rewrite(body, lambda t: pipe.mask_text(t)[0]) or body
    for value in (ANT, GH, EM):
        if value in text:
            assert value.encode() not in out
    assert out.count(b"\x1b[") == body.count(b"\x1b[")  # the colour codes stay (a length byte can be 0x1b too)


@pytest.mark.parametrize("text", TEXTS[:3])
def test_claude_code_tool_output_with_colour_codes_is_masked(pipe, text):
    body = {"model": "m", "max_tokens": 5, "messages": [{"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": text}]}]}
    out = pipe.mask_bytes(json.dumps(body).encode(), "application/json").body.decode()
    for value in (ANT, GH):
        if value in text:
            assert value not in out
    assert json.loads(out)["messages"][0]["content"][0]["content"].count(ESC) == text.count(ESC)


def test_plain_coloured_output_with_nothing_private_is_untouched(pipe):
    text = ESC + "[32mOK" + ESC + "[0m 12 passed"
    assert pipe.mask_text(text)[0] == text


# Security review 2026-12-13: a bare "ESC[" (no number) right before a key — the
# key's first letter is NOT a colour code's end. 1.12 masked these; the first
# colour-code fix ate the "A" of "AKIA…" / the "g" of "ghp_…" and let the key out.
AWS = "AK" + "IA" + "".join(_R.choice(string.ascii_uppercase + string.digits) for _ in range(16))
BARE = [ESC + "[" + AWS + " end", ESC + "[" + GH + " end", ESC + "[ " + GH + " end", "log " + ESC + "[" + AWS]


@pytest.mark.parametrize("text", BARE)
def test_a_key_right_after_a_bare_escape_is_masked(pipe, text):
    out = pipe.mask_text(text)[0]
    assert AWS not in out and GH not in out
    assert out.count(ESC) == text.count(ESC)


@pytest.mark.parametrize("text", BARE)
def test_a_key_right_after_a_bare_escape_is_masked_in_app_bytes(pipe, text):
    body = _f(1, text)
    out = protobuf.rewrite(body, lambda t: pipe.mask_text(t)[0]) or body
    assert AWS.encode() not in out and GH.encode() not in out


# Fresh review 2026-12-13: the first bare-escape fix let a key out after a REAL
# numberless code ("ESC[m" is git's reset): its "m" stuck to "AKIA…". Both
# readings must be checked: the letter as the code's end, and as the key's start.
REAL_CODES = [ESC + "[m" + AWS, ESC + "[J" + AWS, ESC + "[u" + AWS, ESC + "[K" + GH, ESC + "[m" + GH + ESC + "[m",
              "ok " + ESC + "[mAKIA" + AWS[4:] + " " + ESC + "[" + GH]


@pytest.mark.parametrize("text", REAL_CODES)
def test_a_key_right_after_a_numberless_colour_code_is_masked(pipe, text):
    out = pipe.mask_text(text)[0]
    assert AWS[4:] not in out and GH not in out
    assert out.count(ESC) == text.count(ESC)


@pytest.mark.parametrize("text", REAL_CODES)
def test_a_key_right_after_a_numberless_colour_code_is_masked_in_app_bytes(pipe, text):
    body = _f(1, text)
    out = protobuf.rewrite(body, lambda t: pipe.mask_text(t)[0]) or body
    assert AWS[4:].encode() not in out and GH.encode() not in out


# Second fresh review 2026-12-13 (older shapes, in 1.12 too): `tput sgr0` prints
# "ESC(B" (character-set reset), and codes may use < = > in their numbers.
OTHER_CODES = [ESC + "(B" + AWS, ESC + "(B" + ESC + "[m" + AWS, ESC + "[>c" + AWS, ESC + "[=5h" + GH, ESC + "(" + AWS]


@pytest.mark.parametrize("text", OTHER_CODES)
def test_a_key_after_a_character_set_or_private_code_is_masked(pipe, text):
    out = pipe.mask_text(text)[0]
    assert AWS[4:] not in out and GH not in out
    assert out.count(ESC) == text.count(ESC)


@pytest.mark.parametrize("text", OTHER_CODES)
def test_a_key_after_a_character_set_or_private_code_is_masked_in_app_bytes(pipe, text):
    out = protobuf.rewrite(_f(1, text), lambda t: pipe.mask_text(t)[0]) or _f(1, text)
    assert AWS[4:].encode() not in out and GH.encode() not in out
