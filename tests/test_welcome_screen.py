"""The welcome screen after install (owner approved 2026-12-25).

``fixtures/welcome_screen_approved.txt`` is the approved screen as plain text
(the owner's preview run with PLAIN=1). The words, their order and the spacing
must stay exactly that; a change needs the owner's yes first.
"""
import io
import re
from pathlib import Path

from omna_plugin import cli, welcome

APPROVED = (Path(__file__).parent / "fixtures" / "welcome_screen_approved.txt").read_text(encoding="utf-8")
TODO = APPROVED[APPROVED.index("  Two things to do once"):APPROVED.index("  Next step")]


class Screen(io.StringIO):
    def isatty(self):
        return True


def _show(out=None, **kw) -> str:
    out = out or io.StringIO()
    welcome.show(cli.MAIN_COMMANDS, **kw, out=out)
    return out.getvalue()


def test_saved_to_a_file_it_is_the_approved_screen_line_for_line_with_no_colour_codes():
    text = _show(chrome=True, claude_code=True)
    assert text == APPROVED
    assert "\033" not in text and "\r" not in text


def test_on_a_screen_the_words_are_the_same_with_colours_and_moving_numbers(monkeypatch):
    monkeypatch.delenv("PLAIN", raising=False)
    waits = []
    monkeypatch.setattr(welcome.time, "sleep", waits.append)
    raw = _show(Screen(), chrome=True, claude_code=True)
    assert "\033[1m" in raw and "\033[32m" in raw and "\033[36m" in raw and "\033[4m" in raw
    assert "\r      Hides \033[1m680\033[0m kinds of secrets" in raw       # the number runs up...
    seen = "\n".join(line.rsplit("\r", 1)[-1] for line in re.sub(r"\033\[\d+m", "", raw).split("\n"))
    assert seen == APPROVED                                                 # ...and ends on the approved words
    assert waits


def test_plain_when_asked_even_on_a_screen(monkeypatch):
    monkeypatch.setenv("PLAIN", "1")
    assert _show(Screen(), chrome=True, claude_code=True) == APPROVED


def test_things_to_do_once_show_only_when_they_apply():
    assert _show() == APPROVED.replace(TODO, "")
    one = _show(chrome=True)
    assert "  One thing to do once\n      1. Quit Chrome and open it again.\n\n" in one
    assert "Claude Code windows" not in one and "Two things" not in one


def test_the_commands_are_the_same_list_omna_help_prints(capsys):
    assert cli.main(["help"]) == 0
    help_rows = [ln.strip() for ln in capsys.readouterr()[0].splitlines() if ln.startswith("      omna ")]
    start = APPROVED.index("  Commands you will use")
    welcome_rows = [ln.strip() for ln in APPROVED[start:].splitlines() if ln.startswith("      omna ")]
    assert welcome_rows == help_rows and len(help_rows) == 9


def test_a_new_terminal_window_is_said_only_when_needed():
    assert "new Terminal window" not in _show()
    assert "See this list again:  omna help   (open a new Terminal window first)\n" in _show(new_window=True)


def test_off_a_mac_it_says_only_what_is_true_there():
    text = _show(mac=False)
    assert "Protected now\n      Claude Code and the other coding tools Omna found on this computer\n" in text
    assert "Mac" not in text and "Desktop AI apps" not in text and "Cmd" not in text


def test_no_line_is_wider_than_80_characters():
    for text in (_show(chrome=True, claude_code=True, new_window=True), _show(mac=False), _show(smart=True)):
        assert max(len(ln) for ln in text.splitlines()) <= 80


def test_smart_masking_that_is_on_is_never_called_off():
    # Code review 2026-12-25: an update of a Mac with smart masking on said "OFF".
    text = _show(smart=True)
    assert "Smart masking is OFF" not in text
    assert "  ✓ Smart masking is ON\n" in text and "         Turn it off:  omna smart off\n" in text
    assert "2. OpenAI privacy filter:  OFF" in text and "omna privacy-filter on\n" in text
    both = _show(smart=True, privacy_filter=True)
    assert "2. OpenAI privacy filter:  ON\n" in both and "OFF" not in both
    assert _show(smart=False) == _show()                # off: the approved screen


def test_people_see_omna_chrome_extension_never_our_internal_name():
    # Owner 2026-12-25: "Omna for Chrome" is internal; the public sees "Omna Chrome extension".
    import ast

    import omna_plugin

    root = Path(omna_plugin.__file__).parent
    for f in [*root.rglob("*.py")]:
        tree = ast.parse(f.read_text(encoding="utf-8"))
        docs = {id(n.body[0].value) for n in ast.walk(tree)
                if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and n.body and isinstance(n.body[0], ast.Expr)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
                assert "Omna for Chrome" not in n.value or n.value.startswith("#!/bin/sh"), f"{f.name}:{n.lineno}"
    for name in ("install.sh", "README.md"):
        assert "Omna for Chrome" not in (root.parents[1] / name).read_text(encoding="utf-8"), name
