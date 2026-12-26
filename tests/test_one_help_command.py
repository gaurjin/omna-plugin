"""One help command (owner, 2026-12-25).

There were three ways to ask for help and two looked like code: `omna help`,
`omna --help` (the same 9 commands in a technical look) and
`omna --help --all`; `omna help all` said "unknown command". Now people see
only `omna help` (the 9 main commands) and `omna help all` (every command).
`--help` keeps working and prints those same screens, but nothing Omna prints
names it.
"""
import re
from pathlib import Path

import pytest

from omna_plugin import cli

NINE = ['omna status', 'omna report', 'omna log', 'omna allow "WORD"', 'omna mask-always "WORD"',
        'omna smart on|off', 'omna stop', 'omna start -d', 'omna uninstall']


def _out(capsys, *args) -> str:
    try:
        assert cli.main(list(args)) == 0
    except SystemExit as e:
        assert e.code == 0
    return capsys.readouterr()[0]


def test_help_shows_the_nine_main_commands_and_points_at_help_all(capsys):
    out = _out(capsys, "help")
    assert [c for c, _ in cli.MAIN_COMMANDS] == NINE
    shown = [ln.strip() for ln in out.splitlines() if ln.startswith("      omna ")]
    assert shown == [f"{c:<25}{what}" for c, what in cli.MAIN_COMMANDS]
    assert out.strip().splitlines()[-1] == "      Every command:  omna help all"


@pytest.mark.parametrize("args", [("--help",), ("-h",), ()])
def test_the_old_ways_print_the_same_screen_as_help(capsys, args):
    assert _out(capsys, *args) == _out(capsys, "help")


def test_help_all_shows_every_command(capsys):
    out = _out(capsys, "help", "all")
    listed = re.findall(r"^      omna ([a-z][a-z-]+)", out, re.M)
    assert sorted(listed) == sorted(cli.all_commands()) and len(listed) > 30
    for old in (("--help", "--all"), ("help", "--all"), ("-h", "--all")):
        assert _out(capsys, *old) == out


def test_help_for_one_command(capsys):
    out = _out(capsys, "help", "status")
    assert "--details" in out and out == _out(capsys, "status", "--help")


def test_nothing_omna_prints_names_dash_dash_help(capsys):
    screens = [_out(capsys, "help"), _out(capsys, "help", "all")]
    screens += [_out(capsys, "help", c) for c in cli.all_commands()]
    assert cli.main(["statsu"]) == 2
    screens.append("".join(capsys.readouterr()))
    for s in screens:
        assert "--help" not in s and "-h," not in s and "[-h]" not in s, s[:300]
    # ...and no message in the code or the install line names it either.
    root = Path(cli.__file__).parent
    for f in [*root.rglob("*.py"), root.parents[1] / "install.sh"]:
        assert "omna --help" not in f.read_text(encoding="utf-8"), f.name
