"""Rebuild 2026-12-07 (owner decisions 5-7, 21): the list of hidden values is
for the CURRENT SESSION only.

Kept across Omna's own restart (a settings change, an update); emptied on
Quit (`omna stop`), reinstall (`omna init`), uninstall, and after the Mac was
shut down, restarted or crashed (its start time changed). The old forever-list
(2,224 values on the owner's Mac) is wiped by the upgrade.
"""
import json
import types

from omna_plugin import cli, config
from omna_plugin.engine import MaskingSession

EMAIL = "tobias.lindqvist" + "@" + "fjordline.se"


def _hide(session) -> str:
    out = session.mask_text(f"mail {EMAIL}")
    token = out.masked.split("mail ", 1)[1]
    assert token != EMAIL and session.lookup(token) == EMAIL
    return token


def test_omnas_own_restart_keeps_the_list(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    token = _hide(MaskingSession())
    assert MaskingSession().lookup(token) == EMAIL          # a new copy, same Mac start


def test_a_value_hidden_before_quit_is_not_known_after_quit_and_start(tmp_path, monkeypatch):
    # Its own home AND its own port: on 7788 a real running Omna made `stop`
    # fail, and with only OMNA_HOME moved, stop edits the real
    # ~/.claude/settings.json (CLAUDE.local.md trap, 2026-12-07/08).
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / ".omna"))
    token = _hide(MaskingSession())
    config.pid_path().write_text("0")                       # `omna stop` with nothing left to kill
    assert cli.cmd_stop(types.SimpleNamespace(port=18797)) == 0
    fresh = MaskingSession()
    assert fresh.lookup(token) is None
    assert fresh.mask_known(f"again {EMAIL}").masked == f"again {EMAIL}"   # not hidden again from memory


def test_a_mac_restart_empties_the_list(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    token = _hide(MaskingSession())
    monkeypatch.setattr(config, "_BOOT", ["1999999999"])   # the Mac started again since
    assert MaskingSession().lookup(token) is None
    assert not config.registry_path().exists()


def test_the_old_forever_list_is_wiped_by_the_upgrade(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    config.ensure_home()
    # A list written by 1.8: no start-time stamp.
    config.registry_path().write_text(json.dumps({"tokens": {"[EMAIL_1]": f"EMAIL\x00{EMAIL}"}, "counters": {"EMAIL": 1}}))
    s = MaskingSession()
    assert s.registry_size == 0 and not config.registry_path().exists()


def test_reinstall_empties_the_list(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    token = _hide(MaskingSession())
    assert config.end_session()                              # what `omna init` runs first
    assert MaskingSession().lookup(token) is None
