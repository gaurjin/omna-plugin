"""Issue 14 (owner 2026-12-08): "Restore on reply" is ONE switch for every app.

Before, the API door (Claude Code, Codex, any tool on 127.0.0.1:7788) always
put real values back, whatever the switch said. Now: switch off (the default)
= the stand-ins stay in the reply; on = real values come back (secrets in tool
calls still follow `omna tool-calls`). These tests run with the REAL switch.
"""

import pytest

from omna_plugin import policy as policy_mod
from omna_plugin.policy import Policy
from tests.test_tool_calls import EMAIL, EMAIL_RE, FORMATS, _request, _split, client  # noqa: F401

pytestmark = pytest.mark.restore_default


def _set(on: bool) -> None:
    p = Policy.load()
    p.restore_browser = on
    p.save()


def test_the_switch_is_off_on_a_new_install(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    assert policy_mod.restore_on() is False
    _set(True)
    assert policy_mod.restore_on() is True
    _set(False)
    assert policy_mod.restore_on() is False


@pytest.mark.parametrize("route,stream", FORMATS)
async def test_switch_off_an_agent_keeps_the_stand_ins(client, route, stream):  # noqa: F811
    _set(False)
    r = await client.post(route, json=_request(route, stream), headers={"anthropic-version": "2023-06-01",
                                                                         "authorization": "Bearer sk-test"})
    tool, text = _split(route, stream, r)
    assert EMAIL not in tool + text
    assert EMAIL_RE.search(text), text


@pytest.mark.parametrize("route,stream", FORMATS)
async def test_switch_on_an_agent_gets_real_values_back(client, route, stream):  # noqa: F811
    _set(True)
    r = await client.post(route, json=_request(route, stream), headers={"anthropic-version": "2023-06-01",
                                                                         "authorization": "Bearer sk-test"})
    _tool, text = _split(route, stream, r)
    assert EMAIL in text
