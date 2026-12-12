"""A tool_reference block names a tool Claude searched for (tool search). The
name is an identifier the API matches against the tool list; Omna must never
change it (owner golden rule: mask only what the person adds). A session broke
when "mcp__claude-artifacts__create_from_type" went out with its first word
swapped for a person stand-in, and every later request got a 400.
"""

import pytest

from omna_plugin.body import mask_body
from omna_plugin.engine import MaskingSession

NAME = "mcp__claude-artifacts__create_from_type"


@pytest.fixture
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return MaskingSession()


def body():
    return {
        "model": "claude-sonnet-5",
        "messages": [
            {"role": "user", "content": "hello"},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "ToolSearch", "input": {"query": "artifact"}}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": [
                    {"type": "tool_reference", "tool_name": NAME}]}]},
        ],
    }


def test_tool_reference_name_is_untouched(session):
    masked, _, _ = mask_body(session, body())
    ref = masked["messages"][2]["content"][0]["content"][0]
    assert ref["tool_name"] == NAME
