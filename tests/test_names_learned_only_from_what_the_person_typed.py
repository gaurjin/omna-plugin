"""Owner 2026-12-12 (Claude's tool name hidden as a person): a name the smart
model GUESSES in text the person did not type (a tool result, the AI's own
tool call, the system prompt, the tool list) is hidden where it is caught but
never remembered, so it cannot spread into the rest of the chat."""
import pytest

from omna_plugin import engine
from omna_plugin.pipeline import MaskingSession, Pipeline

NAME = "Zeph" + "yr Quill" + "feather"


@pytest.fixture
def restore_on(tmp_path, monkeypatch):
    """Spreading into the agent's commands needs Restore on reply ON: only
    then can Omna have put the real value back."""
    from omna_plugin.policy import Policy
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    pol = Policy()
    pol.restore_browser = True
    pol.save()


def body(later_text):
    return {"model": "m", "system": [{"type": "text", "text": "You are an agent."}],
            "messages": [
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t2", "name": "Bash",
                                                   "input": {"command": later_text}}]}]}


def command(out):
    return out["messages"][0]["content"][0]["input"]["command"]


def test_a_name_first_seen_outside_the_chat_box_does_not_spread():
    p = Pipeline(MaskingSession())
    with engine.learn_names(False):
        p.session._stable_token("PERSON", NAME)
    out, _ = p.mask_json(body("echo " + NAME), careful=True)
    assert command(out) == "echo " + NAME


def test_a_name_the_person_typed_still_spreads(restore_on):
    p = Pipeline(MaskingSession())
    p.session._stable_token("PERSON", NAME)
    out, _ = p.mask_json(body("echo " + NAME), careful=True)
    assert NAME not in command(out)


def test_a_guessed_name_the_person_later_types_spreads(restore_on):
    p = Pipeline(MaskingSession())
    with engine.learn_names(False):
        p.session._stable_token("PERSON", NAME)
    p.session._stable_token("PERSON", NAME)      # now the person typed it
    out, _ = p.mask_json(body("echo " + NAME), careful=True)
    assert NAME not in command(out)
