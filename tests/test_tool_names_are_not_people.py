"""Owner 2026-12-12: Claude's own tool names (ToolSearch, Workflow …) were masked
as people. Cause: the smart model guessed "ToolSearch" was a name ONCE, shape.fits
said yes (a capital, not a dictionary word), so Omna remembered it and hid it in
every later request — even the AI's own tool calls. Golden rule: only what the
person or agent adds is masked, never the AI's own words."""
import pytest

from omna_plugin import shape

TOOL_NAMES = ["ToolSearch", "Workflow", "Skill", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode", "WebFetch",
              "WebSearch", "NotebookEdit", "ReportFindings", "SendUserFile", "ScheduleWakeup", "ListAgents",
              "ReadNotifications", "PushNotification", "EndConversation", "RemoteTrigger", "TaskStop", "CronCreate",
              "Monitor", "Agent", "Bash", "Read", "Edit", "Write", "Glob", "Grep", "LSP", "TodoWrite",
              "mcp__claude-artifacts__guide", "mcp__easel__chart"]
CODE_WORDS = ["IDENT_KEYS", "NO_PROXY", "API_KEY", "getUserName", "snakeCase", "HttpClient"]
REAL_NAMES = ["Priya Sharma", "Maria Lopez", "John Smith", "maria_lopez", "James O'Connor", "Hera", "McDonald",
              "DeShawn", "Vikram"]


@pytest.fixture(autouse=True)
def word_lists(monkeypatch):
    monkeypatch.setattr(shape, "_COMMON", frozenset("smith page tool search".split()) | shape._EXTRA_COMMON)
    monkeypatch.setattr(shape, "_NAMES", frozenset("maria john priya page".split()))


@pytest.mark.parametrize("v", TOOL_NAMES + CODE_WORDS)
def test_a_tool_name_or_code_word_is_not_a_person(v):
    assert not shape.fits("PERSON", v)       # never spreads to other text
    assert shape.junk("PERSON", v)           # and a copy already in the list is dropped on load


@pytest.mark.parametrize("v", REAL_NAMES)
def test_real_names_still_spread(v):
    assert shape.fits("PERSON", v) and not shape.junk("PERSON", v)


@pytest.mark.parametrize("v", ["test_never_touch_names", "close_real_values", "never_touch_names"])
def test_a_long_snake_case_word_is_not_a_user_name(v):
    assert not shape.fits("PERSON", v)


def test_the_smart_model_cannot_catch_a_tool_name_even_once():
    from omna_plugin.engine import _tool_name_catch
    assert _tool_name_catch("select:ToolSearch now", 7, 17, "PERSON")
    assert not _tool_name_catch("call MariaFilter now", 5, 10, "PERSON")


def test_only_the_first_word_of_a_tool_name_caught_is_still_dropped():
    # the other session's screenshot: "mcp" in mcp__claude-artifacts__guide was scrambled
    from omna_plugin.engine import _tool_name_catch
    t = "call mcp__claude-artifacts__guide now"
    assert _tool_name_catch(t, 5, 8, "PERSON")
    t = 'name: "ToolSearch" and more'
    assert _tool_name_catch(t, 7, 11, "PERSON")          # "Tool" of ToolSearch
    assert not _tool_name_catch("call MariaFilter now", 5, 10, "PERSON")
    assert not _tool_name_catch("ask Maria about it", 4, 9, "PERSON")


@pytest.mark.parametrize("v", ["JohnSmith", "JOHN_SMITH", "MariaLopez"])
def test_a_name_written_as_one_camel_word_still_spreads(v):
    assert shape.fits("PERSON", v) and not shape.junk("PERSON", v)


def test_an_ai_product_name_followed_by_a_word_is_not_a_person():
    # owner 2026-[GOV_ID_11]: the folder "Claude Duet" was hidden as a person ("Claude" is also a first name)
    from omna_plugin import shape
    for v in ("Claude Duet", "Claude Code", "Gemini Diagnose", "Muse Pro", "Cursor Tab", "Copilot Chat", "Grok Imagine"):
        assert not shape.fits("PERSON", v), v
    assert shape.fits("PERSON", "Claudia Smith")              # a real name is still a name


def test_an_ai_product_name_is_not_hidden_by_the_fast_rules_either():
    # owner 2026-[GOV_ID_11]: the fast name rule (L1), not only the smart model, hid the folder "[PERSON_594]"
    from omna_plugin.pipeline import MaskingSession, Pipeline
    p = Pipeline(MaskingSession())
    for t in ("I used [PERSON_594] today", "[PERSON_594]\tDataset\tViral 1.png", "Gemini Diagnose  Muse Pro"):
        assert p.mask_text(t)[0] == t, t
