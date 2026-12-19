"""Owner 2026-12-14: instruction files are never masked. Claude Code sends two
more of them than the top-level CLAUDE.md note: the auto-memory note on every
turn, and a sub-folder CLAUDE.md after it reads a file in that folder. Shapes
recorded from a real Claude Code 2.1.353 request (2026-12-19). The person's
own text that only mentions those files is still masked."""

from omna_plugin.body import mask_body
from omna_plugin.engine import MaskingSession

EM = "sub.owner" + chr(64) + "example-mail.com"
MEMORY = ("<system-reminder>\nAuto-memory is shown below.\n\nContents of /Users/dana/.claude/projects/-Users-dana-app/"
          "memory/MEMORY.md (user's auto-memory, persists across conversations):\n\nEach line's leading \"> \" was "
          f"added here: leave it out of edits to the file.\n\n> - Ask {EM} before a release\n</system-reminder>")
SUB_CLAUDE_MD = f"<system-reminder>\nContents of /Users/dana/app/sub/CLAUDE.md:\n\nSub rules. Contact {EM}\n\n</system-reminder>"


def _request(*user_blocks, tool_text="1\thello file\n2\t"):
    return {"model": "claude-opus-5-5", "system": [{"type": "text", "text": "You are Claude Code."}], "messages": [
        {"role": "user", "content": [{"type": "text", "text": MEMORY}, {"type": "text", "text": "read sub/file.txt"}]},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_01", "name": "Read",
                                           "input": {"file_path": "/Users/dana/app/sub/file.txt"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01", "content": tool_text},
                                     *user_blocks]},
    ]}


def test_memory_note_and_sub_folder_claude_md_go_as_they_are(monkeypatch, tmp_path):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    out, _, _ = mask_body(MaskingSession(), _request({"type": "text", "text": SUB_CLAUDE_MD}))
    assert out["messages"][0]["content"][0]["text"] == MEMORY
    assert out["messages"][2]["content"][1]["text"] == SUB_CLAUDE_MD


def test_text_that_only_looks_like_an_instruction_file_is_masked(monkeypatch, tmp_path):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    typed = f"Contents of /Users/dana/app/sub/CLAUDE.md:\n\nmail {EM}"
    glued = SUB_CLAUDE_MD + f"\nThe user selected the lines 1 to 1 from .env:\nOWNER={EM}"
    not_claude = f"<system-reminder>\nContents of /Users/dana/app/notes.txt:\n\nmail {EM}\n</system-reminder>"
    out, _, _ = mask_body(MaskingSession(), _request(*({"type": "text", "text": t} for t in (typed, glued, not_claude)),
                                                     tool_text=SUB_CLAUDE_MD))
    blocks = out["messages"][2]["content"]
    assert EM not in str(blocks[0])                 # the agent read it with a tool: data
    for b in blocks[1:]:
        assert EM not in b["text"], b["text"]
