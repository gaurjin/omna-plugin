"""The OpenAI SDK example (issue 28) stays safe to copy and safe to commit.

Offline checks only. Nothing here imports the openai package or calls a model.
"""

import py_compile
import re
from pathlib import Path

# The API door: config.DEFAULT_HOST and config.DEFAULT_PORT, plus the /v1 the OpenAI SDK needs.
API_DOOR = "http://127.0.0.1:7788/v1"
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "openai-sdk"


def _env() -> dict[str, str]:
    pairs = {}
    for line in (EXAMPLE / ".env.example").read_text().splitlines():
        name, sep, value = line.partition("=")
        if sep and not name.lstrip().startswith("#"):
            pairs[name.strip()] = value.strip()
    return pairs


def test_env_example_points_at_the_api_door():
    assert _env()["OPENAI_BASE_URL"] == API_DOOR


def test_env_example_key_is_plainly_fake():
    key = _env()["OPENAI_API_KEY"]
    assert "EXAMPLE" in key and "not-a-real-key" in key
    # A real OpenAI key has a long unbroken run of letters and digits.
    assert not re.search(r"[A-Za-z0-9]{20,}", key)


def test_app_compiles_and_talks_to_the_same_address(tmp_path):
    app = EXAMPLE / "app.py"
    py_compile.compile(str(app), cfile=str(tmp_path / "app.pyc"), doraise=True)
    source = app.read_text()
    assert API_DOOR in source
    assert "jane.doe@example.com" in source


def test_example_files_use_plain_ascii_and_fake_values():
    for name in (".env.example", "app.py"):
        text = (EXAMPLE / name).read_text()
        assert text.isascii(), name
        assert not re.search(r"sk-[A-Za-z0-9_-]*[A-Za-z0-9]{20,}", text), name
