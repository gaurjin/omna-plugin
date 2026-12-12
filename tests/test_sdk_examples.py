"""Run both example apps offline and check the URL each client sees at startup."""

import os
import runpy
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
REPLY = "Offline example reply"


@pytest.fixture
def run_example(tmp_path, monkeypatch, capsys):
    def run(provider, sdk, override):
        # Copy only the script so neither app can load a contributor's .env.
        app = tmp_path / "app.py"
        shutil.copyfile(EXAMPLES / f"{provider}-sdk" / "app.py", app)
        monkeypatch.setitem(sys.modules, "dotenv", None)
        monkeypatch.setitem(sys.modules, provider, sdk)
        env = {f"{provider.upper()}_API_KEY": "not-a-real-key"}
        if override:
            env[f"{provider.upper()}_BASE_URL"] = override
        monkeypatch.setattr(os, "environ", env)

        runpy.run_path(str(app), run_name="__main__")
        assert REPLY in capsys.readouterr().out.splitlines()

    return run


def assert_one_prompt(create):
    create.assert_called_once()
    (message,) = create.call_args.kwargs["messages"]
    assert message["role"] == "user"
    assert message["content"].strip()


@pytest.mark.parametrize("override", [None, "http://127.0.0.1:8788/v1"])
def test_openai_example(run_example, override):
    client = Mock()
    create = client.chat.completions.create
    create.return_value.choices = [SimpleNamespace(message=SimpleNamespace(content=REPLY))]

    def openai():
        client.base_url = os.environ["OPENAI_BASE_URL"]
        return client

    run_example("openai", SimpleNamespace(OpenAI=openai), override)
    assert client.base_url == (override or "http://127.0.0.1:7788/v1")
    assert_one_prompt(create)


@pytest.mark.parametrize("override", [None, "http://127.0.0.1:8788"])
def test_anthropic_example(run_example, override):
    sdk = Mock()
    create = sdk.Anthropic.return_value.messages.create
    create.return_value.content = [SimpleNamespace(text=REPLY)]

    run_example("anthropic", sdk, override)
    sdk.Anthropic.assert_called_once()
    assert sdk.Anthropic.call_args.kwargs["base_url"] == (override or "http://127.0.0.1:7788")
    assert_one_prompt(create)
