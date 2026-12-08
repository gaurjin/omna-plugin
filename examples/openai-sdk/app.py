"""Tiny OpenAI SDK app that sends one prompt through the local Omna proxy.

Start Omna first (`omna start -d`). The SDK reads OPENAI_API_KEY and
OPENAI_BASE_URL from the environment, so no proxy code is needed here.
Every value in the prompt is invented.
"""
import os
from pathlib import Path

from openai import OpenAI

# Read .env next to this file, if there is one. Variables already set win.
env_file = Path(__file__).with_name(".env")
if env_file.exists():
    for line in env_file.read_text().splitlines():
        name, sep, value = line.partition("=")
        if sep and not name.lstrip().startswith("#"):
            os.environ.setdefault(name.strip(), value.strip())

# Fall back to Omna's address so the prompt never goes straight to the provider.
os.environ.setdefault("OPENAI_BASE_URL", "http://127.0.0.1:7788/v1")

PROMPT = (
    "Repeat this line back to me, then add one short sentence about it: "
    "email jane.doe@example.com, key AKIAIOSFODNN7EXAMPLE"
)

client = OpenAI()  # picks up OPENAI_API_KEY and OPENAI_BASE_URL
print(f"Sending one prompt through {client.base_url}")
reply = client.chat.completions.create(
    model=os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
    messages=[{"role": "user", "content": PROMPT}],
)
print(reply.choices[0].message.content)
