"""Tiny Anthropic SDK app that talks to Claude through a local Omna proxy.

Run `omna start -d` first. The SDK reads ANTHROPIC_BASE_URL, so every request
goes to Omna, which masks secrets and personal data before it leaves your machine.
"""
import os

import anthropic

# Load values from a local .env file if python-dotenv is installed (optional).
try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

client = anthropic.Anthropic(
    base_url=os.environ.get("ANTHROPIC_BASE_URL", "http://127.0.0.1:7788"),
    api_key=os.environ["ANTHROPIC_API_KEY"],
)

# A made-up email address: Omna should replace it with a token like [EMAIL_1]
# before the model sees it, then put it back in the reply you read.
prompt = "Write one friendly sentence asking jane.doe@example.com to review the report."

message = client.messages.create(
    model=os.environ.get("ANTHROPIC_MODEL", "claude-3-5-haiku-latest"),
    max_tokens=100,
    messages=[{"role": "user", "content": prompt}],
)
print(message.content[0].text)
