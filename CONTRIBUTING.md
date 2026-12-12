# Contributing to Omna

Thank you for helping build Omna, the privacy and proof layer for AI. Omna is a small local proxy that
masks secrets and personal data before they reach an AI provider. Small changes are very welcome:
a test, a docs page, an example or a bug fix.

## Quick start (about 5 minutes)

You need macOS (Apple Silicon) or Linux, Python 3.12 and [uv](https://docs.astral.sh/uv/).
On Windows, use WSL.

```sh
# 1. Fork this repo on GitHub, then clone your fork
git clone https://github.com/<your-username>/omna-plugin.git
cd omna-plugin

# 2. Install Omna and the test tools into a local .venv
uv venv -p 3.12 .venv
uv pip install -p .venv/bin/python -e '.[dev]'

# 3. Run the tests (about 1,700 tests, under 2 minutes, no network needed)
.venv/bin/pytest -q

# Run one file or one test while you work
.venv/bin/pytest -q tests/test_cli.py
.venv/bin/pytest -q tests/test_cli.py -k version
```

Some tests only run on a Mac (Keychain, menu bar, Apple Vision) and are skipped on Linux.
That is expected.

To try the proxy itself: `.venv/bin/omna start`, then in another terminal
`ANTHROPIC_BASE_URL=http://127.0.0.1:7788 claude`. You don't need `omna init` to contribute,
and it changes settings on your machine, so skip it unless an issue asks for it.

## What you can change, and what lives elsewhere

| Part | Where | Open to contributions? |
|---|---|---|
| Proxy, CLI, receipts, reports, tool wiring | `src/omna_plugin/` | Yes (MIT) |
| Tests | `tests/` | Yes |
| Docs and examples | `docs/`, `examples/`, `README.md` | Yes |
| Detection engine (what counts as a name, key, ID) | the `omna-pii-mask` wheel | No, it is closed source |

If Omna misses a value (a key format, an ID, an address), you can't fix the engine here. Please
open a bug with the exact text, using invented values, or add a test that shows the miss and
mark it `@pytest.mark.xfail(reason="engine misses ...")`. Both help a lot.

## How to take part

1. Pick an open issue labelled **good first issue** or **help wanted**, and comment to claim it.
   One claimed issue at a time. If there is no pull request after 24 hours, the issue is open
   for someone else.
2. Fork the repo and work on a branch in your fork.
3. Use invented values only, in code, tests, docs and screenshots. Never real keys, emails,
   names or any personal data.
4. Open a pull request that links the issue (`Closes #123`) and fill in the checklist.
5. The **Tests** check runs on every pull request. Please make it green before asking for review.

During Mission Weekend (Dec 11-13, 2026) every pull request gets a review within 24 hours.
Prizes and the leaderboard: https://github.com/gaurjin/omna-plugin/issues/46

## Questions

Ask in [GitHub Discussions](https://github.com/gaurjin/omna-plugin/discussions). Please report
security problems privately, as [SECURITY.md](SECURITY.md) explains.

By contributing you agree that your contribution is licensed under the MIT License, and you agree
to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
