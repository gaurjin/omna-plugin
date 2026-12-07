# Contributing to Omna

Thanks for helping improve Omna! Documentation, examples, tests, and code contributions are welcome.

## Pick an issue

Start with an available issue labelled `good first issue`. Read its description and completion criteria, and check the assignee and comments to see whether someone is already working on it. Browse the [good first issues](https://github.com/gaurjin/omna-plugin/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22).

Comment on the issue to claim it. Once a maintainer assigns it to you, you can start working. For typos and small documentation fixes, you can open a pull request directly.

Ask questions about your contribution in the issue itself. For broader conversation, use [GitHub Discussions](https://github.com/gaurjin/omna-plugin/discussions).

### Issue labels

Use these labels to find work that matches your experience and interests. Check the issue's assignee and comments to confirm it is available.

| Label | Meaning |
| --- | --- |
| `good first issue` | Suitable for newcomers |
| `first-timers-only` | Intended for first-time contributors |
| `help wanted` | Extra help is welcome |
| `docs` / `documentation` | Documentation work |
| `examples` | Example-writing work |
| `tests` | Test-writing work |

## Use fake values only

All examples and test data must be invented. This includes text, screenshots, logs, and command output shared in issues or pull requests. Use values such as `demo@example.com` and `212-555-0199` for examples. Keep real secrets, email addresses, and personal data out of contributions.

For security reports, follow the reporting instructions in [SECURITY.md](SECURITY.md).

## Prepare your environment

For documentation-only changes, you can edit and preview Markdown on any operating system. Runtime setup is optional for those changes.

To run Omna and its tests, use macOS on Apple Silicon or Linux on x86_64 or aarch64. Windows users can use Ubuntu through Windows Subsystem for Linux (WSL). The masking engine currently provides builds for these macOS and Linux platforms. See the [README's platform limits](README.md#honest-limits-v1).

Install Git and uv before continuing. You can install uv using its standalone installer or through pip if Python and pip are already available. Windows contributors using WSL should install these tools inside Ubuntu. During project setup, uv can download Python 3.12. Follow the [uv installation instructions](https://docs.astral.sh/uv/getting-started/installation/).

### Windows with WSL

If you already have Ubuntu running in WSL, open it and continue with the Linux commands below. Otherwise, open PowerShell as Administrator and run the following command.

```powershell
wsl --install -d Ubuntu
```

Restart Windows if prompted, then open Ubuntu and complete its username and password setup. For Windows requirements and troubleshooting, see [Microsoft's WSL installation guide](https://learn.microsoft.com/en-us/windows/wsl/install).

Run the following commands inside Ubuntu to install Git and curl.

```sh
sudo apt update
sudo apt install git curl
```

Install uv inside Ubuntu using its Linux installation instructions linked above. Open a new Ubuntu terminal if needed for `uv` to become available.

Run the remaining development commands inside Ubuntu. Keep your clone in a Linux directory such as `~/src/omna-plugin` for better filesystem performance. See [Microsoft's WSL filesystem guidance](https://learn.microsoft.com/en-us/windows/wsl/filesystems).

## Fork and create a branch

1. Click **Fork** on the [Omna repository](https://github.com/gaurjin/omna-plugin) to create a copy under your GitHub account.
2. Clone your fork. Replace `YOUR-USERNAME` with your GitHub username.

```sh
git clone https://github.com/YOUR-USERNAME/omna-plugin.git
cd omna-plugin
git remote add upstream https://github.com/gaurjin/omna-plugin.git
```

3. Create a branch for your contribution. Any short, descriptive name works. Replace the example below with a name for your change.

```sh
git switch -c docs/issue-14-contributing-guide
```

`origin` points to your fork, where you will push your branch. `upstream` points to the original Omna repository.

## Install and try Omna

From the repository directory, create a virtual environment and install the project with its development dependencies.

```sh
uv venv --python 3.12 .venv
uv pip install -p .venv/bin/python -e '.[dev]'
```

The `-e` option installs the project in editable mode, so changes to the source take effect without reinstalling. The `dev` extra includes the test tools. These commands follow the [README's development setup](README.md#development).

Try masking invented values locally.

```sh
.venv/bin/omna mask "email demo@example.com, phone 212-555-0199"
```

Expected output follows.

```text
email [EMAIL_1], phone [PHONE_1]
```

## Check your changes

- For documentation-only changes, preview the rendered Markdown and check the links.
- For code changes, add or update a test for the changed behavior and run the test suite from the repository directory. Check that existing tests still pass and fix any failures introduced by your change.

```sh
.venv/bin/pytest -q
```

If tests fail, include the failing test names and relevant output in your PR. Mention whether you can reproduce the failures before your changes. Keep all shared output free of real secrets and personal data.

## Open a pull request

Review your changes with `git diff`, stage the files you changed with `git add`, and commit them. A plain commit message or PR title such as `Add a contributor guide (#14)` works well. A `docs:` prefix is also welcome.

Push your branch to your fork, replacing the example branch name with your own.

```sh
git push -u origin docs/issue-14-contributing-guide
```

On GitHub, open a pull request from your fork's branch to `main` in `gaurjin/omna-plugin`. In the description, explain what changed and how you checked it.

If your PR completes an issue, include `Closes #14`, `Fixes #14`, or `Resolves #14` in the PR description, replacing `14` with the issue number. Include the space before `#`. GitHub will close the linked issue when the PR is merged into `main`. For partial work, reference the issue with `Related to #14`.

### Before requesting review

- [ ] The PR addresses one concern and meets the issue's completion criteria, where applicable.
- [ ] The PR description links the issue, where applicable, and explains the change and checks performed.
- [ ] All examples and shared output use invented values only.
- [ ] Documentation changes have been previewed and their links checked.
- [ ] For code changes, tests have been added or updated and `.venv/bin/pytest -q` passes. Any failures already present before the change are documented in the PR.

For a documentation-only PR, Markdown and link checks are sufficient.

Reply to review comments and push any requested updates to the same branch. They will appear in the existing pull request.
