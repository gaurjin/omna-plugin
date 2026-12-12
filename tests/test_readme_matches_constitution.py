"""Item 62: README lines that disagreed with the Constitution (2026-12-12 read)."""
from pathlib import Path

README = (Path(__file__).resolve().parents[1] / "README.md").read_text()

WRONG = [
    "Same compiled engine as the Omna Mac app",          # Mac app is retired
    "native\nOmna Mac app",                               # same
    "Omna counts installs and uninstalls (a random id",   # also a daily count
    "receipted as `passthrough-security-check`",          # background traffic: no record
    "tunnelled through untouched, still receipted",       # bypass: no record
    "tunnels it through untouched (still receipted",
    "Lifelike stand-ins (browsers)** (menu bar",          # one Restore switch for every app
    "Show real details in AI replies (browsers)** (menu bar",
    "It is scoped to the browser on purpose",
    "the plugin steps aside and lets the\nextension handle the browser reply",
    "masking still happens either way",
    "unless the system door is also on",
    "while the system door is also on",
    "is answered with `400 omna_refused` and never forwarded",  # only a secret that can't be hidden
    "An upload form that cannot be read is refused",
    "is refused when a piece cannot be checked on its own",
    "793 tests",
    "upload is refused — it fails, it never goes unmasked",
]


def test_24_uninstall_doc_matches_what_uninstall_does():
    doc = (Path(__file__).resolve().parents[1] / "docs" / "uninstall.md").read_text()
    assert "omna-receipts" not in doc          # the code never makes that copy
    assert "Homebrew cannot remove the keys" not in doc


def test_24_bypass_is_described_as_no_record_everywhere():
    root = Path(__file__).resolve().parents[1]
    for f in ["docs/certificate-trust.md", "src/omna_plugin/cli.py", "README.md"]:
        assert "still receipted" not in (root / f).read_text(), f


def test_62_no_line_that_disagrees_with_the_constitution():
    present = [w for w in WRONG if w in README]
    assert present == []
