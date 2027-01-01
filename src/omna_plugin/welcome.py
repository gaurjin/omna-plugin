"""The welcome screen after install.

The owner approved this screen on 2026-12-25: its words, order, spacing,
colours and the numbers that run up. ``tests/fixtures/welcome_screen_approved.txt``
is that screen as plain text; a test compares the two line for line, so a
change here needs the owner's yes first.

Colours and movement only on a real screen: saved to a file or piped, it is
plain text (``PLAIN=1`` forces that).
"""

from __future__ import annotations

import sys
import time

from . import screen

CHROME_LINK = "https://chromewebstore.google.com/detail/omna/nnkjconloimokalfdghmhifcangdbmnc"


def show(commands, *, mac: bool = True, restart: bool = False,
         new_window: bool = False, smart: bool = False, privacy_filter: bool = False, out=None) -> None:
    """``commands``: the 9 main commands, the same list `omna help` prints.
    ``restart``: say that open AI apps and browsers need a restart.
    ``new_window``: this Terminal window cannot find `omna` yet.
    ``smart`` / ``privacy_filter``: already on (an update): never call them off."""
    out = out or sys.stdout
    computer = "Mac" if mac else "computer"
    fancy = screen.fancy(out)
    B, G, C, _, _, U, D, R = screen.colours(fancy)

    def say(text: str = "", wait: float = 0) -> None:
        out.write(text + "\n")
        if fancy and wait:
            out.flush()
            time.sleep(wait)

    def count(before: str, end: int, step: int, after: str) -> None:
        if fancy:                                   # the number runs up to ``end``
            for n in range(0, end, step):
                out.write(f"\r{before}{B}{n}{R}{after}")
                out.flush()
                time.sleep(0.02)
            out.write("\r")
        say(f"{before}{B}{end}{R}{after}")

    say()
    say(f"  {B}Welcome to Omna.{R}")
    say("  Mask it. Prove it.")
    say(wait=0.5)

    if mac:
        say(f"  {G}✓{R} {B}Your whole Mac is protected now{R}", 0.2)
        say("      In the Terminal    Claude Code, Codex, aider and other coding tools", 0.2)
        say("      Desktop AI apps    Claude, ChatGPT and others", 0.2)
        say("      Browsers           Chrome, Safari, Edge and others")
    else:
        # No system-wide setup off a Mac: only what is true there.
        say(f"  {G}✓{R} {B}Protected now{R}", 0.2)
        say("      Claude Code and the other coding tools Omna found on this computer")
    say(wait=0.4)

    say(f"  {G}✓{R} {B}Fast masking is ON{R}", 0.2)
    count("      Hides ", 700, 20, " kinds of secrets")
    say("          (API keys, tokens, passwords)")
    count("      and ", 10, 1, " categories of personal IDs")
    say("          (emails, phone numbers, card and bank numbers, government IDs)")
    say("      before any AI sees them.")
    say(wait=0.4)

    if smart:
        say(f"  {G}✓{R} {B}Smart masking is ON{R}")
        say("      Also catches names and addresses written in sentences.")
        say("      Good for work about people: legal, health, HR, clients.")
        say(f"      It has two AI models. Both run on this {computer}.")
        say()
        say(f"      1. Kiji, a small open source model:  {G}ON{R}")
        say(f"         Turn it off:  {C}omna smart off{R}")
        say()
        if privacy_filter:
            say(f"      2. OpenAI privacy filter:  {G}ON{R}")
            say(f"         Turn it off:  {C}omna privacy-filter off{R}")
        else:
            say("      2. OpenAI privacy filter:  OFF. Better at names, but slower.")
            say(f"         Needs a {computer} with 16 GB of memory.")
            say(f"         Turn it on:  {C}omna privacy-filter on{R}")
    else:
        say(f"  {D}○{R} {B}Smart masking is OFF{R}  (optional)")
        say("      Also catches names and addresses written in sentences.")
        say("      Good for work about people: legal, health, HR, clients.")
        say("      For coding: leave it off.")
        say(f"      It has two AI models. Both run on this {computer}.")
        say()
        say("      1. Kiji, a small open source model. Fast.")
        say(f"         Turn it on:  {C}omna smart on{R}")
        say()
        say("      2. OpenAI privacy filter. Better at names, but slower.")
        say(f"         Needs a {computer} with 16 GB of memory.")
        say(f"         Turn on 1 first, then:  {C}omna privacy-filter on{R}")
    say(wait=0.4)

    if restart:     # an app or browser that was open before Omna keeps its old connection
        say(f"  {B}To use Omna, restart your AI apps and browsers.{R}")
        say(wait=0.4)

    say(f"  {B}Next step: add the Omna Chrome extension{R}")
    say("      It masks inside the chat box, before you press Send.")
    say()
    say(f"  {C}{U}{CHROME_LINK}{R}")
    if mac:
        say(f"      {D}(hold Cmd and double-click the link to open it){R}")
    say(wait=0.4)

    say(f"  {B}Commands you will use{R}")
    for command, what in commands:
        say(f"      {C}{command:<25}{R}{what if mac else what.replace('this Mac', 'this computer')}")
    say()
    say(f"      See this list again:  {C}omna help{R}" + ("   (open a new Terminal window first)" if new_window else ""))
    say()
    out.flush()
