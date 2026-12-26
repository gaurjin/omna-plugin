"""`omna hosts add/remove` for a custom AI hostname (issue 29).

The hostnames here are invented (`llm.example.com` is under example.com,
which is reserved for documentation). The policy-level tests need nothing but
the standard library; the CLI tests at the bottom run the real `omna` command.
"""

import json
import re

import pytest

from omna_plugin import policy
from omna_plugin.policy import Policy

CUSTOM = "llm.example.com"
BUILT_IN = "chatgpt.com"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))
    return tmp_path


def saved(home):
    return json.loads((home / "policy.json").read_text())


def pac_sends_to_omna(pol, host):
    """What the PAC file decides for `host`, read from the hosts it lists."""
    listed = json.loads(re.search(r"var hosts = (\[.*?\]);", pol.pac(7789)).group(1))
    host = host.lower()
    return any(host == h or host.endswith("." + h) for h in listed)


def decrypted(pol, host, port=443):
    return any(re.search(rx, f"{host}:{port}", re.IGNORECASE) for rx in pol.allow_hosts())


# ------------------------------------------------------------ the example host

def test_the_example_host_is_not_built_in():
    assert CUSTOM not in policy.DEFAULT_HOSTS
    assert BUILT_IN in policy.DEFAULT_HOSTS
    assert not Policy.load().is_ai_host(CUSTOM)


# ------------------------------------------------------------ add, then remove

def test_policy_reflects_add_then_remove(home):
    pol = Policy.load()
    pol.add_host(CUSTOM)
    pol.save()

    pol = Policy.load()
    assert CUSTOM in saved(home)["hosts"]
    assert pol.is_ai_host(CUSTOM)
    assert pac_sends_to_omna(pol, CUSTOM)
    assert decrypted(pol, CUSTOM)

    pol.remove_host(CUSTOM)
    pol.save()

    pol = Policy.load()
    assert CUSTOM not in saved(home)["hosts"]
    assert not pol.is_ai_host(CUSTOM)
    assert not pac_sends_to_omna(pol, CUSTOM)
    assert not decrypted(pol, CUSTOM)
    # A custom host was never built in, so removing it leaves nothing behind.
    assert saved(home)["removed_hosts"] == []
    assert sorted(Policy.load().hosts) == sorted(policy.DEFAULT_HOSTS)


def test_an_added_host_covers_its_subdomains_but_not_look_alikes():
    pol = Policy()
    pol.add_host(CUSTOM)
    assert pol.is_ai_host("chat." + CUSTOM)
    assert pac_sends_to_omna(pol, "chat." + CUSTOM)
    assert decrypted(pol, "chat." + CUSTOM)
    for other in ("example.com", "notllm.example.com", CUSTOM + ".evil.test"):
        assert not pol.is_ai_host(other), other
        assert not pac_sends_to_omna(pol, other), other
        assert not decrypted(pol, other), other


def test_only_port_443_of_an_added_host_is_decrypted():
    pol = Policy()
    pol.add_host(CUSTOM)
    assert decrypted(pol, CUSTOM, 443)
    assert not decrypted(pol, CUSTOM, 8443)


def test_a_host_is_saved_in_lower_case_and_added_once(home):
    pol = Policy.load()
    pol.add_host("  LLM.Example.COM ")
    assert pol.is_ai_host(CUSTOM)          # before any save, too
    pol.add_host(CUSTOM)
    pol.save()
    assert saved(home)["hosts"].count(CUSTOM) == 1
    assert Policy.load().is_ai_host("LLM.EXAMPLE.COM")


def test_a_url_is_not_a_hostname():
    # `omna hosts add` takes a bare hostname. A pasted URL is stored as typed
    # and matches nothing, which is why the docs say to type the hostname only.
    pol = Policy()
    pol.add_host(f"https://{CUSTOM}/")
    assert not pol.is_ai_host(CUSTOM)


# ------------------------------------------------------------ built-in hosts

def test_removing_a_built_in_host_stays_removed_across_loads(home):
    pol = Policy.load()
    pol.remove_host(BUILT_IN)
    pol.save()
    assert BUILT_IN in saved(home)["removed_hosts"]
    for _ in range(2):           # a later load (an upgrade) does not put it back
        assert not Policy.load().is_ai_host(BUILT_IN)


def test_adding_a_removed_built_in_host_brings_it_back(home):
    pol = Policy.load()
    pol.remove_host(BUILT_IN)
    pol.save()
    pol = Policy.load()
    pol.add_host(BUILT_IN)
    pol.save()
    assert saved(home)["removed_hosts"] == []
    assert Policy.load().is_ai_host(BUILT_IN)


def test_removing_a_subdomain_does_not_stop_its_parent_covering_it():
    pol = Policy()
    pol.add_host(CUSTOM)
    pol.remove_host("chat." + CUSTOM)           # it was never on the list
    assert pol.is_ai_host("chat." + CUSTOM)     # the parent entry still covers it


# ------------------------------------------------------------ the omna command

@pytest.fixture
def cli(monkeypatch):
    """The real `omna` entry point, with the proxy restart switched off."""
    from omna_plugin import cli as cli_module

    restarts = []
    monkeypatch.setattr(cli_module, "_restart_daemon", lambda a=None, **kw: restarts.append(a))
    cli_module.restarts = restarts
    return cli_module


def test_cli_add_then_remove(cli, capsys):
    assert cli.main(["hosts", "add", CUSTOM]) == 0
    assert f"Omna now checks {CUSTOM}" in capsys.readouterr().out
    assert cli.main(["hosts"]) == 0
    assert CUSTOM in capsys.readouterr().out.split()

    assert cli.main(["hosts", "remove", CUSTOM]) == 0
    assert f"Omna no longer checks {CUSTOM}" in capsys.readouterr().out
    assert cli.main(["hosts"]) == 0
    assert CUSTOM not in capsys.readouterr().out.split()
    assert len(cli.restarts) == 2      # each change asks the proxy to restart


def test_cli_add_or_remove_without_a_host_fails(cli, capsys):
    for action in ("add", "remove"):
        assert cli.main(["hosts", action]) == 1
        assert "Which address?" in capsys.readouterr().err
    assert cli.restarts == []
    assert sorted(Policy.load().hosts) == sorted(policy.DEFAULT_HOSTS)
