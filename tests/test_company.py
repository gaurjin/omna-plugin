"""Joining and leaving a company (open item 17). The service is a fake here: no test reaches the network."""
import base64
import json
import stat

import httpx
import pytest

from omna_plugin import company
from omna_plugin.cli import main

URL, PUBLIC = "https://example.supabase.co", "sb_publishable_test"
JOIN = ["enroll", "--key", "ACME-ABCD-EFGH", "--team", "Sales", "--service", URL, "--service-key", PUBLIC]


@pytest.fixture
def service(monkeypatch, tmp_path):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / "omna"))
    calls, answers = [], {
        "omna_join": {"token": "t" * 64, "company_name": "Acme", "team": "Sales", "check_minutes": 5, "rules": None},
        "omna_leave": {"ok": True}}

    def post(url, **kw):
        calls.append((url, kw["json"], kw["headers"]))
        a = answers[url.rsplit("/", 1)[1]]
        if isinstance(a, Exception):
            raise a
        status, body = a if isinstance(a, tuple) else (200, a)
        return httpx.Response(status, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(company.httpx, "post", post)
    return calls, answers


def test_join_saves_a_private_file_and_sends_only_what_the_screen_says(service, capsys):
    calls, _ = service
    assert main(JOIN) == 0
    url, sent, headers = calls[0]
    assert url == URL + "/rest/v1/rpc/omna_join" and headers["apikey"] == PUBLIC
    assert set(sent) == {"p_key", "p_device_id", "p_public_key", "p_computer_name", "p_os", "p_plugin_version", "p_team"}
    assert len(base64.b64decode(sent["p_public_key"])) == 32
    assert stat.S_IMODE(company.path().stat().st_mode) == 0o600
    saved = company.load()
    assert saved["company_name"] == "Acme" and saved["token"] == "t" * 64
    assert "ACME-ABCD-EFGH" not in company.path().read_text()      # the join key is not needed again
    out = capsys.readouterr().out
    assert "Acme" in out and "t" * 64 not in out and saved["private_key"] not in out


def test_joining_again_keeps_the_same_computer_and_key(service):
    calls, _ = service
    main(JOIN)
    main(JOIN)
    assert calls[0][1]["p_device_id"] == calls[1][1]["p_device_id"]
    assert calls[0][1]["p_public_key"] == calls[1][1]["p_public_key"]


@pytest.mark.parametrize("answer, says", [
    ({"error": "omna: That company key isn't right."}, "That company key isn't right."),
    ((400, {"message": "omna: This company's Omna plan has ended."}), "plan has ended"),
    ((500, {"message": "relation x does not exist"}), "could not be reached"),
    ({"nonsense": 1}, "could not be reached"),
    (httpx.ConnectError("offline"), "could not be reached"),
])
def test_a_failed_join_saves_nothing_and_says_why(service, capsys, answer, says):
    _, answers = service
    answers["omna_join"] = answer
    assert main(JOIN) == 1
    got = capsys.readouterr()
    assert says in " ".join((got.out + got.err).split()) and "relation x" not in got.out + got.err
    assert not company.joined()


@pytest.mark.parametrize("bad", ["http://example.supabase.co", "ftp://x", "https://user:pw@example.com", ""])
def test_the_service_address_must_be_plain_https(service, bad):
    calls, _ = service
    assert main(JOIN[:6] + [bad] + JOIN[7:]) != 0
    assert calls == []


def test_leave_tells_the_company_and_forgets_the_token(service, capsys):
    calls, _ = service
    main(JOIN)
    first_id = company.load()["device_id"]
    assert main(["enroll", "--forget"]) == 0
    assert calls[-1][0].endswith("/omna_leave") and calls[-1][1] == {"p_token": "t" * 64}
    assert not company.joined() and "t" * 64 not in company.path().read_text()
    main(JOIN)      # the same computer again: the 3-companies limit counts it once
    assert company.load()["device_id"] == first_id


def test_leave_works_offline_and_says_the_company_was_not_told(service, capsys):
    _, answers = service
    main(JOIN)
    answers["omna_leave"] = httpx.ConnectError("offline")
    assert main(["enroll", "--forget"]) == 0
    assert not company.joined()
    assert "could not be told" in " ".join(capsys.readouterr().out.split())


def test_a_computer_that_never_joined_calls_nobody(service):
    calls, _ = service
    main(["enroll"])
    main(["enroll", "--org", "Acme", "--dept", "Sales"])
    main(["enroll", "--forget"])
    assert calls == [] and not company.path().exists()


def test_a_broken_file_reads_as_not_joined(service):
    company.config.ensure_home()
    company.path().write_text("{broken")
    assert company.load() == {} and not company.joined()
