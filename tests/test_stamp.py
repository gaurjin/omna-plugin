"""The outside stamp (open item 89): what is sent, what is kept, what the checks catch.

No test here reaches the internet: ``stamp._post`` (the module's one outside
call) is replaced by a stand-in time-stamp service.
"""

import base64
import hashlib
import json
from datetime import date

import httpx
import pytest

from omna_plugin import receipts, stamp

SHA256 = bytes.fromhex("300d06096086480165030402010500")


def tlv(tag: int, body: bytes) -> bytes:
    """Written here on purpose, not borrowed from stamp.py: the tests must not repeat its mistakes."""
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")) + body


class Service:
    """A stand-in time-stamp service. Its answers have the real shape (granted,
    the code, a serial number, the time, the random number) but the signature
    is made-up bytes: Omna's own check does not read the signature, openssl
    does (``stamp.openssl_line``)."""

    def __init__(self):
        self.requests: list[bytes] = []
        self.offline = False
        self.time = b"20261201150000Z"
        self.wrong_number = False

    def __call__(self, body: bytes) -> bytes:
        self.requests.append(body)
        if self.offline:
            raise httpx.ConnectError("offline")
        digest, number = body[24:56], body[58:66]
        if self.wrong_number:
            number = b"\x40" + number[1:-1] + bytes([number[-1] ^ 1])
        info = tlv(0x30, b"\x02\x01\x01" + b"\x06\x03\x2a\x03\x04" + tlv(0x30, SHA256 + tlv(0x04, digest))
                   + tlv(0x02, bytes([len(self.requests)])) + tlv(0x18, self.time) + tlv(0x02, number))
        inside = tlv(0x30, bytes.fromhex("060b2a864886f70d0109100104") + tlv(0xA0, tlv(0x04, info)))
        signed = tlv(0x30, b"\x02\x01\x03" + tlv(0x31, SHA256) + inside + tlv(0x31, tlv(0x30, b"made-up signature")))
        return tlv(0x30, tlv(0x30, b"\x02\x01\x00") + tlv(0x30, bytes.fromhex("06092a864886f70d010702") + tlv(0xA0, signed)))


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path / "omna"))
    monkeypatch.delenv("OMNA_NO_TELEMETRY", raising=False)
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.setattr(stamp, "STAMPS_ON", True)       # only for this test; the product's own switch stays off
    return tmp_path / "omna"


@pytest.fixture
def service(monkeypatch):
    s = Service()
    monkeypatch.setattr(stamp, "_post", s)
    return s


def record(day: str, **more) -> dict:
    return receipts.append({"ts": f"{day}T10:00:00-0500", "product": "curl", "provider": "anthropic",
                            "path": "/v1/messages", "masked": {"EMAIL": 2}, **more})


def rewrite(change, rebuild: bool = False) -> None:
    """What someone with the Mac's password can do: open the record file, change
    it, and (``rebuild``) give every record a fresh code so they agree again."""
    (path,) = receipts.files()
    recs = change([json.loads(line) for line in path.read_text().splitlines()])
    prev = receipts.GENESIS
    for rec in recs if rebuild else []:
        rec["prev"] = prev
        rec["hash"] = prev = receipts._hash(prev, rec)
    path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in recs))


def one_changed(recs):
    recs[0]["masked"] = {"EMAIL": 0}
    return recs


# ------------------------------------------------------------------ the switch
def test_off_by_default_no_call_no_file(home, service, monkeypatch, tmp_path):
    monkeypatch.setattr(stamp, "STAMPS_ON", False)
    record("2026-12-01")
    report = tmp_path / "report.csv"
    report.write_text("a,b\n")
    assert stamp.STAMPS_ON is False and stamp.on() is False
    assert stamp.tick() == 0
    assert stamp.stamp_file(report) is False
    assert stamp.pending() == [] and stamp.check_records() == []
    assert stamp.summary(date(2026, 12, 1), date(2026, 12, 1)) == {"on": False, "stamps": [], "days_without": []}
    assert service.requests == []
    assert not (home / "stamps").exists() and not (home / "stamps.lock").exists()
    assert not (tmp_path / "report.csv.tsr").exists()


@pytest.mark.parametrize("name", ["OMNA_NO_TELEMETRY", "DO_NOT_TRACK"])
def test_the_no_telemetry_switches_keep_it_off(home, service, monkeypatch, name):
    monkeypatch.setattr(stamp, "STAMPS_ON", True)        # even after the owner's yes
    monkeypatch.setenv(name, "1")
    record("2026-12-01")
    assert stamp.on() is False
    assert stamp.tick() == 0
    assert service.requests == [] and not (home / "stamps").exists()


def test_the_hourly_loop_only_starts_when_on(home, monkeypatch):
    started = []
    monkeypatch.setattr("threading.Thread", lambda **k: type("T", (), {"start": lambda self: started.append(k["name"])})())
    monkeypatch.setattr(stamp, "STAMPS_ON", False)
    stamp.start_loop()
    assert started == []
    monkeypatch.setattr(stamp, "STAMPS_ON", True)
    stamp.start_loop()
    assert started == ["omna-outside-stamp"]


# ------------------------------------------------------------------ what leaves
def test_only_the_code_and_a_random_number_leave(home, service):
    rec = record("2026-12-01", app="Claude Code")
    assert stamp.tick("2026-12-01") == 1
    (body,) = service.requests
    code = hashlib.sha256(f"omna-records-v1:1:{rec['hash']}".encode()).digest()
    # The whole request, byte for byte: version 1, "SHA-256", the 32-byte code,
    # an 8-byte random number, "send your certificate". There is room for nothing else.
    assert body[:24] == bytes.fromhex("3043020101" "3031") + SHA256 + bytes.fromhex("0420")
    assert body[24:56] == code
    assert body[56:58] == bytes.fromhex("0208") and body[66:] == bytes.fromhex("0101ff") and len(body) == 69
    for text in ("anthropic", "Claude Code", "/v1/messages", "EMAIL", "2026-12-01", rec["hash"]):
        assert text.encode() not in body
    assert bytes.fromhex(rec["hash"]) not in body


def test_the_real_call_sends_no_id_and_no_version(home, monkeypatch):
    sent = {}

    def post(url, content=None, timeout=None, headers=None):
        sent.update(url=url, content=content, headers=headers)
        return httpx.Response(200, content=b"", request=httpx.Request("POST", url))

    monkeypatch.setattr(stamp.httpx, "post", post)
    stamp._post(b"request")
    assert sent == {"url": "http://timestamp.digicert.com", "content": b"request",
                    "headers": {"content-type": "application/timestamp-query", "user-agent": "timestamp-client"}}


def test_a_real_answer_from_the_service_is_read():
    """A real answer from timestamp.digicert.com (2026-12-30) for the made-up
    bytes b"omna made-up test", asked without the certificates to keep it small."""
    got = stamp._read(base64.b64decode(REAL_ANSWER))
    assert got == {"digest": hashlib.sha256(b"omna made-up test").hexdigest(),
                   "at": "2026-12-30T02:16:52Z", "nonce": 0x4000000000003039}


def test_an_answer_for_another_request_is_not_kept(home, service):
    record("2026-12-01")
    service.wrong_number = True
    assert stamp.tick("2026-12-01") == 0
    assert not (home / "stamps").exists()


# ------------------------------------------------------------------ once a day
def test_one_stamp_a_day_and_only_when_something_was_written(home, service):
    assert stamp.tick("2026-12-01") == 0 and service.requests == []      # no records yet
    record("2026-12-01")
    assert stamp.tick("2026-12-01") == 1
    record("2026-12-01")
    assert stamp.tick("2026-12-01") == 0                                 # today's stamp is made
    assert stamp.tick("2026-12-02") == 1                                 # a new day, one new record
    assert stamp.tick("2026-12-03") == 0                                 # nothing written since
    assert len(service.requests) == 2
    rows = [json.loads(line) for line in (home / "stamps" / "stamps.jsonl").read_text().splitlines()]
    assert [(r["day"], r["n"]) for r in rows] == [("2026-12-01", 1), ("2026-12-02", 2)]
    assert set(rows[0]) == {"day", "n", "hash", "digest", "tsa", "at"} and rows[0]["at"] == "2026-12-01T15:00:00Z"
    assert sorted(p.name for p in (home / "stamps").iterdir()) == ["2026-12-01.tsr", "2026-12-02.tsr", "stamps.jsonl"]
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in (home / "stamps").iterdir())
    assert [(s["day"], s["n"], s["ok"]) for s in stamp.check_records()] == [("2026-12-01", 1, True), ("2026-12-02", 2, True)]


# ------------------------------------------------------------------ what the checks catch
def test_a_record_changed_after_the_stamp_is_caught(home, service):
    record("2026-12-01")
    record("2026-12-01")
    stamp.tick("2026-12-01")
    rewrite(one_changed)
    (s,) = stamp.check_records()
    assert s["ok"] is False and "line 1" in s["why"]


def test_records_rebuilt_by_someone_with_the_macs_password_are_caught(home, service):
    record("2026-12-01")
    record("2026-12-01")
    stamp.tick("2026-12-01")
    rewrite(one_changed, rebuild=True)
    assert receipts.verify()[0] is True         # the records agree with each other again...
    (s,) = stamp.check_records()                # ...but not with the code the service signed
    assert s["ok"] is False and s["why"] == "records 1 to 2 are not the ones that were stamped"
    assert s["at"] == "2026-12-01T15:00:00Z"


def test_newest_records_deleted_after_the_stamp_are_caught(home, service):
    record("2026-12-01")
    record("2026-12-01")
    stamp.tick("2026-12-01")
    record("2026-12-02")
    record("2026-12-02")
    stamp.tick("2026-12-02")
    rewrite(lambda recs: recs[:3])
    first, second = stamp.check_records()
    assert (first["n"], first["ok"]) == (2, True)                # its records are all still there
    assert (second["n"], second["ok"], second["why"]) == (4, False, "record 4 is not there any more")


def test_a_stamp_file_that_is_gone_or_swapped_is_caught(home, service):
    record("2026-12-01")
    stamp.tick("2026-12-01")
    record("2026-12-02")
    stamp.tick("2026-12-02")
    (home / "stamps" / "2026-12-02.tsr").write_bytes((home / "stamps" / "2026-12-01.tsr").read_bytes())
    (home / "stamps" / "2026-12-01.tsr").unlink()
    first, second = stamp.check_records()
    assert (first["ok"], first["why"]) == (False, "the stamp file is missing or cannot be read")
    assert (second["ok"], second["why"]) == (False, "records 1 to 2 are not the ones that were stamped")


# ------------------------------------------------------------------ saved reports
def test_a_saved_report_changed_after_its_stamp_is_caught(home, service, tmp_path):
    report = tmp_path / "Omna Proof Report 2026-12-01 (7 days).pdf"
    report.write_bytes(b"%PDF made-up report")
    assert stamp.stamp_file(report) is True
    assert service.requests[0][24:56] == hashlib.sha256(b"%PDF made-up report").digest()
    assert (tmp_path / "Omna Proof Report 2026-12-01 (7 days).pdf.tsr").exists()
    assert stamp.check_file(report) == {"file": report.name, "at": "2026-12-01T15:00:00Z", "ok": True,
                                        "why": "the file is as stamped"}
    report.write_bytes(b"%PDF made-up report, one number changed")
    assert stamp.check_file(report)["ok"] is False
    assert stamp.check_file(tmp_path / "never-stamped.csv") == {"file": "never-stamped.csv", "at": None, "ok": False,
                                                                "why": "no stamp next to this file"}


def test_a_report_saved_offline_is_stamped_later(home, service, tmp_path):
    a, b, c = (tmp_path / name for name in ("a.json", "b.csv", "c.pdf"))
    for f in (a, b, c):
        f.write_text(f"made-up report {f.name}")
    service.offline = True
    assert [stamp.stamp_file(f) for f in (a, b, c)] == [False, False, False]
    assert stamp.pending() == [str(a), str(b), str(c)]
    assert stamp.tick("2026-12-01") == 0 and stamp.pending() == [str(a), str(b), str(c)]
    b.write_text("saved again with other numbers")       # no longer the file that was waiting
    c.unlink()
    service.offline = False
    asked = len(service.requests)
    assert stamp.tick("2026-12-01") == 1
    assert len(service.requests) == asked + 1            # only a.json was asked for
    assert stamp.pending() == []
    assert stamp.check_file(a)["ok"] is True and not (tmp_path / "b.csv.tsr").exists()


# ------------------------------------------------------------------ offline for days
def test_offline_for_three_days_then_stamped_later(home, service):
    service.offline = True
    for day in ("2026-12-01", "2026-12-02", "2026-12-03"):
        record(day)
        assert stamp.tick(day) == 0                      # no error, nothing kept, masking goes on
    assert not (home / "stamps").exists()
    record("2026-12-04")
    service.offline, service.time = False, b"20261204160000.25Z"
    assert stamp.tick("2026-12-04") == 1
    assert stamp.summary(date(2026, 12, 1), date(2026, 12, 4)) == {
        "on": True,
        "stamps": [{"day": "2026-12-04", "n": 4, "at": "2026-12-04T16:00:00Z", "ok": True}],   # covers all four records
        "days_without": ["2026-12-01", "2026-12-02", "2026-12-03"],
    }
    assert stamp.summary(date(2026, 12, 1), date(2026, 12, 3))["stamps"] == []


def test_the_auditors_line():
    assert stamp.openssl_line("/tmp/My Report.pdf.tsr", data="/tmp/My Report.pdf", ca="ca.pem") == (
        "openssl ts -reply -in '/tmp/My Report.pdf.tsr' -token_out | openssl pkcs7 -inform DER -print_certs"
        " -out '/tmp/My Report.pdf.tsr.certs.pem' && openssl ts -verify -data '/tmp/My Report.pdf'"
        " -in '/tmp/My Report.pdf.tsr' -CAfile ca.pem -untrusted '/tmp/My Report.pdf.tsr.certs.pem'")
    assert "openssl ts -verify -digest abc123 -in day.tsr -CAfile /etc/ssl/cert.pem" in stamp.openssl_line("day.tsr", digest="abc123")


REAL_ANSWER = """
MIIENTADAgEAMIIELAYJKoZIhvcNAQcCoIIEHTCCBBkCAQMxDzANBglghkgBZQMEAgEFADCBggYLKoZIhvcNAQkQAQSgcwRxMG8CAQEGCWCGSA
GG/WwHATAxMA0GCWCGSAFlAwQCAQUABCCh4SxkQ2Ui9eZrVsj13kmy5ASvuHWTHsCQ4obuJGIjbAIRAJVvu1XkjhjMn/TnImLW6yYYDzIwMjYx
MjMwMDIxNjUyWgIIQAAAAAAAMDkxggN8MIIDeAIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAx
M4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUwDQYJYIZI
AWUDBAIBBQCggdEwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjEyMzAwMjE2NTJaMCsGCyqGSIb3DQEJEA
IMMRwwGjAYMBYEFFHZq9oDSXPYT0JmrKSCSOazacQ5MC8GCSqGSIb3DQEJBDEiBCCcsYST5grKldzXhj1Jjva8bkxx5IauQF6hI9fV9K8ipDA3
BgsqhkiG9w0BCRACLzEoMCYwJDAiBCAtoJ2n9BMfn+cttsXm6cllZ1WvBD8ep0LMDSEg4UHr/DANBgkqhkiG9w0BAQEFAASCAgAEJu3OC/v9fR
DFXjly5UCyC3CVjUuGaoge86NQ61XzQLxIxdPjCd9Ot8GbQuSjxXyI+O0aDFS8EFhMCO+UG3cVFMBahoX0qvmBI2lvFeavyt6N7XNhKWvImDF/
q/hMFmyRKdkzTVAaU0IR3hLAvPFF9L4h/rBafAPgiM+Oo05u7X+VtfNyZby4NcFIHvwpZ4LR4/ahPmXMetdxrwl28E03TGVDu4m6BLycZOZfQc
sZ7wIzSWfOhgL9Xm/nt8foTovCfoGWCtnG2I25FgiGAFGtNf4QVU8f1FHqlmh49F0RNr1D/FPYoC/J1a+FPzwlH3kaKmoJ6pm2gqFzDFQvyUqq
jH9cbUG2OwzDiF5eW4xGIhmwMUXkFPOPUour2Zn6z2HK+khrgjyCZPQoUJr9qZ/SXH+U6mh/dNCaO7GLiP0hDGOgPGJM5VX1n8zVf5IbdGWaAn
6g/aGWNA+Op26aNj624FHPHYL2G57dQvU43adOxZMInzX72vppBt+SWFxTDTRKe3wBG2cWkmbFHlMcFH8VPmYBUhAkaEkzijTMbu3diIyG6QEF
zTjQnXVXaf1w8+h3Q+Se21KVtjNqcu3tYH2rZctKYgPilPBgsJ3mZTryq17uhFCBfWK4VMbNoxE46lBFqK14mahADfdgYt8YpqD4CoWS5ja1+7
jmsp23kKqCfw==
"""
