"""Presigned URL signatures are masked (issue 194).

A presigned S3 or Google Cloud Storage link is a temporary grant to a private
file, and its ``X-Amz-Signature`` / ``X-Goog-Signature`` value is the grant. The
Azure ``sig=`` parameter is already hidden by the engine; these are hidden the
same way, as a secret stand-in, before the prompt leaves the machine.

Every value below was invented for these tests.
"""

from __future__ import annotations

import pytest

from omna_plugin.engine import MaskingSession

S3_SIG = "3f8a1c9d2b7e4f6a0c5d8e1b4a7f2c9d6e3b8a5f1c4d7e0b3a6f9c2d5e8b1a4f"
GCS_SIG = "3f8a1c9d2b7e4f6a0c5d8e1b4a7f2c9d6e3b8a5f1c4d7e0b3a6f9c2d5e8b1a4f3f8a1c9d2b7e4f6a0c5d8e1b4a7f2c9d"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNA_HOME", str(tmp_path))


def test_an_s3_presigned_signature_is_masked(home):
    """The signature becomes a secret stand-in; the rest of the link stays readable."""
    s = MaskingSession()
    url = (
        "https://bucket.s3.amazonaws.com/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        "&X-Amz-Date=20261214T000000Z&X-Amz-Expires=300"
        f"&X-Amz-Signature={S3_SIG}"
    )
    r = s.mask_text(f"Summarise this: {url}")
    assert r.masked == (
        "Summarise this: https://bucket.s3.amazonaws.com/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        "&X-Amz-Date=20261214T000000Z&X-Amz-Expires=300&X-Amz-Signature=[SECRET_API_KEY_1]"
    )
    assert S3_SIG not in r.masked
    assert r.secrets >= 1


def test_a_gcs_presigned_signature_is_masked(home):
    """The Google Cloud Storage signature is hidden the same way."""
    s = MaskingSession()
    r = s.mask_text(f"https://storage.googleapis.com/bucket/report.pdf?X-Goog-Signature={GCS_SIG}")
    assert r.masked == "https://storage.googleapis.com/bucket/report.pdf?X-Goog-Signature=[SECRET_API_KEY_1]"
    assert GCS_SIG not in r.masked
    assert r.secrets == 1


def test_the_signature_comes_back_in_the_reply(home):
    """The stand-in is put back on the way back, as for any other secret."""
    s = MaskingSession()
    r = s.mask_text(f"https://storage.googleapis.com/bucket/report.pdf?X-Goog-Signature={GCS_SIG}")
    assert GCS_SIG in s.restore_text(r.masked)


def test_signature_in_ordinary_prose_is_left_alone(home):
    """Only a URL query parameter counts: the same name in a sentence stays."""
    s = MaskingSession()
    text = f"The ticket says X-Goog-Signature={GCS_SIG} and the clerk must not edit it."
    r = s.mask_text(text)
    assert r.masked == text
    assert r.secrets == 0


def test_a_short_azure_sig_value_is_left_alone(home):
    """A short ?sig= value is not a signature, so it stays as it is."""
    s = MaskingSession()
    text = "https://blob.example.net/f?sv=2021-06-08&sig=abc123&x=1"
    r = s.mask_text(text)
    assert r.masked == text
