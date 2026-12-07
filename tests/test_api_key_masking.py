import pytest

from omna_plugin.engine import MaskingSession


@pytest.mark.parametrize(
    "label,secret",
    [
        ("github", "ghp_000000000000000000000000000000000000"),
        ("openai", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh"),
        ("stripe", "sk_" + "test_AbCdEfGhIjKlMnOpQrStUvWx"),
        ("aws", "AKIA0000000000000000"),
    ],
)
def test_common_api_key_shapes_are_masked(label: str, secret: str) -> None:
    session = MaskingSession()
    prompt = f"Please keep this {label} token safe: {secret} and continue."
    result = session.mask_text(prompt)
    assert secret not in result.masked, f"{label} key was not masked"
    assert f"Please keep this {label} token safe: " in result.masked
    assert " and continue." in result.masked
