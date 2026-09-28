"""Unit tests for the Security abstractions (Task 08).

All keys / secrets in fixtures are obviously fake (e.g. ``b"k" * 32`` for an
AES-256 key, ``"test-secret-not-real"`` for secret values), per GLOBAL_RULES.
"""

from __future__ import annotations

import hmac as hmac_module
import os
import subprocess
import sys

import pytest

from payment_core.security import (
    REDACTED,
    CredentialScope,
    EncryptedPayload,
    EncryptionError,
    EncryptionService,
    EnvProviderCredentialStore,
    EnvSecretsProvider,
    ProviderCredentialNotFoundError,
    ProviderCredentialRotateError,
    SecretNotFoundError,
    SecretRotationNotSupportedError,
    UnknownKeyVersionError,
    VaultSecretsProvider,
    redact,
    sign,
    verify,
)

KEY_V1 = b"0123456789abcdef0123456789abcdef"
KEY_V2 = b"fedcba9876543210fedcba9876543210"


def make_encryption(current: str = "v1") -> EncryptionService:
    return EncryptionService({"v1": KEY_V1}, current_key_version=current)


# ---------------------------------------------------------------------------
# Encryption
# ---------------------------------------------------------------------------


def test_encrypt_decrypt_round_trip() -> None:
    svc = make_encryption()
    payload = svc.encrypt(b"secret-cardholdername")
    assert svc.decrypt(payload) == b"secret-cardholdername"


def test_key_rotation_keeps_old_data_decryptable() -> None:
    """Encrypt under v1, then move to v2 as current: v1 payload still decrypts
    and fresh encryptions use v2."""
    old = EncryptionService({"v1": KEY_V1}, current_key_version="v1")
    old_payload = old.encrypt(b"old-data-under-v1")
    assert old_payload.key_version == "v1"

    rotated = EncryptionService({"v1": KEY_V1, "v2": KEY_V2}, current_key_version="v2")
    # Old data still decrypts because v1 is still held (payload carries the version).
    assert rotated.decrypt(old_payload) == b"old-data-under-v1"
    # New data is encrypted under the current (rotated) key.
    new_payload = rotated.encrypt(b"new-data")
    assert new_payload.key_version == "v2"
    assert "v1" in rotated.public_versions() and "v2" in rotated.public_versions()


def test_ciphertext_is_nondeterministic() -> None:
    """Two encryptions of the same plaintext differ (fresh nonce each time)."""
    svc = make_encryption()
    a = svc.encrypt(b"same").ciphertext
    b = svc.encrypt(b"same").ciphertext
    assert a != b


def test_tampered_ciphertext_fails_authentication() -> None:
    svc = make_encryption()
    payload = svc.encrypt(b"integrity-check")
    # Flip a byte in the ciphertext.
    tampered = list(payload.ciphertext)
    tampered[0] ^= 0x01
    bad = EncryptedPayload(payload.key_version, payload.nonce, bytes(tampered))
    with pytest.raises(EncryptionError):
        svc.decrypt(bad)


def test_unknown_key_version_raises() -> None:
    """A payload encrypted under a version no longer held raises cleanly."""
    svc_v1 = make_encryption()
    payload = svc_v1.encrypt(b"x")  # recorded as v1

    only_v2 = EncryptionService({"v2": KEY_V2}, current_key_version="v2")
    with pytest.raises(UnknownKeyVersionError):
        only_v2.decrypt(payload)


def test_to_from_bytes_round_trip() -> None:
    svc = make_encryption()
    payload = svc.encrypt(b"wire-format")
    decoded = EncryptedPayload.from_bytes(payload.to_bytes())
    assert svc.decrypt(decoded) == b"wire-format"


def test_rejects_non_32_byte_key() -> None:
    with pytest.raises(ValueError):
        EncryptionService({"v1": b"too-short"})


# ---------------------------------------------------------------------------
# HMAC signing
# ---------------------------------------------------------------------------


def test_sign_verify_valid() -> None:
    secret = b"test-secret-not-real"
    sig = sign(b"payload", secret)
    assert verify(b"payload", secret, sig) is True


def test_verify_rejects_tampered_payload() -> None:
    secret = b"test-secret-not-real"
    sig = sign(b"original", secret)
    assert verify(b"tampered", secret, sig) is False


def test_verify_rejects_wrong_secret() -> None:
    sig = sign(b"payload", b"real-secret")
    assert verify(b"payload", b"wrong-secret", sig) is False


def test_verify_rejects_garbage_signature() -> None:
    assert verify(b"payload", b"secret", "not-a-hmac") is False


def test_key_id_prefix_is_supported() -> None:
    secret = b"test-secret-not-real"
    sig = sign(b"payload", secret, key_id="k1")
    assert sig.startswith("k1:")
    assert verify(b"payload", secret, sig) is True


def test_uses_constant_time_comparison(monkeypatch) -> None:
    """Timing-safety sanity check: verification goes through hmac.compare_digest."""
    calls = {"n": 0}
    real = hmac_module.compare_digest

    def spy(a, b):
        calls["n"] += 1
        return real(a, b)

    monkeypatch.setattr(hmac_module, "compare_digest", spy)
    secret = b"test-secret-not-real"
    sig = sign(b"payload", secret)
    assert verify(b"payload", secret, sig) is True
    assert verify(b"tampered", secret, sig) is False
    assert calls["n"] >= 2


def test_sign_verify_reject_non_bytes() -> None:
    with pytest.raises(TypeError):
        sign("not-bytes", b"k")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify(b"payload", "not-bytes", "sig")  # type: ignore[arg-type]
    # A non-string signature is simply not a valid signature -> False (no crash).
    assert verify(b"payload", b"k", 123) is False  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Secrets provider
# ---------------------------------------------------------------------------


def test_env_secrets_provider_get_secret() -> None:
    p = EnvSecretsProvider(env={"PSP_API_KEY": "test-secret-not-real"}, env_file=None)
    assert p.get_secret("PSP_API_KEY") == "test-secret-not-real"


def test_env_secrets_provider_missing_raises() -> None:
    p = EnvSecretsProvider(env={}, env_file=None)
    with pytest.raises(SecretNotFoundError):
        p.get_secret("DOES_NOT_EXIST")


def test_env_secrets_provider_dotenv_load(tmp_path) -> None:
    dotenv = tmp_path / "env"
    dotenv.write_text('GATEWAY_SECRET="quoted-value-123"\n# comment\n', encoding="utf-8")
    p = EnvSecretsProvider(env={}, env_file=str(dotenv))
    assert p.get_secret("GATEWAY_SECRET") == "quoted-value-123"


def test_env_secrets_provider_rotate_not_supported() -> None:
    p = EnvSecretsProvider(env={}, env_file=None)
    with pytest.raises(SecretRotationNotSupportedError):
        p.rotate("PSP_API_KEY")


def test_env_secrets_provider_marked_dev_local_only() -> None:
    documented = EnvSecretsProvider.__doc__ or ""
    lower = documented.lower()
    assert "dev" in lower or "local" in lower
    assert "production" not in documented.split(".")[0].lower() or "only" in lower


def test_vault_secrets_provider_is_stub() -> None:
    p = VaultSecretsProvider()
    with pytest.raises(NotImplementedError):
        p.get_secret("anything")
    with pytest.raises(NotImplementedError):
        p.rotate("anything")


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------


def test_redact_never_returns_the_secret() -> None:
    assert redact("super-secret-value") != "super-secret-value"
    assert redact("super-secret-value") == REDACTED
    assert "super-secret-value" not in redact("super-secret-value")


# ---------------------------------------------------------------------------
# Provider credential store
# ---------------------------------------------------------------------------


def _store() -> tuple[EnvProviderCredentialStore, EnvSecretsProvider, EncryptionService]:
    secrets = EnvSecretsProvider(env={}, env_file=None)
    enc = make_encryption()
    store = EnvProviderCredentialStore(secrets=secrets, encryption=enc)
    return store, secrets, enc


def test_credential_store_get_decrypts() -> None:
    store, secrets, _ = _store()
    secrets._base["bkash_sandbox.api_key"] = "fake-bkash-key-not-real"
    assert store.get_credential("bkash", CredentialScope.SANDBOX, "api_key") == (
        "fake-bkash-key-not-real"
    )


def test_credential_stored_encrypted_at_rest() -> None:
    store, secrets, enc = _store()
    plaintext = "fake-credentials-never-plaintext"
    secrets._base["nagad_sandbox.token"] = plaintext
    store.get_credential("nagad", CredentialScope.SANDBOX, "token")
    _, blob = store._store[("nagad", CredentialScope.SANDBOX, "token")]
    assert isinstance(blob, EncryptedPayload)
    assert blob.ciphertext != plaintext.encode("utf-8")
    # The stored blob round-trips back to the original plaintext.
    assert enc.decrypt(blob).decode("utf-8") == plaintext


def test_sandbox_and_production_are_independent() -> None:
    store, secrets, _ = _store()
    secrets._base.update(
        {
            "mock_sandbox.api_key": "sandbox-value",
            "mock_production.api_key": "production-value",
        }
    )
    assert store.get_credential("mock", CredentialScope.SANDBOX, "api_key") == "sandbox-value"
    assert store.get_credential("mock", CredentialScope.PRODUCTION, "api_key") == "production-value"


def test_has_credential_true_and_false() -> None:
    store, secrets, _ = _store()
    secrets._base["visa_sandbox.merchant_id"] = "vm-1"
    assert store.has_credential("visa", CredentialScope.SANDBOX, "merchant_id") is True
    assert store.has_credential("visa", CredentialScope.PRODUCTION, "merchant_id") is False


def test_get_missing_credential_raises() -> None:
    store, _, _ = _store()
    with pytest.raises(ProviderCredentialNotFoundError):
        store.get_credential("ghost", CredentialScope.PRODUCTION, "api_key")


def test_rotate_credential_raises() -> None:
    store, secrets, _ = _store()
    secrets._base["bkash_sandbox.api_key"] = "x"
    with pytest.raises(ProviderCredentialRotateError):
        store.rotate_credential("bkash", CredentialScope.SANDBOX, "api_key")


# ---------------------------------------------------------------------------
# Framework-free invariant
# ---------------------------------------------------------------------------

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
FORBIDDEN_ROOTS = {
    "fastapi",
    "starlette",
    "uvicorn",
    "django",
    "celery",
    "redis",
    "sqlalchemy",
    "asyncpg",
    "psycopg",
    "requests",
    "httpx",
    "pydantic",
}


def test_importing_security_loads_no_framework_modules() -> None:
    probe = (
        "import sys; import payment_core.security; "
        "bad=[m for m in sys.modules if m.split('.')[0] in "
        + repr(sorted(FORBIDDEN_ROOTS))
        + "]; print('OK' if not bad else 'BAD:' + ','.join(sorted(bad)))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.strip()
    assert out.startswith("OK"), f"forbidden modules loaded: {out}"
