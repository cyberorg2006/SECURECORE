import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken

MFA_SECRET_VERSION_PREFIX = "fernet:v1:"


class MFAEncryptionError(Exception):
    pass


class MFAEncryptionConfigurationError(MFAEncryptionError):
    pass


class LegacyMFASecretError(MFAEncryptionError):
    pass


class MFASecretDecryptionError(MFAEncryptionError):
    pass


class MFASecretFormatError(MFAEncryptionError):
    pass


def _fernet(key: str | None) -> Fernet:
    if not isinstance(key, str) or not key:
        raise MFAEncryptionConfigurationError(
            "MFA_ENCRYPTION_KEY is required for MFA secret operations."
        )

    try:
        return Fernet(key.encode("ascii"))
    except (UnicodeEncodeError, TypeError, ValueError) as error:
        raise MFAEncryptionConfigurationError(
            "MFA_ENCRYPTION_KEY must be a valid Fernet key."
        ) from error


def validate_mfa_encryption_key(key: str | None) -> None:
    _fernet(key)


def encrypt_mfa_secret(secret: str, key: str | None) -> str:
    if not isinstance(secret, str) or not secret:
        raise ValueError("MFA secret must be a non-empty string.")
    if secret.startswith("fernet:"):
        raise MFASecretFormatError(
            "MFA secret is already encrypted or uses an unsupported format."
        )

    token = _fernet(key).encrypt(secret.encode("utf-8")).decode("ascii")
    return f"{MFA_SECRET_VERSION_PREFIX}{token}"


def decrypt_mfa_secret(stored_secret: str, key: str | None) -> str:
    if not isinstance(stored_secret, str) or not stored_secret:
        raise LegacyMFASecretError(
            "MFA secret is missing or requires migration."
        )
    if not stored_secret.startswith(MFA_SECRET_VERSION_PREFIX):
        if stored_secret.startswith("fernet:"):
            raise MFASecretFormatError(
                "MFA secret uses an unsupported encryption format."
            )
        raise LegacyMFASecretError(
            "MFA secret requires migration before it can be used."
        )

    token = stored_secret[len(MFA_SECRET_VERSION_PREFIX):]
    try:
        return _fernet(key).decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError, UnicodeEncodeError) as error:
        raise MFASecretDecryptionError(
            "Stored MFA secret could not be decrypted."
        ) from error


def fingerprint_mfa_secret(secret: str, key: str | None) -> str:
    if not isinstance(secret, str) or not secret:
        raise ValueError("MFA secret must be a non-empty string.")

    _fernet(key)
    key_material = base64.urlsafe_b64decode(key.encode("ascii"))
    fingerprint_key = hmac.new(
        key_material,
        b"SECURECORE MFA secret fingerprint v1",
        hashlib.sha256,
    ).digest()
    return hmac.new(
        fingerprint_key,
        secret.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
