"""Password hashing and opaque session-token utilities."""

import hashlib
import hmac
import secrets

SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
MAX_MEMORY = 256 * 1024 * 1024
SESSION_SECONDS = 8 * 60 * 60


def hash_password(password):
    if not isinstance(password, str):
        raise ValueError("invalid_password")

    if not 12 <= len(password) <= 128:
        raise ValueError("password_length_invalid")

    salt = secrets.token_bytes(16)

    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
        maxmem=MAX_MEMORY,
    )

    return (
        f"scrypt-v1${salt.hex()}${digest.hex()}"
    )


def verify_password(password, stored_hash):
    if not isinstance(password, str):
        return False

    if not 12 <= len(password) <= 128:
        return False

    try:
        version, salt_hex, digest_hex = stored_hash.split("$")

        if version != "scrypt-v1":
            return False

        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)

        if len(salt) != 16 or len(expected) != 32:
            return False

        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=32,
            maxmem=MAX_MEMORY,
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError, AttributeError):
        return False


def generate_session_token():
    return secrets.token_urlsafe(32)


def token_digest(token):
    if not isinstance(token, str) or not 32 <= len(token) <= 128:
        raise ValueError("invalid_token")

    return hashlib.sha256(token.encode("utf-8")).hexdigest()