"""Authentication primitives: JWT (HS256) and password hashing.

The original spec uses PyJWT and Argon2id (via pwdlib). Neither is
installable in this environment, so both are implemented here from
standard-library crypto primitives — hmac/hashlib for JWT, and
`hashlib.scrypt` (memory-hard, like Argon2, and available in CPython's
stdlib wherever it's built against OpenSSL with scrypt support) for
password hashing in place of Argon2id. Same security properties that
matter here (memory-hardness against GPU/ASIC cracking, per-password
salt), different KDF.

Neither substitution changes any calling code's shape: swap this
module's internals for `import jwt` / `from pwdlib import PasswordHash`
later and nothing above it needs to change.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, Optional


class TokenError(Exception):
    """Raised for any invalid, expired, or tampered token."""


# ---------------------------------------------------------------- JWT ----

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def encode_jwt(payload: Dict[str, Any], secret: str, algorithm: str = "HS256") -> str:
    if algorithm != "HS256":
        raise ValueError("only HS256 is implemented")

    header = {"alg": "HS256", "typ": "JWT"}
    header_seg = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_seg = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_seg}.{payload_seg}".encode()
    signature = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    sig_seg = _b64url_encode(signature)
    return f"{header_seg}.{payload_seg}.{sig_seg}"


def decode_jwt(token: str, secret: str) -> Dict[str, Any]:
    """Verify signature and expiry, and return the payload.

    Raises TokenError for any malformed, mis-signed, or expired token —
    callers never need to distinguish those cases, since all of them
    mean "this token is not currently valid".
    """
    try:
        header_seg, payload_seg, sig_seg = token.split(".")
    except ValueError as exc:
        raise TokenError("malformed token") from exc

    signing_input = f"{header_seg}.{payload_seg}".encode()
    expected_sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_seg)
    except Exception as exc:
        raise TokenError("malformed signature") from exc

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise TokenError("signature mismatch")

    try:
        payload = json.loads(_b64url_decode(payload_seg))
    except Exception as exc:
        raise TokenError("malformed payload") from exc

    exp = payload.get("exp")
    if exp is not None and time.time() >= exp:
        raise TokenError("token expired")

    return payload


def create_access_token(
    user_id: str, role: str, token_version: int, secret: str, expires_minutes: int = 15
) -> str:
    now = int(time.time())
    return encode_jwt(
        {
            "sub": user_id,
            "role": role,
            "tv": token_version,
            "type": "access",
            "iat": now,
            "exp": now + expires_minutes * 60,
        },
        secret,
    )


def create_refresh_token(
    user_id: str, token_version: int, secret: str, expires_days: int = 7
) -> str:
    now = int(time.time())
    return encode_jwt(
        {
            "sub": user_id,
            "tv": token_version,
            "type": "refresh",
            "iat": now,
            "exp": now + expires_days * 86400,
        },
        secret,
    )


# ---------------------------------------------------------- passwords ----

_SCRYPT_N = 2**14  # CPU/memory cost factor
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_DKLEN
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, n, r, p, salt_hex, hash_hex = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, AttributeError):
        return False

    derived = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=len(expected))
    return hmac.compare_digest(derived, expected)
