import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from app.core.base import uuid7
from app.core.security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_jwt,
    hash_password,
    verify_password,
)


class PasswordHashingTests(unittest.TestCase):
    def test_correct_password_verifies(self):
        h = hash_password("correct horse battery staple")
        self.assertTrue(verify_password("correct horse battery staple", h))

    def test_wrong_password_fails(self):
        h = hash_password("correct horse battery staple")
        self.assertFalse(verify_password("wrong password", h))

    def test_same_password_hashes_differently_each_time(self):
        # per-call random salt -- two hashes of the same password must differ
        h1 = hash_password("same-password")
        h2 = hash_password("same-password")
        self.assertNotEqual(h1, h2)
        self.assertTrue(verify_password("same-password", h1))
        self.assertTrue(verify_password("same-password", h2))

    def test_malformed_hash_fails_closed(self):
        self.assertFalse(verify_password("anything", "not-a-real-hash"))


class JWTTests(unittest.TestCase):
    def test_roundtrip(self):
        token = create_access_token("user-1", "admin", 0, "secret")
        payload = decode_jwt(token, "secret")
        self.assertEqual(payload["sub"], "user-1")
        self.assertEqual(payload["role"], "admin")
        self.assertEqual(payload["type"], "access")

    def test_wrong_secret_rejected(self):
        token = create_access_token("user-1", "admin", 0, "secret-a")
        with self.assertRaises(TokenError):
            decode_jwt(token, "secret-b")

    def test_tampered_payload_rejected(self):
        token = create_access_token("user-1", "user", 0, "secret")
        header, payload, sig = token.split(".")
        tampered = f"{header}.{payload}extra.{sig}"
        with self.assertRaises(TokenError):
            decode_jwt(tampered, "secret")

    def test_expired_token_rejected(self):
        token = create_access_token("user-1", "user", 0, "secret", expires_minutes=-1)
        with self.assertRaises(TokenError):
            decode_jwt(token, "secret")

    def test_refresh_token_has_no_role_claim(self):
        # refresh tokens intentionally carry less than access tokens
        token = create_refresh_token("user-1", 0, "secret")
        payload = decode_jwt(token, "secret")
        self.assertEqual(payload["type"], "refresh")
        self.assertNotIn("role", payload)

    def test_malformed_token_rejected(self):
        with self.assertRaises(TokenError):
            decode_jwt("not-a-jwt-at-all", "secret")


class UUID7Tests(unittest.TestCase):
    def test_generates_valid_uuid_string(self):
        u = uuid7()
        self.assertEqual(u.version, 7)

    def test_time_ordered(self):
        first = uuid7()
        time.sleep(0.005)
        second = uuid7()
        # UUIDv7's first 48 bits are a millisecond timestamp, so the raw
        # bytes -- and hence the string form -- sort chronologically.
        self.assertLess(str(first), str(second))


if __name__ == "__main__":
    unittest.main()
