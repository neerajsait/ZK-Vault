"""Live-server end-to-end smoke tests for ZK-Vault.

Requires a running ZK-Vault server, MySQL (migrated via `alembic upgrade head`),
and Redis matching REDIS_URL.

Run directly:
    python tests/test_smoke.py

Or with pytest / unittest:
    ENABLE_SMOKE_TESTS=1 pytest tests/test_smoke.py -v
    ENABLE_SMOKE_TESTS=1 python -m unittest tests/test_smoke.py -v

Optional environment variables:
    BASE_URL    (default: http://127.0.0.1:5000)
    REDIS_URL   (default: redis://localhost:6379/0)
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import sys
import time
import unittest

BASE_URL = os.getenv("BASE_URL", "http://127.0.0.1:5000").rstrip("/")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
RUN_SMOKE = os.getenv("ENABLE_SMOKE_TESTS", "").lower() in ("1", "true", "yes")

CIPHERTEXT_VERSION = 0x01
IV_LENGTH = 12


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode(b64: str) -> bytes:
    return base64.b64decode(b64)


def _generate_record_id() -> str:
    return secrets.token_urlsafe(8)


def _derive_key_argon2id(password: str, salt: bytes) -> bytes:
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
    )


def _hkdf_derive(key_material: bytes, info: bytes, length: int = 32) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=b"\x00" * 32,
        info=info,
    ).derive(key_material)


def _encrypt_record_v1(key: bytes, record_id: str, title: str, notes: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    payload = json.dumps({"title": title, "notes": notes, "files": []}).encode("utf-8")
    iv = secrets.token_bytes(IV_LENGTH)
    aad = bytes([CIPHERTEXT_VERSION]) + f"record:{record_id}".encode("utf-8")
    ct = AESGCM(key).encrypt(iv, payload, aad)
    return _b64encode(bytes([CIPHERTEXT_VERSION]) + iv + ct)


def _decrypt_record_v1(key: bytes, record_id: str, ciphertext_b64: str) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    raw = _b64decode(ciphertext_b64)
    if len(raw) < 1 + IV_LENGTH + 16:
        raise ValueError("Ciphertext too short")
    if raw[0] != CIPHERTEXT_VERSION:
        raise ValueError(f"Unexpected version byte: {raw[0]}")
    iv = raw[1 : 1 + IV_LENGTH]
    ct = raw[1 + IV_LENGTH :]
    aad = bytes([CIPHERTEXT_VERSION]) + f"record:{record_id}".encode("utf-8")
    plaintext = AESGCM(key).decrypt(iv, ct, aad)
    return json.loads(plaintext.decode("utf-8"))


def _extract_csrf(html: str) -> str | None:
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    return m.group(1) if m else None


def _wait_for_otp(redis_client, key: str, timeout_s: float = 5.0) -> str:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        raw = redis_client.get(key)
        if raw:
            return json.loads(raw)["code"]
        time.sleep(0.25)
    raise AssertionError(f"Timed out waiting for OTP at Redis key {key!r}")


class LiveVaultClient:
    def __init__(self, base_url: str) -> None:
        import requests

        self.base_url = base_url
        self.session = requests.Session()
        if "127.0.0.1" in base_url or "localhost" in base_url:
            self.session.trust_env = False
        self.csrf_token: str | None = None

    def _sync_csrf(self, resp) -> None:
        token = _extract_csrf(resp.text)
        if token:
            self.csrf_token = token

    def _relax_cookie_secure(self) -> None:
        for cookie in self.session.cookies:
            if self.base_url.startswith("http://"):
                cookie.secure = False

    def _headers(self, ajax: bool = False, extra: dict | None = None) -> dict:
        headers = {"Referer": self.base_url + "/", "Connection": "close"}
        if self.csrf_token:
            headers["X-CSRFToken"] = self.csrf_token
        if ajax:
            headers["X-Requested-With"] = "XMLHttpRequest"
        if extra:
            headers.update(extra)
        return headers

    def get(self, path: str, ajax: bool = False, follow_redirects: bool = True):
        resp = self.session.get(
            f"{self.base_url}{path}",
            headers=self._headers(ajax=ajax),
            allow_redirects=follow_redirects,
            timeout=10,
        )
        self._relax_cookie_secure()
        self._sync_csrf(resp)
        return resp

    def post(self, path: str, data=None, json_body=None, ajax: bool = False, follow_redirects: bool = True):
        resp = self.session.post(
            f"{self.base_url}{path}",
            data=data,
            json=json_body,
            headers=self._headers(ajax=ajax),
            allow_redirects=follow_redirects,
            timeout=10,
        )
        self._relax_cookie_secure()
        self._sync_csrf(resp)
        return resp

    def put(self, path: str, json_body=None):
        resp = self.session.put(
            f"{self.base_url}{path}",
            json=json_body,
            headers=self._headers(ajax=True),
            allow_redirects=False,
            timeout=10,
        )
        self._relax_cookie_secure()
        return resp

    def delete(self, path: str):
        resp = self.session.delete(
            f"{self.base_url}{path}",
            headers=self._headers(ajax=True),
            allow_redirects=False,
            timeout=10,
        )
        self._relax_cookie_secure()
        return resp


class LiveSmokeTests(unittest.TestCase):
    def setUp(self) -> None:
        if not RUN_SMOKE:
            self.skipTest("Set ENABLE_SMOKE_TESTS=1 (or run python tests/test_smoke.py) with a live server")

    def test_end_to_end_smoke_flow(self) -> None:
        import redis

        client = LiveVaultClient(BASE_URL)
        r = redis.from_url(REDIS_URL, decode_responses=True, protocol=2)
        email = f"smoke_{int(time.time())}_{secrets.token_hex(3)}@example.com"
        mixed_email = f"  {email.upper()} "
        password = "SmokeTestPassword!9"
        secret_code = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(12))

        # 1. Public pages and security headers.
        for path in ("/login", "/signup", "/terms", "/robots.txt", "/sitemap.xml"):
            resp = client.get(path)
            self.assertEqual(resp.status_code, 200, f"{path} returned {resp.status_code}")
            self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("no-store", resp.headers.get("Cache-Control", ""))

        unauth = client.get("/api/records", ajax=True, follow_redirects=False)
        self.assertIn(unauth.status_code, (302, 401, 403))

        # 2. Signup OTP request, rate-limit check, normalized OTP verification, and account creation.
        resp = client.get("/signup")
        self.assertEqual(resp.status_code, 200)
        self.assertIsNotNone(client.csrf_token)
        self.assertIn("SameSite=Strict", resp.headers.get("Set-Cookie", ""))

        resp = client.post(
            "/request_signup_otp",
            data={"email": mixed_email, "name": "Smoke User", "csrf_token": client.csrf_token},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("If the email is eligible, a verification code has been sent.", resp.text)

        # Immediate repeat for same email (different case) must hit per-email 1/30s limit.
        rate_limited = client.post(
            "/request_signup_otp",
            data={"email": email.lower(), "name": "Smoke User", "csrf_token": client.csrf_token},
            follow_redirects=False,
        )
        self.assertEqual(rate_limited.status_code, 429)

        signup_code = _wait_for_otp(r, f"signup_otp:{email}")
        bad_otp = client.post(
            "/verify_signup_otp",
            data={"email": mixed_email, "otp": "000000", "csrf_token": client.csrf_token},
        )
        self.assertEqual(bad_otp.status_code, 200)
        self.assertIn("Invalid OTP.", bad_otp.text)

        verified = client.post(
            "/verify_signup_otp",
            data={"email": mixed_email, "otp": signup_code, "csrf_token": client.csrf_token},
        )
        self.assertEqual(verified.status_code, 200)
        self.assertIn("/set_password", verified.url)

        salt_resp = client.get("/set_password/get_salt", ajax=True)
        self.assertEqual(salt_resp.status_code, 200)
        salt = _b64decode(salt_resp.json()["salt"])
        self.assertEqual(len(salt), 16)

        key1 = _derive_key_argon2id(password, salt)
        verifier = _b64encode(_hkdf_derive(key1, b"login-verifier", 32))

        created = client.post(
            "/create_account",
            data={"verifier": verifier, "csrf_token": client.csrf_token},
        )
        self.assertEqual(created.status_code, 200)
        self.assertIn("/vault", created.url)

        account_deleted = False
        try:
            # 3. Normal vault CRUD using versioned v1 + AAD ciphertexts.
            record_id = _generate_record_id()
            ct_v1 = _encrypt_record_v1(key1, record_id, "Smoke Title", "Smoke Notes")
            res = client.post("/api/records", json_body={"id": record_id, "ciphertext": ct_v1}, ajax=True)
            self.assertEqual(res.status_code, 201, res.text)
            self.assertEqual(res.json()["id"], record_id)

            dup = client.post("/api/records", json_body={"id": record_id, "ciphertext": ct_v1}, ajax=True)
            self.assertEqual(dup.status_code, 409)

            recs = client.get("/api/records", ajax=True).json()
            mine = next(item for item in recs if item["id"] == record_id)
            self.assertNotIn("preview", mine)
            self.assertTrue(mine["created_at"].endswith("+00:00"))
            self.assertEqual(
                _decrypt_record_v1(key1, record_id, mine["ciphertext"]),
                {"title": "Smoke Title", "notes": "Smoke Notes", "files": []},
            )

            ct_updated = _encrypt_record_v1(key1, record_id, "Updated Title", "Updated Notes")
            self.assertEqual(client.put(f"/api/records/{record_id}", json_body={"ciphertext": ct_updated}).status_code, 200)
            recs = client.get("/api/records", ajax=True).json()
            mine = next(item for item in recs if item["id"] == record_id)
            self.assertEqual(
                _decrypt_record_v1(key1, record_id, mine["ciphertext"])["title"],
                "Updated Title",
            )

            quota = client.get("/api/user_quota", ajax=True).json()
            self.assertEqual(quota["record_count"], 1)
            self.assertFalse(quota["has_secret"])

            # 4. Secret vault setup, create, PUT update (regression check for 405), and delete.
            sec_salt_resp = client.get("/secret/setup", ajax=True)
            self.assertEqual(sec_salt_resp.status_code, 200)
            sec_salt = _b64decode(sec_salt_resp.json()["salt"])
            key2 = _derive_key_argon2id(secret_code, sec_salt)
            secret_key = _hkdf_derive(key1 + key2, b"secret-vault-key", 32)
            secret_verifier = _b64encode(_hkdf_derive(key1 + key2, b"secret-vault-verifier", 32))

            sec_setup = client.post("/secret/setup", data={"secret_verifier": secret_verifier}, ajax=True)
            self.assertEqual(sec_setup.status_code, 200)
            self.assertTrue(sec_setup.json()["success"])

            sec_id = _generate_record_id()
            sec_ct = _encrypt_record_v1(secret_key, sec_id, "Secret Title", "Secret Notes")
            self.assertEqual(
                client.post("/api/secret/records", json_body={"id": sec_id, "ciphertext": sec_ct}, ajax=True).status_code,
                201,
            )
            sec_ct_upd = _encrypt_record_v1(secret_key, sec_id, "Secret Edited", "New Notes")
            self.assertEqual(client.put(f"/api/secret/records/{sec_id}", json_body={"ciphertext": sec_ct_upd}).status_code, 200)
            sec_recs = client.get("/api/secret/records", ajax=True).json()
            sec_item = next(item for item in sec_recs if item["id"] == sec_id)
            self.assertEqual(
                _decrypt_record_v1(secret_key, sec_id, sec_item["ciphertext"])["title"],
                "Secret Edited",
            )
            self.assertEqual(client.delete(f"/api/secret/records/{sec_id}").status_code, 200)

            # 5. delete_account returns 401 JSON on wrong password without deleting account or records.
            wrong_verifier = _b64encode(secrets.token_bytes(32))
            bad_del = client.post("/delete_account", data={"verifier": wrong_verifier}, ajax=True, follow_redirects=False)
            self.assertEqual(bad_del.status_code, 401)
            self.assertTrue(any(item["id"] == record_id for item in client.get("/api/records", ajax=True).json()))

            # 6. Logout -> Login OTP -> verify locked guards -> decoy vault -> real unlock.
            client.get("/logout")
            client.post("/send_login_otp", data={"email": email, "csrf_token": client.csrf_token})
            login_code = _wait_for_otp(r, f"login_otp:{email}")
            client.post("/verify_login", data={"email": email, "otp": login_code, "csrf_token": client.csrf_token})

            self.assertEqual(client.get("/api/records", ajax=True, follow_redirects=False).status_code, 403)
            self.assertEqual(client.get("/secret/setup", ajax=True, follow_redirects=False).status_code, 403)
            self.assertEqual(client.get("/api/secret/get_salt", ajax=True, follow_redirects=False).status_code, 403)

            decoy_unlock = client.post("/unlock", data={"verifier": wrong_verifier}, ajax=True, follow_redirects=False)
            self.assertEqual(decoy_unlock.status_code, 200)
            self.assertTrue(decoy_unlock.json()["success"])

            decoy_recs = client.get("/api/records", ajax=True).json()
            self.assertTrue(all("preview" not in item for item in decoy_recs))
            self.assertTrue(all(set(item.keys()) == {"id", "ciphertext", "created_at"} for item in decoy_recs))
            self.assertTrue(len(decoy_recs) >= 1)
            self.assertFalse(any(item["id"] == record_id for item in decoy_recs))
            self.assertFalse(client.get("/api/user_quota", ajax=True).json()["has_secret"])
            self.assertEqual(client.put(f"/api/records/{record_id}", json_body={"ciphertext": ct_v1}).status_code, 404)
            self.assertEqual(client.delete(f"/api/records/{record_id}").status_code, 404)
            self.assertEqual(client.get("/api/secret/get_salt", ajax=True).status_code, 403)
            self.assertEqual(client.get("/secret/setup", ajax=True).status_code, 403)
            self.assertEqual(client.post("/secret/unlock", data={"secret_verifier": secret_verifier}, ajax=True).status_code, 403)
            self.assertEqual(client.post("/delete_account", data={"verifier": verifier}, ajax=True, follow_redirects=False).status_code, 403)

            real_unlock = client.post("/unlock", data={"verifier": verifier}, ajax=True, follow_redirects=False)
            self.assertEqual(real_unlock.status_code, 200)
            self.assertTrue(real_unlock.json()["success"])

            real_recs = client.get("/api/records", ajax=True).json()
            self.assertTrue(any(item["id"] == record_id and "preview" not in item for item in real_recs))
            self.assertTrue(client.get("/api/user_quota", ajax=True).json()["has_secret"])

            self.assertEqual(client.delete(f"/api/records/{record_id}").status_code, 200)
        finally:
            # Always clean up the test account if we are still authenticated.
            if not account_deleted:
                del_resp = client.post("/delete_account", data={"verifier": verifier}, ajax=True, follow_redirects=False)
                del_json = del_resp.json() if "application/json" in del_resp.headers.get("Content-Type", "") else {}
                if del_resp.status_code == 200 and del_json.get("ok"):
                    account_deleted = True
                else:
                    # Re-unlock with real verifier in case an assertion failed during decoy mode.
                    client.post("/unlock", data={"verifier": verifier}, ajax=True, follow_redirects=False)
                    del_resp = client.post("/delete_account", data={"verifier": verifier}, ajax=True, follow_redirects=False)
                    del_json = del_resp.json() if "application/json" in del_resp.headers.get("Content-Type", "") else {}
                    account_deleted = del_resp.status_code == 200 and del_json.get("ok")
        self.assertTrue(account_deleted, "Failed to clean up smoke test account")


if __name__ == "__main__":
    RUN_SMOKE = True
    os.environ["ENABLE_SMOKE_TESTS"] = "1"
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LiveSmokeTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
