"""Real Flask test_client() integration & exploit-regression tests for ZK-Vault.

Imports the actual Flask app, runs requests through routing, CSRFProtect,
Talisman, Flask-Limiter, Flask-Session (Redis), before_request, SQLAlchemy
(MySQL), and RedisOTP. Only outbound email and GeoIP lookups are stubbed.

Run locally against MySQL + Redis (after `alembic upgrade head`):
    ENABLE_INTEGRATION_TESTS=1 python tests/test_app_integration.py
    ENABLE_INTEGRATION_TESTS=1 pytest tests/test_app_integration.py -v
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
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RUN_INTEGRATION = os.getenv("ENABLE_INTEGRATION_TESTS", "").lower() in ("1", "true", "yes")
CIPHERTEXT_VERSION = 0x01
BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
CSRF_META_RE = re.compile(r'name="csrf-token"\s+content="([^"]+)"')
CSRF_INPUT_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text)


def _gen_record_id() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(8)).decode("ascii").rstrip("=")


def _gen_secret_code() -> str:
    return "".join(secrets.choice(BASE32_ALPHABET) for _ in range(12))


def _gen_password() -> str:
    return f"IntTest!9{secrets.token_urlsafe(12)}"


def _derive_key(secret_text: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=secret_text.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
    )


def _hkdf_derive(key_material: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=b"\x00" * 32,
        info=info,
    ).derive(key_material)


def _encrypt_record_v1(key: bytes, record_id: str, title: str, notes: str) -> str:
    iv = secrets.token_bytes(12)
    aad = bytes([CIPHERTEXT_VERSION]) + f"record:{record_id}".encode("utf-8")
    payload = json.dumps({"title": title, "notes": notes, "files": []}).encode("utf-8")
    ct = AESGCM(key).encrypt(iv, payload, aad)
    return _b64e(bytes([CIPHERTEXT_VERSION]) + iv + ct)


def _decrypt_record_v1(key: bytes, record_id: str, b64_ct: str) -> dict:
    raw = _b64d(b64_ct)
    if len(raw) < 1 + 12 + 16 or raw[0] != CIPHERTEXT_VERSION:
        raise ValueError("Invalid ciphertext envelope")
    aad = bytes([CIPHERTEXT_VERSION]) + f"record:{record_id}".encode("utf-8")
    plain = AESGCM(key).decrypt(raw[1:13], raw[13:], aad)
    return json.loads(plain.decode("utf-8"))


def _extract_csrf(html: str) -> str:
    m = CSRF_META_RE.search(html) or CSRF_INPUT_RE.search(html)
    if not m:
        raise AssertionError("CSRF token not found in HTML response")
    return m.group(1)


class FlaskAppIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not RUN_INTEGRATION:
            raise unittest.SkipTest(
                "Set ENABLE_INTEGRATION_TESTS=1 (with MySQL and Redis running) to run Flask integration tests"
            )
        # Ensure real ProxyFix behavior defaults to untrusted (0 hops) unless overridden.
        os.environ.setdefault("TRUST_PROXY_HOPS", "0")

        import app as app_module

        cls.mod = app_module
        cls.flask_app = app_module.app
        cls.redis = app_module.redis_client
        cls.sent_emails: list[tuple[str, str, str]] = []
        cls.created_emails: set[str] = set()
        cls.created_user_ids: set[str] = set()
        cls.used_ips: set[str] = set()

        def _fake_send_email(to: str, subject: str, body: str, sync: bool = False) -> bool:
            cls.sent_emails.append((to, subject, body))
            return True

        cls._email_patch = patch.object(app_module, "send_email", side_effect=_fake_send_email)
        cls._geo_patch = patch.object(app_module, "get_ip_location", return_value="Test Location")
        cls._email_patch.start()
        cls._geo_patch.start()

    @classmethod
    def tearDownClass(cls) -> None:
        if not hasattr(cls, "mod"):
            return
        try:
            cls._email_patch.stop()
            cls._geo_patch.stop()
        finally:
            try:
                for email in cls.created_emails:
                    idx = cls.mod.make_email_index(email)
                    user = cls.mod.db_session.query(cls.mod.User).filter_by(email_index=idx).first()
                    if user:
                        cls.created_user_ids.add(user.id)
                        cls.mod.db_session.delete(user)
                for uid in list(cls.created_user_ids):
                    user = cls.mod.db_session.query(cls.mod.User).filter_by(id=uid).first()
                    if user:
                        cls.mod.db_session.delete(user)
                cls.mod.db_session.commit()
            finally:
                cls.mod.db_session.remove()

            for email in cls.created_emails:
                for prefix in ("signup_otp:", "login_otp:"):
                    cls.redis.delete(f"{prefix}{email}")
                    cls.redis.delete(f"{prefix}{email}:attempts")
            for uid in cls.created_user_ids:
                cls.redis.delete(f"decoy_alert_sent:{uid}")
                cls.redis.delete(f"secret_reauth_otp:{uid}")
                cls.redis.delete(f"secret_reauth_attempts:{uid}")
            for ip in cls.used_ips:
                for key in cls.redis.scan_iter(f"*{ip}*"):
                    cls.redis.delete(key)
            for email in cls.created_emails:
                for key in cls.redis.scan_iter(f"*{email}*"):
                    cls.redis.delete(key)

    def _new_client(self, ip: str):
        self.used_ips.add(ip)
        return self.flask_app.test_client()

    def _env(self, ip: str, xff: str | None = None) -> dict:
        env = {"REMOTE_ADDR": ip}
        if xff is not None:
            env["HTTP_X_FORWARDED_FOR"] = xff
        return env

    def _signup_account(self, ip: str, email: str | None = None):
        """Run full real signup + password creation through Flask test_client."""
        email = (email or f"int_{int(time.time())}_{secrets.token_hex(4)}@example.com").strip().lower()
        self.created_emails.add(email)
        password = _gen_password()
        client = self._new_client(ip)

        resp = client.get("/signup", environ_overrides=self._env(ip))
        self.assertEqual(resp.status_code, 200)
        csrf = _extract_csrf(resp.get_data(as_text=True))

        # Request signup OTP with mixed-case / padded email to exercise normalization.
        resp = client.post(
            "/request_signup_otp",
            data={"email": f"  {email.upper()}  ", "name": "Integration User", "csrf_token": csrf},
            environ_overrides=self._env(ip),
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("If the email is eligible, a verification code has been sent.", resp.get_data(as_text=True))

        otp_raw = self.redis.get(f"signup_otp:{email}")
        self.assertIsNotNone(otp_raw)
        otp_code = json.loads(otp_raw)["code"]

        resp = client.post(
            "/verify_signup_otp",
            data={"email": f"  {email.upper()} ", "otp": otp_code, "csrf_token": csrf},
            follow_redirects=True,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("/set_password", resp.request.path)
        csrf = _extract_csrf(resp.get_data(as_text=True))

        salt_resp = client.get(
            "/set_password/get_salt",
            headers={"X-Requested-With": "XMLHttpRequest"},
            environ_overrides=self._env(ip),
        )
        self.assertEqual(salt_resp.status_code, 200)
        salt = _b64d(salt_resp.get_json()["salt"])
        key1 = _derive_key(password, salt)
        verifier = _b64e(_hkdf_derive(key1, b"login-verifier"))

        resp = client.post(
            "/create_account",
            data={"verifier": verifier, "csrf_token": csrf},
            follow_redirects=True,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.request.path, "/vault")
        csrf = _extract_csrf(resp.get_data(as_text=True))

        user = self.mod.db_session.query(self.mod.User).filter_by(email_index=self.mod.make_email_index(email)).first()
        self.assertIsNotNone(user)
        self.created_user_ids.add(user.id)
        self.mod.db_session.remove()
        return client, csrf, email, user.id, key1, verifier

    def test_01_headers_cookies_and_csrf_enforced(self) -> None:
        ip = "198.51.100.11"
        client = self._new_client(ip)
        resp = client.get("/signup", environ_overrides=self._env(ip))
        self.assertEqual(resp.status_code, 200)
        self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        set_cookies = " | ".join(resp.headers.getlist("Set-Cookie"))
        self.assertIn("SameSite=Strict", set_cookies)

        no_csrf_email = f"nocsrf_{secrets.token_hex(3)}@example.com"
        no_csrf = client.post(
            "/request_signup_otp",
            data={"email": no_csrf_email, "name": "No CSRF"},
            environ_overrides=self._env(ip),
        )
        self.assertEqual(no_csrf.status_code, 302)
        self.assertIn("/login", no_csrf.headers.get("Location", ""))
        self.assertIsNone(self.redis.get(f"signup_otp:{no_csrf_email}"))

        no_csrf_api = client.post(
            "/api/records",
            json={"ciphertext": "abc"},
            environ_overrides=self._env(ip),
        )
        self.assertEqual(no_csrf_api.status_code, 403)
        self.assertIn("CSRF", no_csrf_api.get_json().get("error", ""))

    def test_02_proxy_fix_disabled_blocks_xff_rate_limit_bypass(self) -> None:
        # With TRUST_PROXY_HOPS=0, rotating X-Forwarded-For must NOT bypass the 3/min IP limit.
        self.assertEqual(int(os.getenv("TRUST_PROXY_HOPS", "0")), 0)
        ip = "198.51.100.12"
        client = self._new_client(ip)
        resp = client.get("/signup", environ_overrides=self._env(ip))
        csrf = _extract_csrf(resp.get_data(as_text=True))

        statuses = []
        for idx in range(4):
            email = f"xff_{idx}_{secrets.token_hex(3)}@example.com"
            self.created_emails.add(email)
            r = client.post(
                "/request_signup_otp",
                data={"email": email, "name": "Spoof Test", "csrf_token": csrf},
                headers={"X-Forwarded-For": f"203.0.113.{idx + 1}"},
                environ_overrides=self._env(ip, xff=f"203.0.113.{idx + 1}"),
            )
            statuses.append(r.status_code)

        self.assertEqual(statuses[:3], [200, 200, 200])
        self.assertEqual(statuses[3], 429)

    def test_03_signup_anti_enumeration_and_otp_attempt_persistence(self) -> None:
        ip_existing = "198.51.100.13"
        _c, _csrf, existing_email, _uid, _k1, _v = self._signup_account(ip_existing)

        # Wait out nothing: use a fresh IP and clear the 1/30s per-email limiter key to test parity.
        for key in self.redis.scan_iter(f"*{existing_email}*"):
            if key.startswith("LIMITS:"):
                self.redis.delete(key)

        self.sent_emails.clear()
        ip_probe = "198.51.100.14"
        probe_client = self._new_client(ip_probe)
        csrf = _extract_csrf(probe_client.get("/signup", environ_overrides=self._env(ip_probe)).get_data(as_text=True))

        resp_existing = probe_client.post(
            "/request_signup_otp",
            data={"email": existing_email, "name": "Probe", "csrf_token": csrf},
            environ_overrides=self._env(ip_probe),
        )
        self.assertEqual(resp_existing.status_code, 200)
        self.assertIn("If the email is eligible, a verification code has been sent.", resp_existing.get_data(as_text=True))
        self.assertIsNone(self.redis.get(f"login_otp:{existing_email}"))
        self.assertIn("Already Registered", self.sent_emails[-1][1])

        fresh_email = f"enum_{secrets.token_hex(4)}@example.com"
        self.created_emails.add(fresh_email)
        resp_new = probe_client.post(
            "/request_signup_otp",
            data={"email": fresh_email, "name": "Probe", "csrf_token": csrf},
            environ_overrides=self._env(ip_probe),
        )
        self.assertEqual(resp_new.status_code, 200)
        self.assertIn("If the email is eligible, a verification code has been sent.", resp_new.get_data(as_text=True))

        # Verify failed OTP attempts persist across OTP reissue.
        for _ in range(3):
            bad = probe_client.post(
                "/verify_signup_otp",
                data={"email": fresh_email, "otp": "000000", "csrf_token": csrf},
                environ_overrides=self._env(ip_probe),
            )
            self.assertEqual(bad.status_code, 200)
            self.assertIn("Invalid OTP.", bad.get_data(as_text=True))

        self.mod.signup_otp.set_otp(fresh_email, "987654")
        self.assertEqual(self.redis.get(f"signup_otp:{fresh_email}:attempts"), "3")

        # Remaining 2 wrong attempts + 6th attempt must exhaust and delete only the OTP key.
        for _ in range(3):
            probe_client.post(
                "/verify_signup_otp",
                data={"email": fresh_email, "otp": "000000", "csrf_token": csrf},
                environ_overrides=self._env(ip_probe),
            )
        self.assertIsNone(self.redis.get(f"signup_otp:{fresh_email}"))
        self.assertGreater(int(self.redis.get(f"signup_otp:{fresh_email}:attempts")), 5)

    def test_04_full_vault_secret_decoy_change_password_reauth_and_delete(self) -> None:
        ip = "198.51.100.15"
        client, csrf, email, uid, key1, verifier = self._signup_account(ip)
        ajax_headers = {"X-CSRFToken": csrf, "X-Requested-With": "XMLHttpRequest"}

        # A. Normal CRUD + v1 client ID validation & collision.
        bad_id = client.post(
            "/api/records",
            json={"id": "bad!", "ciphertext": "abc"},
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(bad_id.status_code, 400)

        rec_id = _gen_record_id()
        ct1 = _encrypt_record_v1(key1, rec_id, "Alpha", "Secret note")
        created = client.post(
            "/api/records",
            json={"id": rec_id, "ciphertext": ct1},
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.get_json()["id"], rec_id)

        dup = client.post(
            "/api/records",
            json={"id": rec_id, "ciphertext": ct1},
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(dup.status_code, 409)

        recs = client.get("/api/records", headers=ajax_headers, environ_overrides=self._env(ip)).get_json()
        item = next(r for r in recs if r["id"] == rec_id)
        self.assertNotIn("preview", item)
        self.assertTrue(item["created_at"].endswith("+00:00"))
        self.assertEqual(_decrypt_record_v1(key1, rec_id, item["ciphertext"])["title"], "Alpha")

        ct2 = _encrypt_record_v1(key1, rec_id, "Alpha Edited", "Updated")
        self.assertEqual(
            client.put(
                f"/api/records/{rec_id}",
                json={"ciphertext": ct2},
                headers=ajax_headers,
                environ_overrides=self._env(ip),
            ).status_code,
            200,
        )

        # B. Secret vault setup, CRUD, PUT update (405 regression), and re-auth reset.
        sec_salt_resp = client.get("/secret/setup", headers=ajax_headers, environ_overrides=self._env(ip))
        self.assertEqual(sec_salt_resp.status_code, 200)
        sec_salt = _b64d(sec_salt_resp.get_json()["salt"])
        secret_code = _gen_secret_code()
        key2 = _derive_key(secret_code, sec_salt)
        secret_key = _hkdf_derive(key1 + key2, b"secret-vault-key")
        secret_verifier = _b64e(_hkdf_derive(key1 + key2, b"secret-vault-verifier"))

        sec_setup = client.post(
            "/secret/setup",
            data={"secret_verifier": secret_verifier},
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(sec_setup.status_code, 200)
        self.assertTrue(sec_setup.get_json()["success"])

        sec_id = _gen_record_id()
        sec_ct1 = _encrypt_record_v1(secret_key, sec_id, "Hidden", "Classified")
        self.assertEqual(
            client.post(
                "/api/secret/records",
                json={"id": sec_id, "ciphertext": sec_ct1},
                headers=ajax_headers,
                environ_overrides=self._env(ip),
            ).status_code,
            201,
        )
        sec_ct2 = _encrypt_record_v1(secret_key, sec_id, "Hidden Edited", "Updated")
        self.assertEqual(
            client.put(
                f"/api/secret/records/{sec_id}",
                json={"ciphertext": sec_ct2},
                headers=ajax_headers,
                environ_overrides=self._env(ip),
            ).status_code,
            200,
        )

        # Trigger secret re-auth state and verify blank OTP is rejected before incrementing,
        # and valid OTP clears secret_failed_attempts + secret_lock_until.
        user = self.mod.db_session.query(self.mod.User).filter_by(id=uid).first()
        user.secret_reauthentication_required = True
        user.secret_failed_attempts = 5
        user.secret_lock_until = self.mod.utc_now().replace(tzinfo=None) + timedelta(minutes=30)
        self.mod.db_session.commit()
        self.mod.db_session.remove()

        self.assertEqual(
            client.post("/secret/reauth", data={"csrf_token": csrf}, environ_overrides=self._env(ip)).status_code,
            200,
        )
        reauth_otp = json.loads(self.redis.get(f"secret_reauth_otp:{uid}"))["code"]
        blank_resp = client.post(
            "/secret/reauth/verify",
            data={"otp": "   ", "csrf_token": csrf},
            follow_redirects=False,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(blank_resp.status_code, 302)
        self.assertEqual(self.redis.get(f"secret_reauth_attempts:{uid}"), "0")

        ok_resp = client.post(
            "/secret/reauth/verify",
            data={"otp": reauth_otp, "csrf_token": csrf},
            follow_redirects=False,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(ok_resp.status_code, 302)
        user = self.mod.db_session.query(self.mod.User).filter_by(id=uid).first()
        self.assertFalse(user.secret_reauthentication_required)
        self.assertEqual(user.secret_failed_attempts, 0)
        self.assertIsNone(user.secret_lock_until)
        self.mod.db_session.remove()

        # C. Logout -> login OTP -> OTP-only access must be blocked (403) -> decoy mode -> real unlock.
        client.get("/logout", environ_overrides=self._env(ip))
        csrf = _extract_csrf(client.get("/login", environ_overrides=self._env(ip)).get_data(as_text=True))
        client.post(
            "/send_login_otp",
            data={"email": email, "csrf_token": csrf},
            environ_overrides=self._env(ip),
        )
        login_otp = json.loads(self.redis.get(f"login_otp:{email}"))["code"]
        resp = client.post(
            "/verify_login",
            data={"email": email, "otp": login_otp, "csrf_token": csrf},
            follow_redirects=True,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(resp.status_code, 200)
        csrf = _extract_csrf(resp.get_data(as_text=True))
        ajax_headers = {"X-CSRFToken": csrf, "X-Requested-With": "XMLHttpRequest"}

        for path in ("/api/records", "/secret/setup", "/secret/unlock", "/api/secret/get_salt"):
            self.assertEqual(
                client.get(path, headers=ajax_headers, environ_overrides=self._env(ip)).status_code,
                403,
                f"OTP-only GET {path} should return 403",
            )
        self.assertEqual(
            client.post(
                "/secret/setup",
                data={"secret_verifier": secret_verifier},
                headers=ajax_headers,
                environ_overrides=self._env(ip),
            ).status_code,
            403,
        )

        wrong_verifier = _b64e(secrets.token_bytes(32))
        decoy_resp = client.post(
            "/unlock",
            data={"verifier": wrong_verifier},
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(decoy_resp.status_code, 200)
        self.assertTrue(decoy_resp.get_json()["success"])
        with client.session_transaction() as sess:
            self.assertFalse(sess.get("vault_unlocked"))
            self.assertTrue(sess.get("decoy_mode"))

        decoy_recs_resp = client.get("/api/records", headers=ajax_headers, environ_overrides=self._env(ip))
        decoy_raw_body = decoy_recs_resp.get_data(as_text=True)
        decoy_recs = decoy_recs_resp.get_json()
        self.assertTrue(len(decoy_recs) >= 1)
        self.assertTrue(all(set(r.keys()) == {"id", "ciphertext", "created_at"} for r in decoy_recs))
        real_ids = {rec_id, sec_id}
        real_ciphertexts = {ct1, ct2, sec_ct1, sec_ct2}
        self.assertFalse(any(r["id"] in real_ids for r in decoy_recs))
        self.assertFalse(any(r["ciphertext"] in real_ciphertexts for r in decoy_recs))
        for forbidden in real_ids | real_ciphertexts:
            self.assertNotIn(forbidden, decoy_raw_body)
        for r in decoy_recs:
            with self.assertRaises(Exception):
                _decrypt_record_v1(key1, r["id"], r["ciphertext"])
            with self.assertRaises(Exception):
                _decrypt_record_v1(secret_key, r["id"], r["ciphertext"])
        self.assertFalse(
            client.get("/api/user_quota", headers=ajax_headers, environ_overrides=self._env(ip)).get_json()["has_secret"]
        )
        self.assertEqual(
            client.put(f"/api/records/{rec_id}", json={"ciphertext": ct1}, headers=ajax_headers, environ_overrides=self._env(ip)).status_code,
            404,
        )
        self.assertEqual(
            client.delete(f"/api/records/{rec_id}", headers=ajax_headers, environ_overrides=self._env(ip)).status_code,
            404,
        )
        self.assertEqual(
            client.post("/delete_account", data={"verifier": verifier}, headers=ajax_headers, environ_overrides=self._env(ip)).status_code,
            403,
        )

        # Real unlock restores normal access and secret flag.
        real_resp = client.post(
            "/unlock",
            data={"verifier": verifier},
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(real_resp.status_code, 200)
        self.assertTrue(real_resp.get_json()["success"])
        with client.session_transaction() as sess:
            self.assertTrue(sess.get("vault_unlocked"))
            self.assertFalse(sess.get("decoy_mode"))

        real_recs = client.get("/api/records", headers=ajax_headers, environ_overrides=self._env(ip)).get_json()
        real_item = next(r for r in real_recs if r["id"] == rec_id)
        self.assertEqual(real_item["ciphertext"], ct2)
        self.assertTrue(
            client.get("/api/user_quota", headers=ajax_headers, environ_overrides=self._env(ip)).get_json()["has_secret"]
        )

        # D. change_password rejects duplicate IDs atomically, then succeeds and heals record_count.
        new_pw = _gen_password()
        new_salt = secrets.token_bytes(16)
        new_key1 = _derive_key(new_pw, new_salt)
        new_verifier = _b64e(_hkdf_derive(new_key1, b"login-verifier"))
        new_sec_salt = secrets.token_bytes(16)
        new_key2 = _derive_key(secret_code, new_sec_salt)
        new_secret_key = _hkdf_derive(new_key1 + new_key2, b"secret-vault-key")
        new_secret_verifier = _b64e(_hkdf_derive(new_key1 + new_key2, b"secret-vault-verifier"))

        dup_cp = client.post(
            "/api/change_password",
            json={
                "old_verifier": verifier,
                "new_salt": _b64e(new_salt),
                "new_verifier": new_verifier,
                "old_secret_verifier": secret_verifier,
                "new_secret_salt": _b64e(new_sec_salt),
                "new_secret_verifier": new_secret_verifier,
                "records": [{"id": rec_id, "ciphertext": ct2}, {"id": rec_id, "ciphertext": ct2}],
                "secret_records": [{"id": sec_id, "ciphertext": sec_ct2}],
            },
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(dup_cp.status_code, 400)

        new_ct = _encrypt_record_v1(new_key1, rec_id, "Alpha Edited", "Updated")
        new_sec_ct = _encrypt_record_v1(new_secret_key, sec_id, "Hidden Edited", "Updated")
        ok_cp = client.post(
            "/api/change_password",
            json={
                "old_verifier": verifier,
                "new_salt": _b64e(new_salt),
                "new_verifier": new_verifier,
                "old_secret_verifier": secret_verifier,
                "new_secret_salt": _b64e(new_sec_salt),
                "new_secret_verifier": new_secret_verifier,
                "records": [{"id": rec_id, "ciphertext": new_ct}],
                "secret_records": [{"id": sec_id, "ciphertext": new_sec_ct}],
            },
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(ok_cp.status_code, 200)
        self.assertTrue(ok_cp.get_json()["ok"])

        user = self.mod.db_session.query(self.mod.User).filter_by(id=uid).first()
        self.assertEqual(user.record_count, 2)
        self.mod.db_session.remove()

        # Clear the 1/30s per-email send_login_otp limiter key for this test email
        # so the post-password-change login runs immediately without sleeping 30s.
        for key in self.redis.scan_iter(f"*{email}*"):
            if key.startswith("LIMITS:"):
                self.redis.delete(key)

        # Re-login with new verifier; verify delete_account returns 401 then 200.
        csrf = _extract_csrf(client.get("/login", environ_overrides=self._env(ip)).get_data(as_text=True))
        otp_req = client.post(
            "/send_login_otp",
            data={"email": email, "csrf_token": csrf},
            environ_overrides=self._env(ip),
        )
        self.assertEqual(otp_req.status_code, 302)
        self.assertIn("/login", otp_req.headers.get("Location", ""))
        login_otp2 = json.loads(self.redis.get(f"login_otp:{email}"))["code"]
        resp = client.post(
            "/verify_login",
            data={"email": email, "otp": login_otp2, "csrf_token": csrf},
            follow_redirects=True,
            environ_overrides=self._env(ip),
        )
        csrf = _extract_csrf(resp.get_data(as_text=True))
        ajax_headers = {"X-CSRFToken": csrf, "X-Requested-With": "XMLHttpRequest"}
        self.assertEqual(
            client.post("/unlock", data={"verifier": new_verifier}, headers=ajax_headers, environ_overrides=self._env(ip)).status_code,
            200,
        )

        # Wrong password returns 401 JSON without deleting the account.
        bad_del = client.post(
            "/delete_account",
            data={"verifier": wrong_verifier},
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(bad_del.status_code, 401)
        self.assertIsNotNone(self.mod.db_session.query(self.mod.User).filter_by(id=uid).first())
        self.mod.db_session.remove()

        # Delete succeeds with 200 JSON.
        good_del = client.post(
            "/delete_account",
            data={"verifier": new_verifier},
            headers=ajax_headers,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(good_del.status_code, 200)
        self.assertTrue(good_del.get_json()["ok"])
        self.assertIsNone(self.mod.db_session.query(self.mod.User).filter_by(id=uid).first())
        self.mod.db_session.remove()

    def test_05_terminate_sessions_locks_for_120_minutes(self) -> None:
        ip = "198.51.100.16"
        client, csrf, _email, uid, _k1, verifier = self._signup_account(ip)
        token = self.mod.generate_logout_token(uid)

        confirm = client.get(f"/terminate_sessions/{token}", environ_overrides=self._env(ip))
        self.assertEqual(confirm.status_code, 200)
        self.assertIn("2 hours", confirm.get_data(as_text=True))

        done = client.post(
            f"/terminate_sessions/{token}",
            data={"csrf_token": csrf},
            follow_redirects=False,
            environ_overrides=self._env(ip),
        )
        self.assertEqual(done.status_code, 302)

        user = self.mod.db_session.query(self.mod.User).filter_by(id=uid).first()
        remaining = (self.mod._as_utc(user.logout_cooldown_until) - self.mod.utc_now()).total_seconds()
        self.assertGreater(remaining, 115 * 60)
        self.assertLessEqual(remaining, 121 * 60)
        self.mod.db_session.remove()


if __name__ == "__main__":
    RUN_INTEGRATION = True
    os.environ["ENABLE_INTEGRATION_TESTS"] = "1"
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(FlaskAppIntegrationTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
