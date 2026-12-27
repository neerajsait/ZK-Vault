"""Self-contained unit, security, migration, and static invariant tests for ZK-Vault.

Runs with either stdlib unittest or pytest without MySQL, Redis, or SMTP:
    python -m unittest discover -s tests -v
    pytest tests/test_security_units.py -v
"""
from __future__ import annotations

import ast
import base64
import builtins
import datetime
import hashlib
import hmac
import importlib.util
import json
import logging
import os
import re
import secrets
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_PATH = ROOT / "app.py"
MIGRATION_ENV_PATH = ROOT / "migrations" / "env.py"
MIGRATION_0001_PATH = ROOT / "migrations" / "versions" / "0001_initial_schema.py"
TEMPLATES_DIR = ROOT / "templates"
HASH_WASM_PATH = ROOT / "static" / "vendor" / "hash-wasm.js"

APP_SRC = APP_PATH.read_text(encoding="utf-8")
APP_TREE = ast.parse(APP_SRC)


def _extract_def(name: str, source: str = APP_SRC, tree: ast.Module = APP_TREE) -> str:
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == name:
            segment = ast.get_source_segment(source, node)
            if segment is not None:
                return segment
    raise KeyError(f"Definition {name!r} not found")


def _extract_node(name: str, tree: ast.Module = APP_TREE) -> ast.AST:
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == name:
            return node
    raise KeyError(f"AST node {name!r} not found")


class FakeRedis:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.get_calls = 0
        self.incr_calls = 0

    def set(self, key: str, value: object, ex: int | None = None, nx: bool = False) -> bool:
        if nx and key in self.data:
            return False
        self.data[key] = str(value)
        self.ttls[key] = ex if ex is not None else -1
        return True

    def setex(self, key: str, ttl: int, value: object) -> None:
        self.data[key] = str(value)
        self.ttls[key] = ttl

    def get(self, key: str) -> str | None:
        self.get_calls += 1
        return self.data.get(key)

    def delete(self, key: str) -> None:
        self.data.pop(key, None)
        self.ttls.pop(key, None)

    def incr(self, key: str) -> int:
        self.incr_calls += 1
        if key not in self.data:
            self.data[key] = "1"
            self.ttls[key] = -1
            return 1
        val = int(self.data[key]) + 1
        self.data[key] = str(val)
        return val

    def expire(self, key: str, ttl: int) -> bool:
        if key in self.data:
            self.ttls[key] = ttl
            return True
        return False


class FakeRedisError(Exception):
    pass


class FakeAbort(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(f"abort({code})")
        self.code = code


class FakeIntegrityError(Exception):
    pass


def _noop_decorator(*_args, **_kwargs):
    return lambda fn: fn


def _fake_jsonify(*args, **kwargs):
    if len(args) == 1:
        return args[0]
    return kwargs if kwargs else args


class RedisOTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.redis = FakeRedis()
        ns = {
            "redis_client": self.redis,
            "json": json,
            "hmac": hmac,
            "RedisError": FakeRedisError,
            "logger": logging.getLogger("test.otp"),
        }
        exec(_extract_def("RedisOTP"), ns)
        self.otp = ns["RedisOTP"]()

    def test_reissue_preserves_attempt_counter_and_ttl(self) -> None:
        email = "user@example.com"
        self.otp.set_otp(email, "111111")
        self.assertEqual(self.redis.data[f"signup_otp:{email}:attempts"], "0")
        self.assertEqual(self.redis.ttls[f"signup_otp:{email}:attempts"], 600)

        for _ in range(3):
            ok, _ = self.otp.verify_otp(email, "000000")
            self.assertFalse(ok)
        self.redis.ttls[f"signup_otp:{email}:attempts"] = 420

        self.otp.set_otp(email, "222222")
        self.assertEqual(self.redis.data[f"signup_otp:{email}:attempts"], "3")
        self.assertEqual(self.redis.ttls[f"signup_otp:{email}:attempts"], 420)

    def test_exhausted_attempts_delete_only_otp_and_block_reissue(self) -> None:
        email = "user@example.com"
        self.otp.set_otp(email, "111111")
        for _ in range(5):
            ok, _ = self.otp.verify_otp(email, "000000")
            self.assertFalse(ok)

        self.redis.ttls[f"signup_otp:{email}:attempts"] = 300
        ok, msg = self.otp.verify_otp(email, "111111")
        self.assertFalse(ok)
        self.assertEqual(msg, "Too many attempts. Please try again later.")
        self.assertNotIn(f"signup_otp:{email}", self.redis.data)
        self.assertEqual(self.redis.data[f"signup_otp:{email}:attempts"], "6")
        self.assertEqual(self.redis.ttls[f"signup_otp:{email}:attempts"], 300)

        self.otp.set_otp(email, "222222")
        ok, msg = self.otp.verify_otp(email, "222222")
        self.assertFalse(ok)
        self.assertEqual(msg, "Too many attempts. Please try again later.")
        self.assertNotIn(f"signup_otp:{email}", self.redis.data)

    def test_expired_attempts_key_gets_ttl_on_recreation(self) -> None:
        email = "user@example.com"
        self.otp.set_otp(email, "444444")
        self.redis.delete(f"signup_otp:{email}:attempts")

        ok, msg = self.otp.verify_otp(email, "000000")
        self.assertFalse(ok)
        self.assertEqual(msg, "Invalid OTP. 4 attempts remaining.")
        self.assertEqual(self.redis.ttls[f"signup_otp:{email}:attempts"], 600)

    def test_valid_otp_marks_used_and_clears_attempts(self) -> None:
        email = "user@example.com"
        self.otp.set_otp(email, "654321")
        ok, msg = self.otp.verify_otp(email, "654321")
        self.assertTrue(ok)
        self.assertEqual(msg, "OTP verified.")
        self.assertNotIn(f"signup_otp:{email}:attempts", self.redis.data)
        self.assertTrue(json.loads(self.redis.data[f"signup_otp:{email}"])["used"])

        ok, msg = self.otp.verify_otp(email, "654321")
        self.assertFalse(ok)
        self.assertEqual(msg, "OTP already used.")


class SignupAntiEnumerationTests(unittest.TestCase):
    def _run_request_signup_otp(self, user_exists: bool):
        flashes: list[tuple[str, str]] = []
        session: dict = {}
        calls: dict[str, list] = {"signup": [], "login": [], "email": []}

        class OTPStub:
            def __init__(self, tag: str) -> None:
                self.tag = tag

            def set_otp(self, email: str, code: str, prefix: str | None = None) -> None:
                calls[self.tag].append((email, code, prefix))

        ns = {
            "request": types.SimpleNamespace(
                form={"email": "  User@Example.COM ", "name": "Jane Doe"},
                remote_addr="127.0.0.1",
            ),
            "validate_email": lambda e: e,
            "validate_name": lambda n: n,
            "flash": lambda m, c: flashes.append((m, c)),
            "render_template": lambda tpl, **kw: ("render", tpl, kw),
            "redirect": lambda u: ("redirect", u),
            "url_for": lambda ep: f"/{ep}",
            "db_session": types.SimpleNamespace(
                query=lambda _m: types.SimpleNamespace(
                    filter_by=lambda **_kw: types.SimpleNamespace(
                        first=lambda: (object() if user_exists else None)
                    )
                )
            ),
            "User": "User",
            "make_email_index": lambda e: f"idx:{e}",
            "secrets": secrets,
            "signup_otp": OTPStub("signup"),
            "login_otp": OTPStub("login"),
            "RedisOTP": types.SimpleNamespace(LOGIN_PREFIX="login_otp:"),
            "get_ip_location": lambda _ip: "Local",
            "utc_now": lambda: datetime.datetime(2026, 12, 27, 5, 0, 0, tzinfo=datetime.timezone.utc),
            "send_email": lambda to, subj, body, sync=False: (
                calls["email"].append((to, subj, body, sync)) or True
            ),
            "session": session,
            "app": types.SimpleNamespace(route=_noop_decorator),
            "limiter": types.SimpleNamespace(limit=_noop_decorator),
        }
        exec(_extract_def("request_signup_otp"), ns)
        return ns["request_signup_otp"](), flashes, session, calls

    def test_existing_and_new_emails_return_identical_response_and_session(self) -> None:
        r_new, fl_new, ses_new, c_new = self._run_request_signup_otp(False)
        r_old, fl_old, ses_old, c_old = self._run_request_signup_otp(True)

        self.assertEqual(r_new, r_old)
        self.assertEqual(r_new, ("render", "verify_signup.html", {"email": "user@example.com"}))
        self.assertEqual(fl_new, fl_old)
        self.assertEqual(fl_new, [("If the email is eligible, a verification code has been sent.", "success")])
        self.assertEqual(ses_new, ses_old)
        self.assertEqual(ses_new, {"signup_email": "user@example.com", "signup_name": "Jane Doe"})

        # Never plants login_otp via signup, always sends asynchronously, hides code when registered.
        self.assertEqual(c_new["login"], [])
        self.assertEqual(c_old["login"], [])
        self.assertEqual(len(c_new["signup"]), 1)
        self.assertEqual(len(c_old["signup"]), 1)
        self.assertFalse(c_new["email"][0][3])
        self.assertFalse(c_old["email"][0][3])
        self.assertIn(c_new["signup"][0][1], c_new["email"][0][2])
        self.assertNotIn(c_old["signup"][0][1], c_old["email"][0][2])
        self.assertEqual(c_old["email"][0][1], "[ZK Vault] Account Already Registered")

    def test_request_signup_otp_has_normalized_per_email_rate_limits(self) -> None:
        fn_node = _extract_node("request_signup_otp")
        limit_strs: list[str] = []
        key_funcs: list[str] = []
        for dec in fn_node.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "limit":
                limit_strs.append(ast.literal_eval(dec.args[0]))
                for kw in dec.keywords:
                    if kw.arg == "key_func":
                        key_funcs.append(ast.get_source_segment(APP_SRC, kw.value))

        self.assertIn("3 per minute", limit_strs)
        self.assertIn("1 per 30 seconds", limit_strs)
        self.assertIn("8 per hour", limit_strs)
        self.assertEqual(len(key_funcs), 2)
        for src in key_funcs:
            req = types.SimpleNamespace(form={"email": "  MixedCase@Example.COM "})
            kf = eval(src, {"request": req})
            self.assertEqual(kf(), "mixedcase@example.com")
            req.form = {}
            self.assertEqual(kf(), "")
            req.form = {"email": None}
            self.assertEqual(kf(), "")

    def test_verify_signup_otp_normalizes_email_and_handles_missing(self) -> None:
        seen: list[str] = []
        flashes: list[tuple[str, str]] = []
        session: dict = {}

        def fake_verify(email: str, otp: str):
            seen.append(email)
            return (email == "user@example.com" and otp == "123456"), "Invalid OTP. 4 attempts remaining."

        req = types.SimpleNamespace(form={"email": "  User@Example.COM ", "otp": "123456"})
        ns = {
            "request": req,
            "flash": lambda m, c: flashes.append((m, c)),
            "render_template": lambda tpl, **kw: ("render", tpl, kw),
            "redirect": lambda u: ("redirect", u),
            "url_for": lambda ep: f"/{ep}",
            "signup_otp": types.SimpleNamespace(verify_otp=fake_verify),
            "session": session,
            "utc_now": lambda: datetime.datetime(2026, 12, 27, 5, 0, 0, tzinfo=datetime.timezone.utc),
            "app": types.SimpleNamespace(route=_noop_decorator),
            "limiter": types.SimpleNamespace(limit=_noop_decorator),
        }
        exec(_extract_def("verify_signup_otp"), ns)

        self.assertEqual(ns["verify_signup_otp"](), ("redirect", "/set_password"))
        self.assertEqual(seen, ["user@example.com"])
        self.assertEqual(session["signup_verified_email"], "user@example.com")
        self.assertTrue(session["signup_verified_at"].endswith("+00:00"))

        req.form = {}
        self.assertEqual(ns["verify_signup_otp"](), ("render", "verify_signup.html", {"email": ""}))
        self.assertEqual(flashes[-1], ("Email and OTP are required.", "danger"))


class SecretReauthVerifyTests(unittest.TestCase):
    def _run(self, form: dict, otp_obj: dict | None):
        redis = FakeRedis()
        if otp_obj is not None:
            redis.data["secret_reauth_otp:u1"] = json.dumps(otp_obj)
        flashes: list[tuple[str, str]] = []
        committed: list[bool] = []
        user = types.SimpleNamespace(
            id="u1",
            secret_reauthentication_required=True,
            secret_failed_attempts=5,
            secret_lock_until="2099-01-01",
        )
        ns = {
            "session": {"user_id": "u1"},
            "request": types.SimpleNamespace(form=form),
            "db_session": types.SimpleNamespace(
                query=lambda _m: types.SimpleNamespace(
                    filter_by=lambda **_kw: types.SimpleNamespace(first=lambda: user)
                ),
                commit=lambda: committed.append(True),
            ),
            "User": "User",
            "redis_client": redis,
            "RedisError": FakeRedisError,
            "json": json,
            "hmac": hmac,
            "logger": logging.getLogger("test.reauth"),
            "flash": lambda m, c: flashes.append((m, c)),
            "redirect": lambda u: ("redirect", u),
            "url_for": lambda ep: f"/{ep}",
            "SECRET_REAUTH_OTP_PREFIX": "secret_reauth_otp:",
            "SECRET_REAUTH_ATTEMPTS_PREFIX": "secret_reauth_attempts:",
            "SECRET_REAUTH_ATTEMPTS_TTL": 600,
            "app": types.SimpleNamespace(route=_noop_decorator),
            "limiter": types.SimpleNamespace(limit=_noop_decorator),
        }
        exec(_extract_def("secret_reauth_verify"), ns)
        return ns["secret_reauth_verify"](), flashes, user, committed, redis

    def test_rejects_missing_blank_used_and_none_stored_otp(self) -> None:
        for form in ({}, {"otp": "   "}):
            res, fl, _u, committed, redis = self._run(form, {"code": "123456", "used": False})
            self.assertEqual(res, ("redirect", "/secret_reauth"))
            self.assertEqual(fl, [("OTP is required.", "danger")])
            self.assertEqual(redis.get_calls, 0)
            self.assertEqual(redis.incr_calls, 0)
            self.assertEqual(committed, [])

        res, fl, _u, committed, redis = self._run({"otp": "123456"}, {"code": "123456", "used": True})
        self.assertEqual(res, ("redirect", "/secret_reauth"))
        self.assertEqual(fl, [("OTP already used. Request a new one.", "danger")])
        self.assertEqual(redis.incr_calls, 0)
        self.assertEqual(committed, [])

        res, fl, _u, committed, _redis = self._run({"otp": "None"}, {"code": None, "used": False})
        self.assertEqual(res, ("redirect", "/secret_reauth"))
        self.assertTrue(fl[0][0].startswith("Invalid OTP."))
        self.assertEqual(committed, [])

    def test_success_resets_failed_attempts_and_lock(self) -> None:
        res, fl, user, committed, redis = self._run({"otp": "123456"}, {"code": "123456", "used": False})
        self.assertEqual(res, ("redirect", "/secret_unlock"))
        self.assertEqual(fl, [("Re-authentication successful.", "success")])
        self.assertFalse(user.secret_reauthentication_required)
        self.assertEqual(user.secret_failed_attempts, 0)
        self.assertIsNone(user.secret_lock_until)
        self.assertEqual(committed, [True])
        self.assertNotIn("secret_reauth_otp:u1", redis.data)
        self.assertNotIn("secret_reauth_attempts:u1", redis.data)


class RecordAndAccountEndpointTests(unittest.TestCase):
    def test_create_record_validates_client_id_and_handles_collisions(self) -> None:
        for fn_name, req_helper in (
            ("api_create_record", "_require_vault_unlocked"),
            ("api_create_secret_record", "_require_secret_unlocked"),
        ):
            def run_case(body, existing=False, raise_integrity=False):
                events: list = []
                user = types.SimpleNamespace(id="u1", record_count=0, storage_bytes=0)

                class Q:
                    def __init__(self, m):
                        self.m = m

                    def filter_by(self, **_kw):
                        return self

                    def with_for_update(self):
                        return self

                    def first(self):
                        if self.m == "User":
                            return user
                        return object() if existing else None

                class Rec:
                    def __init__(self, id, user_id, encrypted_payload, size):
                        self.id = id
                        self.user_id = user_id
                        self.encrypted_payload = encrypted_payload
                        self.size = size

                def commit():
                    if raise_integrity:
                        raise FakeIntegrityError("dup")
                    events.append("commit")

                ns = {
                    "re": re,
                    "secrets": secrets,
                    "RECORD_ID_PATTERN": re.compile(r"^[A-Za-z0-9_-]{8,12}$"),
                    "jsonify": _fake_jsonify,
                    "request": types.SimpleNamespace(get_json=lambda silent=True: body),
                    "_is_decoy_session": lambda: False,
                    req_helper: lambda: (user, None),
                    "MAX_SINGLE_RECORD_BYTES": 1000,
                    "db_session": types.SimpleNamespace(
                        query=lambda m: Q(m),
                        add=lambda r: events.append(("add", r.id)),
                        commit=commit,
                        rollback=lambda: events.append("rollback"),
                    ),
                    "User": "User",
                    "NormalRecord": Rec,
                    "SecretRecord": Rec,
                    "IntegrityError": FakeIntegrityError,
                    "session": {"user_id": "u1", "vault_session_id": "vs1"},
                    "app": types.SimpleNamespace(
                        route=_noop_decorator,
                        config={"MAX_RECORDS_PER_USER": 10, "MAX_STORAGE_PER_USER_MB": 1},
                    ),
                    "limiter": types.SimpleNamespace(limit=_noop_decorator),
                    "log_activity": lambda *a: events.append(("log", a)),
                }
                exec(_extract_def("generate_record_id"), ns)
                exec(_extract_def("_resolve_record_id"), ns)
                exec(_extract_def(fn_name), ns)
                return ns[fn_name](), events

            res, ev = run_case({"id": "valid_ID-12", "ciphertext": "ct"})
            self.assertEqual(res, ({"id": "valid_ID-12"}, 201))
            self.assertIn("commit", ev)

            res, _ = run_case({"ciphertext": "ct"})
            self.assertEqual(res[1], 201)
            self.assertRegex(res[0]["id"], r"^[A-Za-z0-9_-]{11}$")

            for bad in ("../bad", "", "short", "a" * 13, 12345678, "bad space!"):
                res, _ = run_case({"id": bad, "ciphertext": "ct"})
                self.assertEqual(res, ({"error": "Invalid record id"}, 400))

            res, ev = run_case({"id": "valid_ID-12", "ciphertext": "ct"}, existing=True)
            self.assertEqual(res, ({"error": "Record ID already exists"}, 409))
            self.assertIn("rollback", ev)

            res, ev = run_case({"id": "valid_ID-12", "ciphertext": "ct"}, raise_integrity=True)
            self.assertEqual(res, ({"error": "Record ID already exists"}, 409))
            self.assertIn("rollback", ev)

    def test_update_secret_record_validation_and_quota(self) -> None:
        def run_case(secret_unlocked: bool, body, rec_exists=True, storage_bytes=100, rec_size=20):
            logs: list = []
            committed: list[bool] = []
            user = types.SimpleNamespace(id="u1", storage_bytes=storage_bytes)
            rec = types.SimpleNamespace(id="r1", user_id="u1", encrypted_payload="old", size=rec_size) if rec_exists else None

            class Q:
                def __init__(self, m):
                    self.m = m

                def filter_by(self, **_kw):
                    return self

                def with_for_update(self):
                    return self

                def first(self):
                    return user if self.m == "User" else rec

            ns = {
                "_require_secret_unlocked": lambda: (
                    (user, None) if secret_unlocked else (None, ({"error": "Secret vault locked"}, 403))
                ),
                "request": types.SimpleNamespace(get_json=lambda silent=True: body),
                "jsonify": _fake_jsonify,
                "MAX_SINGLE_RECORD_BYTES": 1000,
                "db_session": types.SimpleNamespace(query=lambda m: Q(m), commit=lambda: committed.append(True)),
                "User": "User",
                "SecretRecord": "SecretRecord",
                "session": {"user_id": "u1", "vault_session_id": "vs1"},
                "app": types.SimpleNamespace(route=_noop_decorator, config={"MAX_STORAGE_PER_USER_MB": 1}),
                "limiter": types.SimpleNamespace(limit=_noop_decorator),
                "log_activity": lambda *a: logs.append(a),
            }
            exec(_extract_def("api_update_secret_record"), ns)
            return ns["api_update_secret_record"]("r1"), user, rec, committed, logs

        self.assertEqual(run_case(False, {"ciphertext": "abc"})[0], ({"error": "Secret vault locked"}, 403))
        self.assertEqual(run_case(True, None)[0], ({"error": "Missing ciphertext"}, 400))
        self.assertEqual(run_case(True, {"ciphertext": 123})[0], ({"error": "ciphertext must be a string"}, 400))
        self.assertEqual(run_case(True, {"ciphertext": "x" * 1001})[0], ({"error": "Single record exceeds maximum allowed size"}, 400))
        self.assertEqual(run_case(True, {"ciphertext": "abc"}, rec_exists=False)[0], ({"error": "Record not found"}, 404))

        res, _u, rec, committed, _logs = run_case(True, {"ciphertext": "x" * 500}, storage_bytes=1024 * 1024 - 100, rec_size=20)
        self.assertEqual(res, ({"error": "Storage quota exceeded"}, 400))
        self.assertEqual(committed, [])
        self.assertEqual(rec.encrypted_payload, "old")

        res, user, rec, committed, logs = run_case(True, {"ciphertext": "new-cipher"}, storage_bytes=100, rec_size=20)
        self.assertEqual(res, {"ok": True})
        self.assertEqual(rec.encrypted_payload, "new-cipher")
        self.assertEqual(rec.size, 10)
        self.assertEqual(user.storage_bytes, 90)
        self.assertEqual(committed, [True])
        self.assertEqual(len(logs), 1)

    def test_delete_account_returns_json_for_ajax_and_redirects_for_html(self) -> None:
        def run_case(ajax: bool, sess: dict, form: dict, user_exists=True, verifier_ok=True):
            flashes: list = []
            events: list = []
            session = dict(sess)
            user = types.SimpleNamespace(id="u1", encrypted_email="enc", verifier_hash="h") if user_exists else None

            class Q:
                def __init__(self, m):
                    self.m = m

                def filter_by(self, **_kw):
                    return self

                def first(self):
                    return user

                def delete(self):
                    events.append(("del", self.m))

            def val_v(v, _name):
                if not v:
                    raise ValueError("missing")
                return v

            ns = {
                "request": types.SimpleNamespace(
                    headers=({"X-Requested-With": "XMLHttpRequest"} if ajax else {}),
                    is_json=False,
                    form=form,
                ),
                "session": session,
                "jsonify": _fake_jsonify,
                "flash": lambda m, c: flashes.append((m, c)),
                "redirect": lambda u: ("redirect", u),
                "url_for": lambda ep: f"/{ep}",
                "db_session": types.SimpleNamespace(
                    query=lambda m: Q(m),
                    delete=lambda obj: events.append(("del_obj", obj.id)),
                    commit=lambda: events.append(("commit",)),
                ),
                "User": "User",
                "NormalRecord": "NormalRecord",
                "SecretRecord": "SecretRecord",
                "validate_verifier_b64": val_v,
                "check_verifier": lambda _v, _h: verifier_ok,
                "safe_decrypt_email": lambda _e: "u@example.com",
                "clear_user_sessions": lambda uid: events.append(("clear_sessions", uid)),
                "send_account_deletion_alert": lambda e: events.append(("alert", e)),
                "app": types.SimpleNamespace(route=_noop_decorator),
                "limiter": types.SimpleNamespace(limit=_noop_decorator),
            }
            exec(_extract_def("delete_account"), ns)
            return ns["delete_account"](), flashes, events, session

        self.assertEqual(run_case(True, {}, {})[0], ({"error": "Please log in."}, 401))
        self.assertEqual(run_case(True, {"user_id": "u1", "vault_unlocked": False}, {})[0], ({"error": "Please unlock your vault first."}, 403))
        self.assertEqual(run_case(True, {"user_id": "u1", "vault_unlocked": True}, {}, user_exists=False)[0], ({"error": "User not found."}, 401))
        self.assertEqual(run_case(True, {"user_id": "u1", "vault_unlocked": True}, {})[0], ({"error": "Password verification required to delete account."}, 400))

        res, _fl, events, session = run_case(True, {"user_id": "u1", "vault_unlocked": True}, {"verifier": "bad"}, verifier_ok=False)
        self.assertEqual(res, ({"error": "Incorrect password. Account deletion cancelled."}, 401))
        self.assertEqual(events, [])
        self.assertEqual(session["user_id"], "u1")

        res, _fl, events, session = run_case(True, {"user_id": "u1", "vault_unlocked": True}, {"verifier": "good"}, verifier_ok=True)
        self.assertEqual(res, ({"ok": True, "message": "Account deleted."}, 200))
        self.assertEqual(session, {})
        self.assertIn(("commit",), events)
        self.assertIn(("clear_sessions", "u1"), events)
        self.assertIn(("alert", "u@example.com"), events)

        res, fl, events, _ = run_case(False, {"user_id": "u1", "vault_unlocked": True}, {"verifier": "bad"}, verifier_ok=False)
        self.assertEqual(res, ("redirect", "/home"))
        self.assertEqual(fl[0][1], "danger")
        self.assertEqual(events, [])

        res, fl, _events, session = run_case(False, {"user_id": "u1", "vault_unlocked": True}, {"verifier": "good"}, verifier_ok=True)
        self.assertEqual(res, ("redirect", "/login"))
        self.assertEqual(fl[0][1], "success")
        self.assertEqual(session, {})


class DecoyVaultTests(unittest.TestCase):
    def test_full_decoy_isolation_and_recovery_lifecycle(self) -> None:
        wanted = (
            "utc_now", "_as_utc", "generate_record_id", "_resolve_record_id",
            "send_decoy_mode_alert", "_decoy_key", "_seed_decoy_records",
            "_get_or_init_decoy_records", "_save_decoy_records", "_clear_decoy_records",
            "_is_decoy_session", "vault", "unlock_vault",
            "api_list_records", "api_create_record", "api_update_record",
            "api_delete_record", "api_download_file", "api_user_quota",
            "api_get_secret_salt", "secret_setup", "secret_unlock",
        )
        redis = FakeRedis()
        emails: list = []
        logs: list = []
        db_queries: list = []
        db_commits: list = []
        session = {"user_id": "u1", "vault_session_id": "vs1", "vault_unlocked": True, "secret_unlocked": True}
        user = types.SimpleNamespace(
            id="u1", name="Alice", encrypted_email="enc", salt="s1",
            verifier_hash="real_hash", secret_salt="sec_salt",
            failed_attempts=0, lock_until=None, logout_cooldown_until=None,
            record_count=99, storage_bytes=123456,
        )
        real_rec = types.SimpleNamespace(
            id="real_rec_11", encrypted_payload="REAL_CT",
            created_at=datetime.datetime(2026, 1, 1, 0, 0, 0),
        )

        class Q:
            def __init__(self, m):
                self.m = m
                db_queries.append(m)

            def filter_by(self, **_kw):
                return self

            def with_for_update(self):
                return self

            def order_by(self, *_a):
                return self

            def first(self):
                if self.m == "User":
                    return user
                if session.get("decoy_mode") and not session.get("vault_unlocked"):
                    raise AssertionError(f"Should not query {self.m} in decoy mode")
                return real_rec

            def all(self):
                if session.get("decoy_mode") and not session.get("vault_unlocked"):
                    raise AssertionError(f"Should not query {self.m} in decoy mode")
                return [real_rec]

        req = types.SimpleNamespace(
            method="POST", headers={"X-Requested-With": "XMLHttpRequest"},
            is_json=False, form={}, remote_addr="1.2.3.4",
            get_json=lambda silent=True: req._json, _json=None,
        )
        ns = {
            "base64": base64, "json": json, "re": re, "secrets": secrets,
            "timedelta": datetime.timedelta, "datetime": datetime.datetime, "timezone": datetime.timezone,
            "logger": logging.getLogger("test.decoy"), "redis_client": redis, "RedisError": FakeRedisError,
            "session": session, "request": req, "jsonify": _fake_jsonify,
            "redirect": lambda u: ("redirect", u), "url_for": lambda ep: f"/{ep}",
            "flash": lambda *_a: None, "abort": lambda c: (_ for _ in ()).throw(FakeAbort(c)),
            "render_template": lambda tpl, **kw: ("render", tpl, kw),
            "send_email": lambda to, subj, body: emails.append((to, subj, body)),
            "safe_decrypt_email": lambda _e: "alice@example.com",
            "get_ip_location": lambda _ip: "TestCity",
            "log_activity": lambda *a: logs.append(a),
            "validate_verifier_b64": lambda v, _n: (
                (_ for _ in ()).throw(ValueError("bad verifier")) if not v or len(v) < 8 else v
            ),
            "check_verifier": lambda v, _h: v == "GOOD_VERIFIER",
            "get_remote_address": lambda: "1.2.3.4",
            "RECORD_ID_PATTERN": re.compile(r"^[A-Za-z0-9_-]{8,12}$"),
            "MAX_SINGLE_RECORD_BYTES": 100000,
            "DECOY_RECORDS_PREFIX": "decoy_records:",
            "DECOY_ALERT_PREFIX": "decoy_alert_sent:",
            "DECOY_TTL": 28800,
            "DECOY_ALERT_TTL": 300,
            "DECOY_MAX_RECORDS": 50,
            "DECOY_MAX_RECORD_BYTES": 128 * 1024,
            "DECOY_SEED_COUNT": 5,
            "db_session": types.SimpleNamespace(
                query=lambda m: Q(m),
                add=lambda _r: (_ for _ in ()).throw(AssertionError("DB add called in decoy mode")),
                commit=lambda: db_commits.append(True),
                rollback=lambda: None,
            ),
            "User": "User",
            "NormalRecord": types.SimpleNamespace(created_at=types.SimpleNamespace(desc=lambda: None)),
            "app": types.SimpleNamespace(
                route=_noop_decorator,
                config={"MAX_RECORDS_PER_USER": 1000, "MAX_STORAGE_PER_USER_MB": 100},
            ),
            "limiter": types.SimpleNamespace(limit=_noop_decorator),
            "_require_vault_unlocked": lambda: (
                (user, None) if session.get("vault_unlocked") else (None, ({"error": "Vault locked"}, 403))
            ),
        }
        for name in wanted:
            exec(_extract_def(name), ns)

        # Malformed verifier does not enter decoy.
        req.form = {"verifier": ""}
        self.assertEqual(ns["unlock_vault"](), ({"error": "bad verifier"}, 400))
        self.assertTrue(session["vault_unlocked"])

        # Wrong password drops unlocked -> decoy, clears secret_unlocked, does not lock out, sends throttled alert.
        req.form = {"verifier": "WRONG_VERIFIER"}
        self.assertEqual(ns["unlock_vault"](), {"success": True})
        self.assertFalse(session["vault_unlocked"])
        self.assertTrue(session["decoy_mode"])
        self.assertNotIn("secret_unlocked", session)
        self.assertEqual(user.failed_attempts, 0)
        self.assertIsNone(user.lock_until)
        self.assertEqual(len(emails), 1)
        self.assertIn("Decoy Vault Triggered", emails[0][1])

        self.assertEqual(ns["unlock_vault"](), {"success": True})
        self.assertEqual(len(emails), 1)

        # /vault and /api/user_quota hide secret metadata and real counters.
        vr = ns["vault"]()
        self.assertEqual(vr[1], "vault.html")
        self.assertEqual(vr[2]["secret_salt"], "")
        self.assertFalse(vr[2]["has_secret"])

        db_queries.clear()
        recs = ns["api_list_records"]()
        self.assertEqual(len(recs), 5)
        self.assertTrue(all("preview" not in r for r in recs))
        self.assertTrue(all(base64.b64decode(r["ciphertext"])[0] == 0x01 for r in recs))
        self.assertTrue(all(set(r.keys()) == {"id", "ciphertext", "created_at"} for r in recs))
        self.assertNotIn("NormalRecord", db_queries)
        d_id = recs[0]["id"]

        quota = ns["api_user_quota"]()
        self.assertEqual(quota["record_count"], 5)
        self.assertFalse(quota["has_secret"])
        self.assertNotEqual(quota["storage_bytes"], 123456)

        # Secret endpoints strictly blocked in decoy mode.
        self.assertEqual(ns["api_get_secret_salt"](), ({"error": "Vault locked"}, 403))
        req.method = "GET"
        self.assertEqual(ns["secret_setup"](), ({"error": "Vault locked. Please unlock first."}, 403))
        self.assertEqual(ns["secret_unlock"](), ({"error": "Vault locked. Please unlock first."}, 403))

        # CRUD writes strictly stay in Redis; real IDs return 404.
        req.method = "POST"
        req._json = {"id": "decoy_new12", "ciphertext": "ATTACKER_CT"}
        self.assertEqual(ns["api_create_record"](), ({"id": "decoy_new12"}, 201))
        self.assertEqual(ns["api_create_record"](), ({"error": "Record ID already exists"}, 409))
        req._json = {"ciphertext": "x" * (128 * 1024 + 1)}
        self.assertEqual(ns["api_create_record"](), ({"error": "Storage quota exceeded"}, 400))
        req._json = {"ciphertext": "EDITED_CT"}
        self.assertEqual(ns["api_update_record"](d_id), {"ok": True})
        self.assertEqual(ns["api_update_record"]("real_rec_11"), ({"error": "Record not found"}, 404))
        edited = next(r for r in ns["api_list_records"]() if r["id"] == d_id)
        self.assertEqual(edited["ciphertext"], "EDITED_CT")
        self.assertNotIn("preview", edited)
        self.assertEqual(ns["api_download_file"](d_id, 0), {"ciphertext": "EDITED_CT", "file_index": 0})
        with self.assertRaises(FakeAbort) as ctx:
            ns["api_download_file"]("real_rec_11", 0)
        self.assertEqual(ctx.exception.code, 404)
        self.assertEqual(ns["api_delete_record"]("real_rec_11"), ({"error": "Record not found"}, 404))
        self.assertEqual(ns["api_delete_record"](d_id), {"ok": True})
        self.assertEqual(db_commits, [])

        # Real password restores vault, clears decoy data, and returns real DB records without preview.
        req.form = {"verifier": "GOOD_VERIFIER"}
        self.assertEqual(ns["unlock_vault"](), {"success": True})
        self.assertTrue(session["vault_unlocked"])
        self.assertFalse(session["decoy_mode"])
        self.assertNotIn("decoy_records:vs1", redis.data)
        self.assertEqual(db_commits, [True])
        real_out = ns["api_list_records"]()
        self.assertEqual(real_out[0]["id"], "real_rec_11")
        self.assertNotIn("preview", real_out[0])
        self.assertTrue(real_out[0]["created_at"].endswith("+00:00"))
        self.assertTrue(ns["api_user_quota"]()["has_secret"])


class DatetimeAndMigrationTests(unittest.TestCase):
    def test_utc_helpers_handle_naive_and_aware_datetimes(self) -> None:
        ns = {"datetime": datetime.datetime, "timezone": datetime.timezone}
        exec(_extract_def("utc_now"), ns)
        exec(_extract_def("_as_utc"), ns)

        now = ns["utc_now"]()
        self.assertEqual(now.tzinfo, datetime.timezone.utc)
        self.assertIsNone(ns["_as_utc"](None))
        naive = datetime.datetime(2026, 12, 27, 5, 0, 0)
        aware = ns["_as_utc"](naive)
        self.assertEqual(aware.tzinfo, datetime.timezone.utc)
        self.assertEqual(aware.hour, 5)
        self.assertIsInstance(aware <= now, bool)
        ist = datetime.datetime(
            2026, 12, 27, 10, 30, 0,
            tzinfo=datetime.timezone(datetime.timedelta(hours=5, minutes=30)),
        )
        converted = ns["_as_utc"](ist)
        self.assertEqual(converted.hour, 5)
        self.assertEqual(converted.tzinfo, datetime.timezone.utc)

    @unittest.skipIf(importlib.util.find_spec("sqlalchemy") is None, "sqlalchemy not installed")
    def test_url_create_escapes_special_chars(self) -> None:
        from sqlalchemy import URL

        url = URL.create(
            "mysql+pymysql",
            username="u@ser",
            password="p@ss:w/ord%1#2",
            host="db.internal",
            port=3307,
            database="secure_vault",
        )
        rendered = url.render_as_string(hide_password=False)
        self.assertIn("u%40ser", rendered)
        self.assertIn("p%40ss%3Aw%2Ford%251%232", rendered)
        self.assertIn("@db.internal:3307/secure_vault", rendered)

    def test_migration_handles_fresh_legacy_and_current_mysql_db(self) -> None:
        mig_src = MIGRATION_0001_PATH.read_text(encoding="utf-8")

        class FakeLONGTEXT:
            pass

        saved_modules = {
            k: sys.modules.get(k)
            for k in ("alembic", "sqlalchemy", "sqlalchemy.dialects", "sqlalchemy.dialects.mysql")
        }
        try:
            def run_upgrade(existing_tables: set[str], payload_types: dict[str, object] | None = None):
                actions: list = []

                class FakeInspector:
                    def has_table(self, name: str) -> bool:
                        return name in existing_tables

                    def get_columns(self, name: str) -> list[dict]:
                        return [{"name": "encrypted_payload", "type": payload_types[name]}]

                fake_alembic = types.ModuleType("alembic")
                fake_alembic.op = types.SimpleNamespace(
                    get_bind=lambda: types.SimpleNamespace(dialect=types.SimpleNamespace(name="mysql")),
                    create_table=lambda name, *_a: actions.append(("create_table", name)),
                    create_index=lambda idx, tbl, cols, unique=False: actions.append(("create_index", idx, tbl, cols, unique)),
                    execute=lambda sql: actions.append(("execute", sql)),
                    drop_table=lambda name: actions.append(("drop_table", name)),
                )
                fake_sa = types.SimpleNamespace(
                    inspect=lambda _bind: FakeInspector(),
                    Column=lambda *a, **kw: ("col", a, kw),
                    String=lambda length=None: ("str", length),
                    Text=lambda: "TEXT",
                    Integer=lambda: "INT",
                    Boolean=lambda: "BOOL",
                    DateTime=lambda: "DATETIME",
                    ForeignKeyConstraint=lambda *a, **_kw: ("fk", a),
                    PrimaryKeyConstraint=lambda *a, **_kw: ("pk", a),
                    text=lambda s: s,
                    func=types.SimpleNamespace(now=lambda: "NOW()"),
                )
                fake_mysql = types.ModuleType("sqlalchemy.dialects.mysql")
                fake_mysql.LONGTEXT = FakeLONGTEXT
                fake_dialects = types.ModuleType("sqlalchemy.dialects")
                fake_dialects.mysql = fake_mysql
                sys.modules["alembic"] = fake_alembic
                sys.modules["sqlalchemy"] = fake_sa
                sys.modules["sqlalchemy.dialects"] = fake_dialects
                sys.modules["sqlalchemy.dialects.mysql"] = fake_mysql

                mns: dict = {}
                exec(mig_src, mns)
                mns["upgrade"]()
                return actions

            self.assertEqual(
                run_upgrade(set()),
                [
                    ("create_table", "users"),
                    ("create_index", "ix_users_email_index", "users", ["email_index"], True),
                    ("create_table", "normal_records"),
                    ("create_table", "secret_records"),
                ],
            )
            self.assertEqual(
                run_upgrade(
                    {"users", "normal_records", "secret_records"},
                    {"normal_records": "TEXT", "secret_records": FakeLONGTEXT()},
                ),
                [("execute", "ALTER TABLE normal_records MODIFY encrypted_payload LONGTEXT NOT NULL")],
            )
            self.assertEqual(
                run_upgrade(
                    {"users", "normal_records", "secret_records"},
                    {"normal_records": FakeLONGTEXT(), "secret_records": FakeLONGTEXT()},
                ),
                [],
            )
        finally:
            for k, orig in saved_modules.items():
                if orig is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = orig

    def test_migration_columns_match_sqlalchemy_models(self) -> None:
        model_cols: dict[str, set[str]] = {}
        for node in APP_TREE.body:
            if isinstance(node, ast.ClassDef) and node.name in ("User", "NormalRecord", "SecretRecord"):
                tname = None
                cols: set[str] = set()
                for item in node.body:
                    if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                        k = item.targets[0].id
                        if k == "__tablename__" and isinstance(item.value, ast.Constant):
                            tname = item.value.value
                        elif isinstance(item.value, ast.Call) and isinstance(item.value.func, ast.Name) and item.value.func.id == "Column":
                            cols.add(k)
                model_cols[tname] = cols

        mig_tree = ast.parse(MIGRATION_0001_PATH.read_text(encoding="utf-8"))
        mig_cols: dict[str, set[str]] = {"users": set(), "normal_records": set(), "secret_records": set()}
        for node in ast.walk(mig_tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "Column":
                if node.args and isinstance(node.args[0], ast.Constant):
                    cname = node.args[0].value
                    if node.lineno < 55:
                        mig_cols["users"].add(cname)
                    else:
                        mig_cols["normal_records"].add(cname)
                        mig_cols["secret_records"].add(cname)
        self.assertEqual(model_cols, mig_cols)


class StaticInvariantTests(unittest.TestCase):
    def test_removed_patterns_and_env_escaping(self) -> None:
        for pat in (
            "utcnow", "create_all(", "ALTER TABLE", "after_signup",
            "_create_welcome_record", "mysql+pymysql://{",
            "server_default=func.now()", "def _require_logged_in_user",
        ):
            self.assertNotIn(pat, APP_SRC)
        self.assertIn("strict_transport_security=_force_https", APP_SRC)
        self.assertIn("URL.create(", APP_SRC)
        env_src = MIGRATION_ENV_PATH.read_text(encoding="utf-8")
        self.assertIn("URL.create(", env_src)
        self.assertNotIn("set_main_option", env_src)

    def test_send_login_otp_rate_limits_normalize_email(self) -> None:
        fn_node = _extract_node("send_login_otp")
        key_funcs = []
        for dec in fn_node.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "limit":
                for kw in dec.keywords:
                    if kw.arg == "key_func":
                        key_funcs.append(ast.get_source_segment(APP_SRC, kw.value))
        self.assertEqual(len(key_funcs), 2)
        for src in key_funcs:
            req = types.SimpleNamespace(form={"email": "  MixedCase@Example.COM "})
            kf = eval(src, {"request": req})
            self.assertEqual(kf(), "mixedcase@example.com")
            req.form = {"email": None}
            self.assertEqual(kf(), "")

    def test_api_update_record_locks_user_before_reading_record(self) -> None:
        src = _extract_def("api_update_record")
        lock_idx = src.index(".with_for_update()")
        read_idx = src.index("db_session.query(NormalRecord)")
        self.assertLess(lock_idx, read_idx)

    def test_secret_reauth_preserves_attempt_counter(self) -> None:
        reauth_src = _extract_def("secret_reauth")
        self.assertIn("nx=True", reauth_src)
        self.assertNotIn("setex(f\"{SECRET_REAUTH_ATTEMPTS_PREFIX}", reauth_src)
        verify_src = _extract_def("secret_reauth_verify")
        self.assertIn("if attempts == 1:", verify_src)
        self.assertIn("redis_client.expire(attempts_key, SECRET_REAUTH_ATTEMPTS_TTL)", verify_src)
        self.assertEqual(verify_src.count("redis_client.delete(attempts_key)"), 1)

    def test_api_change_password_rejects_duplicates_and_quota_overflow(self) -> None:
        user = types.SimpleNamespace(
            id="u1", verifier_hash="h", secret_salt=None, secret_verifier_hash=None,
            lock_until=None, secret_lock_until=None, failed_attempts=0,
            secret_failed_attempts=0, secret_reauthentication_required=False,
            salt="s", storage_bytes=0, record_count=99,
        )
        rec = types.SimpleNamespace(id="rec_1234567", user_id="u1", encrypted_payload="old", size=3)

        class Q:
            def __init__(self, m):
                self.m = m

            def filter_by(self, **_kw):
                return self

            def with_for_update(self):
                return self

            def first(self):
                return user if self.m == "User" else rec

            def all(self):
                return [rec]

        def run_cp(body, max_single=100, max_mb=1):
            commits = []
            ns = {
                "session": {"user_id": "u1", "vault_unlocked": True},
                "request": types.SimpleNamespace(get_json=lambda silent=True: body),
                "jsonify": _fake_jsonify,
                "validate_verifier_b64": lambda v, _n: v,
                "validate_salt_b64": lambda s, _n: s,
                "check_verifier": lambda _v, _h: True,
                "hash_verifier": lambda v: f"hash:{v}",
                "utc_now": lambda: datetime.datetime(2026, 12, 27, 6, 0, 0, tzinfo=datetime.timezone.utc),
                "_as_utc": lambda dt: dt,
                "MAX_SINGLE_RECORD_BYTES": max_single,
                "db_session": types.SimpleNamespace(
                    query=lambda m: Q(m),
                    commit=lambda: commits.append(True),
                    rollback=lambda: None,
                ),
                "User": "User",
                "NormalRecord": "NormalRecord",
                "SecretRecord": "SecretRecord",
                "clear_user_sessions": lambda _uid: None,
                "send_password_changed_alert": lambda _u: None,
                "logger": logging.getLogger("test.cp"),
                "app": types.SimpleNamespace(route=_noop_decorator, config={"MAX_STORAGE_PER_USER_MB": max_mb}),
                "limiter": types.SimpleNamespace(limit=_noop_decorator),
            }
            exec(_extract_def("api_change_password"), ns)
            return ns["api_change_password"](), commits

        base = {"old_verifier": "ov", "new_salt": "ns", "new_verifier": "nv"}
        dup = dict(base, records=[{"id": "rec_1234567", "ciphertext": "a"}, {"id": "rec_1234567", "ciphertext": "b"}])
        res, commits = run_cp(dup)
        self.assertEqual(res, ({"error": "Duplicate record IDs in request"}, 400))
        self.assertEqual(commits, [])

        too_big = dict(base, records=[{"id": "rec_1234567", "ciphertext": "x" * 101}])
        res, commits = run_cp(too_big, max_single=100)
        self.assertEqual(res, ({"error": "Single record exceeds maximum allowed size"}, 400))
        self.assertEqual(commits, [])

        over_quota = dict(base, records=[{"id": "rec_1234567", "ciphertext": "x" * 10}])
        res, commits = run_cp(over_quota, max_single=100, max_mb=0)
        self.assertEqual(res, ({"error": "Storage quota exceeded (0 MB)"}, 400))
        self.assertEqual(commits, [])

        valid = dict(base, records=[{"id": "rec_1234567", "ciphertext": "newct"}])
        res, commits = run_cp(valid, max_single=100, max_mb=1)
        self.assertEqual(res["ok"], True)
        self.assertEqual(commits, [True])
        self.assertEqual(user.storage_bytes, 5)
        self.assertEqual(user.record_count, 1)

    def test_db_datetime_comparisons_use_as_utc(self) -> None:
        for lineno, line in enumerate(APP_SRC.splitlines(), 1):
            if re.search(r"(lock_until|logout_cooldown_until)\s*[<>]=?", line):
                if "Column(" not in line and not line.strip().startswith(("if lock_until", "if secret_lock_until")):
                    self.assertIn("_as_utc(", line, f"line {lineno}: {line}")

    def test_unlocked_endpoints_match_real_routes(self) -> None:
        br = _extract_node("before_request")
        route_fns = {
            n.name for n in APP_TREE.body
            if isinstance(n, ast.FunctionDef) and any("route" in ast.unparse(d) for d in n.decorator_list)
        }
        eps: list[str] = []
        for sub in ast.walk(br):
            if isinstance(sub, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "unlocked_endpoints" for t in sub.targets):
                eps = [elt.value for elt in sub.value.elts if isinstance(elt, ast.Constant)]
        self.assertTrue(eps)
        self.assertEqual([ep for ep in eps if ep not in route_fns], [])

    def test_templates_sri_and_undefined_globals(self) -> None:
        sri = "sha384-" + base64.b64encode(hashlib.sha384(HASH_WASM_PATH.read_bytes()).digest()).decode()
        for tpl in (TEMPLATES_DIR / "base.html", TEMPLATES_DIR / "set_password.html"):
            self.assertEqual(tpl.read_text(encoding="utf-8").count(sri), 2)

        self.assertNotIn("Encrypted Email:", (TEMPLATES_DIR / "vault.html").read_text(encoding="utf-8"))
        self.assertIn('id="secret-lock-container"', (TEMPLATES_DIR / "vault.html").read_text(encoding="utf-8"))
        self.assertIn("2 hours", (TEMPLATES_DIR / "confirm_terminate.html").read_text(encoding="utf-8"))
        self.assertIn("timedelta(minutes=120)", APP_SRC)
        self.assertIn("send_session_terminated_alert(user, 120)", APP_SRC)
        for path in TEMPLATES_DIR.iterdir():
            self.assertGreater(path.stat().st_size, 0, f"Empty template: {path.name}")

        defined = set(dir(builtins))
        for node in APP_TREE.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    defined.add((a.asname or a.name).split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    defined.add(a.asname or a.name)
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        defined.add(t.id)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                defined.add(node.target.id)

        checked = {
            "utc_now", "_as_utc", "_resolve_record_id", "send_decoy_mode_alert",
            "_decoy_key", "_seed_decoy_records", "_get_or_init_decoy_records",
            "_save_decoy_records", "_clear_decoy_records", "_is_decoy_session",
            "vault", "unlock_vault", "api_list_records", "api_create_record",
            "api_update_record", "api_delete_record", "api_download_file",
            "api_user_quota", "api_get_secret_salt", "secret_setup", "secret_unlock",
            "api_update_secret_record", "secret_reauth_verify", "delete_account",
            "request_signup_otp", "verify_signup_otp", "logout",
        }
        for node in APP_TREE.body:
            if isinstance(node, ast.FunctionDef) and node.name in checked:
                local_names = {a.arg for a in node.args.args + node.args.kwonlyargs}
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                        local_names.add(sub.id)
                    elif isinstance(sub, ast.ExceptHandler) and sub.name:
                        local_names.add(sub.name)
                    elif isinstance(sub, ast.comprehension):
                        for t in ast.walk(sub.target):
                            if isinstance(t, ast.Name):
                                local_names.add(t.id)
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                        self.assertIn(
                            sub.id,
                            defined | local_names,
                            f"Undefined name {sub.id!r} in {node.name} line {sub.lineno}",
                        )


if __name__ == "__main__":
    unittest.main()
