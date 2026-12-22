import unittest
import json
import os
from pathlib import Path
import tempfile
from unittest import mock

from dashdb_auth import (
    LoginRateLimiter,
    SsoReplayCache,
    check_password,
    issue_sso_token,
    issue_token,
    load_sso_secret,
    render_login,
    verify_token,
    verify_sso_token,
)


class DashDbAuthTests(unittest.TestCase):
    def test_password_check(self):
        self.assertTrue(check_password("segredo", "segredo"))
        self.assertFalse(check_password("segredo", "outro"))
        self.assertFalse(check_password("", ""))

    def test_token_roundtrip_and_expiry(self):
        token = issue_token("chave", now=1000, ttl=60)
        self.assertTrue(verify_token("chave", token, now=1030))
        self.assertFalse(verify_token("chave", token, now=1061))
        self.assertFalse(verify_token("outra", token, now=1030))
        self.assertFalse(verify_token("chave", "invalido", now=1030))

    def test_login_page_has_form_and_error(self):
        page = render_login("Senha inválida")
        self.assertIn('action="/dashdb/auth/login"', page)
        self.assertIn("Senha inválida", page)
        self.assertIn("DASHDB", page)
        self.assertNotIn("<script", page)

    def test_sso_secret_is_optional(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.json"
            path.write_text(json.dumps({"password": "x", "session_secret": "y", "sso_secret": "sso"}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"DASHDB_AUTH_FILE": str(path)}):
                self.assertEqual(load_sso_secret(), "sso")
            path.write_text(json.dumps({"password": "x", "session_secret": "y"}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"DASHDB_AUTH_FILE": str(path)}):
                self.assertIsNone(load_sso_secret())

    def test_login_rate_limiter_locks_and_resets(self):
        limiter = LoginRateLimiter(max_failures=3, window_seconds=60, lock_seconds=120)
        for second in (0, 1, 2):
            limiter.fail("203.0.113.9", now=second)
        self.assertGreater(limiter.retry_after("203.0.113.9", now=3), 100)
        self.assertEqual(limiter.retry_after("203.0.113.9", now=130), 0)
        limiter.reset("203.0.113.9")
        self.assertEqual(limiter.retry_after("203.0.113.9", now=131), 0)
        self.assertEqual(limiter.retry_after("203.0.113.10", now=3), 0)

    def test_sso_token_is_one_time_and_short_lived(self):
        token = issue_sso_token("sso-secret", now=1000, ttl=60)
        ok, nonce, expires = verify_sso_token("sso-secret", token, now=1010)
        self.assertTrue(ok)
        self.assertEqual(expires, 1060)
        self.assertIsNotNone(nonce)
        cache = SsoReplayCache()
        self.assertTrue(cache.consume(nonce, expires, now=1010))
        self.assertFalse(cache.consume(nonce, expires, now=1011))
        self.assertFalse(verify_sso_token("sso-secret", token, now=1061)[0])
        self.assertFalse(verify_sso_token("other", token, now=1010)[0])


if __name__ == "__main__":
    unittest.main()
