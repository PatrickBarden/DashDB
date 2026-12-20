import unittest

from dashdb_auth import (
    check_password,
    issue_token,
    render_login,
    verify_token,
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


if __name__ == "__main__":
    unittest.main()
