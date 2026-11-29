import json
import unittest
from unittest.mock import patch
from poc.dp_probe import ProbeError
from poc.local_login import Session, ROUTES, main


class SessionTests(unittest.TestCase):
    def new(self):
        return Session("https://dp.example")

    @patch.object(Session, "_request")
    def test_normal_flow(self, req):
        req.side_effect = [
            {"isAuthenticated": False}, {"data": "build"},
            {"data": {"ignored": "secret"}}, {"isAuthenticated": True},
            {"isAuthenticated": True}, {"data": {"name": "fixture"}},
        ]
        s = self.new()
        self.assertTrue(s.login("name", "fixture", "synthetic"))
        self.assertTrue(s.current_user_read("name", "fixture"))
        self.assertEqual(req.call_args_list[2].args,
            ("login", {"name": "fixture", "password": "synthetic", "buildHash": "build"}))
        with self.assertRaises(ProbeError):
            s.login("name", "fixture", "synthetic")
        self.assertEqual(req.call_count, 6)

    @patch.object(Session, "_request")
    def test_mfa_incomplete_denies_read(self, req):
        req.side_effect = [
            {"isAuthenticated": False}, {"data": "build"},
            {"data": {}}, {"isAuthenticated": False},
        ]
        s = self.new()
        with self.assertRaisesRegex(ProbeError, "full login not established"):
            s.login("email", "fixture@example.test", "synthetic")
        with self.assertRaisesRegex(ProbeError, "full native login required"):
            s.current_user_read("name", "fixture")
        self.assertEqual(req.call_count, 4)

    @patch.object(Session, "_request")
    def test_failure_never_retries(self, req):
        req.side_effect = [{"isAuthenticated": False}, {"data": "build"},
                           ProbeError("login rejected (HTTP 401)")]
        s = self.new()
        with self.assertRaises(ProbeError):
            s.login("email", "fixture@example.test", "synthetic")
        with self.assertRaises(ProbeError):
            s.login("email", "fixture@example.test", "synthetic")
        self.assertEqual(req.call_count, 3)

    @patch.object(Session, "_request")
    def test_preexisting_auth_and_malformed_build_block_login(self, req):
        for responses in ([{"isAuthenticated": True}],
                          [{"isAuthenticated": False}, {"data": []}]):
            req.reset_mock(side_effect=True)
            req.side_effect = responses
            with self.assertRaises(ProbeError):
                self.new().login("name", "fixture", "synthetic")
            self.assertTrue(all(c.args[0] != "login" for c in req.call_args_list))

    @patch.object(Session, "_request")
    def test_expired_session_denies_read(self, req):
        s = self.new()
        s.authenticated = True
        req.return_value = {"isAuthenticated": False}
        with self.assertRaises(ProbeError):
            s.current_user_read("name", "fixture")
        req.assert_called_once_with("status")

    @patch.object(Session, "_request")
    def test_logout_never_all_sessions_and_clears_even_on_failure(self, req):
        import http.cookiejar
        for failure in (False, True):
            s = self.new()
            s.attempted = True
            cookie = http.cookiejar.Cookie(0, "sid", "fixture", None, False,
                "dp.example", False, False, "/", True, True, None, True,
                None, None, {}, False)
            s.jar.set_cookie(cookie)
            req.reset_mock(side_effect=True)
            req.side_effect = [ProbeError("failed")] if failure else [None, {"isAuthenticated": False}]
            if failure:
                with self.assertRaises(ProbeError):
                    s.close()
            else:
                self.assertTrue(s.close())
            self.assertTrue(s.closed)
            self.assertEqual(len(s.jar), 0)
            self.assertFalse(s.authenticated)
            self.assertFalse(s.close())
            self.assertEqual(req.call_args_list[0].args,
                ("logout", {"Module": "User", "Activity": "Logout", "Data": None}))
        self.assertNotIn("?", ROUTES["logout"][1])

    @patch.object(Session, "_request")
    def test_identity_mismatch_denies_success(self, req):
        s = self.new()
        s.authenticated = True
        for payload in ({"data": {"email": "other@example.test"}}, {"data": {"name": "fixture"}}):
            req.side_effect = [{"isAuthenticated": True}, payload]
            with self.assertRaisesRegex(ProbeError, "identity not verified"):
                s.current_user_read("email", "fixture@example.test")

    @patch("sys.stdin.isatty", return_value=True)
    @patch("sys.argv", ["local_login", "--origin", "https://dp.example", "--identifier-field", "email"])
    @patch.object(Session, "login")
    def test_interactive_direct_login_retired(self, login, tty):
        with self.assertRaises(SystemExit) as exc:
            main()
        self.assertEqual(exc.exception.code, 2)
        login.assert_not_called()

    def test_sessions_independent(self):
        a, b = self.new(), self.new()
        self.assertIsNot(a.jar, b.jar)
        a.close()
        self.assertFalse(b.closed)
        with self.assertRaises(ProbeError):
            a._request("status")
        with self.assertRaises(ProbeError):
            b._request("other")

    @patch("sys.stdin.isatty", return_value=False)
    @patch("sys.argv", ["local_login", "--origin", "https://dp.example", "--identifier-field", "name"])
    @patch.object(Session, "login")
    def test_noninteractive_refused(self, login, tty):
        with self.assertRaises(SystemExit) as exc:
            main()
        self.assertEqual(exc.exception.code, 2)
        login.assert_not_called()


if __name__ == "__main__":
    unittest.main()
