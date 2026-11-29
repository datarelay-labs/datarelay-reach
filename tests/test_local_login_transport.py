"""Local synthetic HTTPS peer: exercise real TLS, HTTP and cookie handling."""
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from poc.dp_probe import ProbeError, run as curl_probe
from poc.local_login import Session, certificate_pin


class Fixture(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, code, value, cookie=None, location=None):
        data = json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.server.paths.append(self.path)
        authed = self.headers.get("Cookie") == "sid=synthetic" and self.server.active
        if self.path == "/auth/is_authenticated":
            self.send_json(200, {"isAuthenticated": bool(authed)})
        elif self.path == "/auth/build_hash":
            if self.server.redirect:
                self.send_json(302, {}, location="https://example.invalid/")
            else:
                self.send_json(200, {"data": "fixture-build"})
        elif self.path == "/auth/getcurrentuser" and authed:
            self.send_json(200, {"data": {"email": "fixture@example.test", "secret": "never-return"}})
        else:
            self.send_json(401, {})

    def do_POST(self):
        self.server.paths.append(self.path)
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/local/login/callback":
            if data == {"email": "fixture@example.test", "password": "fixture-only",
                        "buildHash": "fixture-build"}:
                self.server.active = True
                self.send_json(200, {"data": {}}, cookie="sid=synthetic; Path=/; Secure; HttpOnly")
            else:
                self.send_json(401, {})
        elif self.path == "/api/auth/logout" and self.headers.get("Cookie") == "sid=synthetic":
            if data != {"Module": "User", "Activity": "Logout", "Data": None}:
                self.send_json(400, {})
                return
            self.server.active = False
            self.send_json(200, {}, cookie="sid=; Path=/; Max-Age=0; Secure; HttpOnly")
        else:
            self.send_json(401, {})


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        p = Path(cls.tmp.name)
        cert, key = p / "cert.pem", p / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-keyout", str(key), "-out", str(cert),
                        "-subj", "/CN=synthetic.invalid", "-addext",
                        "subjectAltName=IP:127.0.0.1", "-days", "1"],
                       check=True, capture_output=True, timeout=10)
        cls.cert = cert
        der = ssl.PEM_cert_to_DER_cert(cert.read_text())
        cls.pin = certificate_pin(der)
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.server.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.cleanup_server)
        cls.url = f"https://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def cleanup_server(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        self.server.paths = []
        self.server.active = False
        self.server.redirect = False

    def test_private_tls_and_cookie_roundtrip(self):
        a = Session(self.url, self.pin)
        b = Session(self.url, self.pin)
        self.assertTrue(a.login("email", "fixture@example.test", "fixture-only"))
        self.assertFalse(b.status())
        self.assertTrue(a.current_user_read("email", "fixture@example.test"))
        self.assertTrue(a.close())
        self.assertFalse(self.server.active)
        self.assertEqual(len(a.jar), 0)
        self.assertFalse(b.status())
        self.assertEqual(self.server.paths.count("/local/login/callback"), 1)
        self.assertEqual(self.server.paths.count("/api/auth/logout"), 1)

    def test_keylog_environment_does_not_write_tls_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            logfile = Path(d) / "tls-keys.log"
            with patch.dict(os.environ, {"SSLKEYLOGFILE": str(logfile)}):
                self.assertFalse(Session(self.url, self.pin).status())
            self.assertFalse(logfile.exists())

    def test_pin_mismatch_sends_no_http(self):
        wrong = "sha256//" + base64.b64encode(hashlib.sha256(b"wrong").digest()).decode()
        s = Session(self.url, wrong)
        with self.assertRaisesRegex(ProbeError, "DP public key mismatch"):
            s.status()
        self.assertEqual(self.server.paths, [])

    def test_strict_rejects_self_signed(self):
        with self.assertRaises(ProbeError):
            Session(self.url).status()
        self.assertEqual(self.server.paths, [])

    def test_curl_trusted_certificate_wrong_pin_never_sends_http(self):
        wrong = "sha256//" + base64.b64encode(hashlib.sha256(b"wrong").digest()).decode()
        with patch.dict(os.environ, {"CURL_CA_BUNDLE": str(self.cert)}):
            self.assertFalse(curl_probe(self.url)["authenticated"])
            self.assertEqual(self.server.paths, ["/auth/is_authenticated"])
            self.server.paths.clear()
            with self.assertRaisesRegex(ProbeError, "curl 90"):
                curl_probe(self.url, wrong)
            self.assertEqual(self.server.paths, [])
            self.assertFalse(curl_probe(self.url, self.pin)["authenticated"])
            self.assertEqual(self.server.paths, ["/auth/is_authenticated"])

    def test_curl_probe_does_not_write_tls_keylog(self):
        with tempfile.TemporaryDirectory() as d:
            logfile = Path(d) / "tls-keys.log"
            with patch.dict(os.environ, {"SSLKEYLOGFILE": str(logfile)}):
                self.assertFalse(curl_probe(self.url, self.pin)["authenticated"])
            self.assertFalse(logfile.exists())

    def test_redirect_rejected_before_login(self):
        self.server.redirect = True
        s = Session(self.url, self.pin)
        with self.assertRaisesRegex(ProbeError, "redirect refused"):
            s.login("email", "fixture@example.test", "fixture-only")
        self.assertEqual(self.server.paths, ["/auth/is_authenticated", "/auth/build_hash"])


if __name__ == "__main__":
    unittest.main()
