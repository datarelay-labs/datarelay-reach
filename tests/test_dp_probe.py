import subprocess
import unittest
from unittest.mock import patch
from poc.dp_probe import ProbeError, command, origin, run

PIN = "sha256//" + "A" * 43 + "="

class ProbeTests(unittest.TestCase):
    def test_strict_default(self):
        c = command("https://dp.example:8443/")
        self.assertNotIn("--insecure", c)
        self.assertNotIn("--location", c)
        self.assertEqual(c[-1], "https://dp.example:8443/auth/is_authenticated")
        self.assertEqual(c[:2], ["curl", "-q"])
        self.assertIn("--noproxy", c)

    def test_private_pin_required(self):
        c = command("https://dp.example", PIN)
        self.assertIn("--insecure", c)
        self.assertEqual(c[c.index("--pinnedpubkey")+1], PIN)
        for p in ("", "garbage", "sha256//abcd", PIN+";"+PIN):
            with self.subTest(pin=p), self.assertRaises(ProbeError):
                command("https://dp.example", p)

    def test_reject_wrong_origin(self):
        for v in ("http://dp.example", "https://user:pw@dp.example",
                  "https://dp.example/api", "https://dp.example?x=1",
                  "https://dp.example#x", "https://dp.example:0",
                  "https://dp.example\n", "https://dp.example:99999"):
            with self.subTest(origin=v), self.assertRaises(ProbeError):
                origin(v)

    @patch("poc.dp_probe.subprocess.run")
    def test_safe_summary(self, mock):
        mock.return_value = subprocess.CompletedProcess([], 0,
            b'{"isAuthenticated":false,"extra":"DO_NOT_PRINT"}\n200', b"")
        self.assertEqual(run("https://dp.example"), {
            "http_status":200, "authenticated":False, "tls_mode":"strict"})

    @patch("poc.dp_probe.subprocess.run")
    def test_unexpected_response_fails_closed(self, mock):
        for b in (b'{}\n200', b'{"isAuthenticated":"false"}\n200',
                  b'{"isAuthenticated":true}\n200', b'{"isAuthenticated":false}\n302',
                  b'<html>\n200', b'[]\n200'):
            mock.return_value = subprocess.CompletedProcess([], 0, b, b"")
            with self.subTest(response=b), self.assertRaises(ProbeError):
                run("https://dp.example")

    @patch("poc.dp_probe.subprocess.run")
    def test_wrong_pin_and_transport_failure(self, mock):
        for code in (90,60,28):
            mock.return_value = subprocess.CompletedProcess([], code, b"", b"secret")
            with self.assertRaisesRegex(ProbeError, f"curl {code}"):
                run("https://dp.example", PIN)

if __name__ == "__main__":
    unittest.main()
