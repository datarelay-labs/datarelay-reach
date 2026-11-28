"""Operator-only, single-attempt Local authentication feasibility tool.

This is not an MCP tool or a production login service. Never invoke through AI
shell sessions or supply credentials through arguments, environment or pipes.
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import http.client
import http.cookiejar
import json
import resource
import ssl
import subprocess
import sys
import urllib.request
import warnings
from urllib.parse import urlsplit

from .dp_probe import ProbeError, origin, validate_pin

MAX_BODY = 262144
ROUTES = {
    "status": ("GET", "/auth/is_authenticated"),
    "build": ("GET", "/auth/build_hash"),
    "login": ("POST", "/local/login/callback"),
    "current": ("GET", "/auth/getcurrentuser"),
    "logout": ("POST", "/api/auth/logout"),
}


def certificate_pin(der):
    """Extract SPKI from the negotiated peer certificate, before HTTP."""
    try:
        pem = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-pubkey", "-noout"],
            input=der, capture_output=True, timeout=3, check=True).stdout
        spki = subprocess.run(
            ["openssl", "pkey", "-pubin", "-outform", "DER"],
            input=pem, capture_output=True, timeout=3, check=True).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProbeError("cannot verify DP public key") from exc
    if not spki:
        raise ProbeError("cannot verify DP public key")
    return "sha256//" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


class Session:
    """Single operator, fixed origin; cookie jar is never serialized."""

    def __init__(self, target, pin=None):
        self.origin = origin(target)
        u = urlsplit(self.origin)
        self.host, self.port = u.hostname, u.port or 443
        self.pin = validate_pin(pin) if pin is not None else None
        self.jar = http.cookiejar.CookieJar(
            policy=http.cookiejar.DefaultCookiePolicy(
                strict_ns_domain=http.cookiejar.DefaultCookiePolicy.DomainStrictNonDomain))
        self.closed = False
        self.attempted = False
        self.authenticated = False

    def _request(self, operation, payload=None):
        if self.closed or operation not in ROUTES:
            raise ProbeError("session closed or operation unavailable")
        method, path = ROUTES[operation]
        if (method == "POST") != (payload is not None):
            raise ProbeError("invalid operation body")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_default_certs()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.pin:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=8, context=ctx)
        try:
            conn.connect()
            if self.pin and not hmac.compare_digest(
                    certificate_pin(conn.sock.getpeercert(binary_form=True)), self.pin):
                raise ProbeError("DP public key mismatch")
            req = urllib.request.Request(self.origin + path, method=method)
            self.jar.add_cookie_header(req)
            headers = dict(req.header_items())
            headers.update({"Accept": "application/json", "Origin": self.origin,
                            "Referer": self.origin + "/login"})
            body = None
            if payload is not None:
                headers["Content-Type"] = "application/json"
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                if len(body) > 32768:
                    raise ProbeError("request too large")
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            if 300 <= response.status < 400:
                raise ProbeError("redirect refused")
            self.jar.extract_cookies(response, req)
            data = response.read(MAX_BODY + 1)
            if len(data) > MAX_BODY:
                raise ProbeError("response too large")
            if response.status not in (200, 204):
                raise ProbeError(f"{operation} rejected (HTTP {response.status})")
            if operation == "logout":
                return None
            if response.headers.get_content_type() != "application/json":
                raise ProbeError("unexpected response content type")
            parsed = json.loads(data)
            if not isinstance(parsed, dict):
                raise ProbeError("unexpected response structure")
            return parsed
        except ProbeError:
            raise
        except (OSError, http.client.HTTPException, ValueError, TypeError) as exc:
            raise ProbeError("transport or response failure") from exc
        finally:
            conn.close()

    def status(self):
        value = self._request("status").get("isAuthenticated")
        if type(value) is not bool:
            raise ProbeError("unexpected authentication status")
        self.authenticated = value
        return value

    def login(self, identifier_field, identifier, password):
        if self.attempted or self.closed:
            raise ProbeError("only one login attempt is allowed")
        if identifier_field not in ("name", "email") or not identifier or not password:
            raise ProbeError("invalid local login input")
        if self.status():
            raise ProbeError("unexpected pre-existing authenticated session")
        build = self._request("build").get("data")
        if not isinstance(build, str) or not build or len(build) > 4096:
            raise ProbeError("unexpected build identifier")
        self.attempted = True
        # Native Local login only. No password retries, SSO or MFA bypass.
        self._request("login", {identifier_field: identifier, "password": password,
                                "buildHash": build})
        if not self.status():
            raise ProbeError("full login not established (MFA or other native challenge)")
        return True

    def current_user_read(self, identifier_field, identifier):
        if not self.authenticated or not self.status():
            raise ProbeError("full native login required")
        value = self._request("current").get("data")
        if not isinstance(value, dict) or identifier_field not in ("name", "email"):
            raise ProbeError("unexpected current-user response")
        actual = value.get(identifier_field)
        if not isinstance(actual, str) or actual != identifier:
            raise ProbeError("current-user identity not verified")
        # Never expose user details, credentials, cookies or raw response.
        return True

    def close(self):
        """Best-effort native current-session logout; always destroy local jar."""
        if self.closed:
            return False
        verified = False
        try:
            if self.attempted and len(self.jar):
                self._request("logout", {"Module": "User", "Activity": "Logout", "Data": None})
                verified = not self.status()
            return verified
        finally:
            self.jar.clear()
            self.authenticated = False
            self.closed = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="approved HTTPS DP")
    parser.add_argument("--pin", help="independently verified DP SPKI (D06)")
    parser.add_argument("--identifier-field", required=True, choices=("name", "email"),
                        help="use the identifier type of the native Local login")
    parser.add_argument("--preflight", action="store_true",
                        help="only verify unauthenticated status and build response")
    args = parser.parse_args()
    # No credential prompts outside a human-controlled TTY, even on redirected stdin.
    if not args.preflight and not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        parser.exit(2, "Interactive operator terminal required; do not pipe credentials.\n")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    session = None
    result = {"login_verified": False, "current_user_read": False, "logout_verified": False}
    error = None
    try:
        session = Session(args.origin, args.pin)
        if args.preflight:
            if session.status():
                raise ProbeError("unexpected existing authenticated session")
            build = session._request("build").get("data")
            if not isinstance(build, str) or not build or len(build) > 4096:
                raise ProbeError("unexpected build identifier")
            print(json.dumps({"authenticated": False, "build_response_valid": True,
                              "preflight": True}))
            return 0
        print("Approved target:", session.origin)
        print("One Local login attempt only. Use a designated lab account.")
        identifier = input("Local account identifier: ").strip()
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("DP password (hidden): ")
        try:
            result["login_verified"] = session.login(args.identifier_field, identifier, password)
        finally:
            del password
        result["current_user_read"] = session.current_user_read(args.identifier_field, identifier)
    except (ProbeError, KeyboardInterrupt, EOFError, getpass.GetPassWarning) as exc:
        error = str(exc) if isinstance(exc, ProbeError) else "operator input cancelled or unavailable"
    finally:
        if session:
            try:
                result["logout_verified"] = session.close()
            except (ProbeError, KeyboardInterrupt):
                error = error or "native logout could not be verified; local session discarded"
    if error:
        result["error"] = error
    print(json.dumps(result, sort_keys=True))
    return 0 if all(result.get(k) is True for k in
                    ("login_verified", "current_user_read", "logout_verified")) and not error else 1


if __name__ == "__main__":
    sys.exit(main())
