"""Read-only DP authentication feasibility probe; not an MCP gateway."""
import argparse
import base64
import binascii
import json
import os
import re
import subprocess
from urllib.parse import urlsplit

PATH = "/auth/is_authenticated"

class ProbeError(Exception):
    pass

def origin(value):
    try:
        u = urlsplit(value)
        port = u.port
    except ValueError as exc:
        raise ProbeError("invalid DP origin") from exc
    if (u.scheme != "https" or not u.hostname or u.username is not None
            or u.password is not None or u.path not in ("", "/") or u.query
            or u.fragment or any(c.isspace() or ord(c) < 32 for c in value)
            or not re.fullmatch(r"[A-Za-z0-9.-]+", u.hostname)
            or port == 0):
        raise ProbeError("expected an explicit HTTPS DP origin")
    return "https://" + u.hostname + (f":{port}" if port else "")

def validate_pin(value):
    if not value.startswith("sha256//"):
        raise ProbeError("expected a single SHA-256 SPKI pin")
    try:
        raw = base64.b64decode(value[8:], validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ProbeError("invalid SPKI pin") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode() != value[8:]:
        raise ProbeError("invalid SPKI pin")
    return value

def command(target, pin=None):
    args = ["curl", "-q", "--silent", "--show-error", "--noproxy", "*",
            "--proto", "=https", "--max-redirs", "0", "--connect-timeout", "5",
            "--max-time", "10", "--max-filesize", "65536",
            "--header", "Accept: application/json", "--write-out", "\\n%{http_code}"]
    if pin is not None:
        args += ["--insecure", "--pinnedpubkey", validate_pin(pin)]
    return args + ["--", origin(target) + PATH]

def run(target, pin=None):
    try:
        env = dict(os.environ)
        env.pop("SSLKEYLOGFILE", None)
        p = subprocess.run(command(target, pin), capture_output=True,
                           timeout=12, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProbeError("transport unavailable or timed out") from exc
    if p.returncode:
        raise ProbeError(f"transport failed (curl {p.returncode})")
    body, sep, status = p.stdout.rpartition(b"\n")
    if not sep or status != b"200" or len(body) > 65536:
        raise ProbeError("unexpected HTTP response")
    try:
        value = json.loads(body)
    except (ValueError, UnicodeError) as exc:
        raise ProbeError("unexpected authentication response") from exc
    if not isinstance(value, dict) or type(value.get("isAuthenticated")) is not bool:
        raise ProbeError("unexpected authentication response")
    if value["isAuthenticated"]:
        raise ProbeError("unexpected authenticated state without login; stop")
    return {"http_status": 200, "authenticated": False,
            "tls_mode": "pinned-private" if pin else "strict"}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="operator-approved DP HTTPS origin")
    parser.add_argument("--pin", help="independently verified DP SPKI pin; optional D06 mode")
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.origin, args.pin), sort_keys=True))
    except ProbeError as exc:
        parser.exit(1, f"Probe failed: {exc}\n")

if __name__ == "__main__":
    main()
