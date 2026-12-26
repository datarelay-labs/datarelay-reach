"""What the run ledger refuses to save: text that looks like a password, token, key or session cookie."""
import re

SECRET = re.compile(r"(?i)(bearer\s+[a-z0-9._~+/-]{16,}|eyJ[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.|-----BEGIN [A-Z ]*PRIVATE KEY|(?:password|passwd|otp|secret|set-cookie|access_token|refresh_token|client_secret|invitation_code)[\"']?\s*[:=]\s*[\"']?[^\s\"',}]{6,}|gh[pousr]_[A-Za-z0-9]{20,}|__Host-[a-z_]+=)")
