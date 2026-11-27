"""Validate one URL and inspect the non-throwing audit result."""

from pyssrfcage import SsrfCageError, audit_url, validate_url

print(audit_url("https://example.com/docs"))

try:
    validate_url("https://169.254.169.254/latest/meta-data/")
except SsrfCageError as exc:
    print("blocked", exc.code, exc.reason)
