"""Pin DNS answers and opt in to double-resolution rebinding detection."""

from pyssrfcage import GuardPolicy, SsrfCageError, resolve_and_validate

answers = {
    "example.com": ("93.184.216.34",),
}


def resolver(host):
    return answers[host]


policy = GuardPolicy(check_rebinding=True)
resolved = resolve_and_validate("https://example.com/", policy, resolver)
print("connect to", resolved.pinned_ip, "for", resolved.host)

try:
    resolve_and_validate("https://example.com/", policy, lambda host: ("127.0.0.1",))
except SsrfCageError as exc:
    print("blocked", exc.code)
