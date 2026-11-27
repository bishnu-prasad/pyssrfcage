"""Validate redirect chains and strip credentials at origin boundaries."""

from pyssrfcage import strip_sensitive_headers, validate_redirect_chain

chain = validate_redirect_chain(
    "https://example.com/start",
    ["/next", "https://cdn.example.net/final"],
)
print("final", chain.final_url)
print("cross origin hops", len(chain.cross_origin_hops))

headers = {
    "Authorization": "paste-a-token",
    "Content-Type": "application/json",
}
print(strip_sensitive_headers(headers, origin_changed=True))
