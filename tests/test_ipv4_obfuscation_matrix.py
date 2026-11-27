"""Generated IPv4 obfuscation matrix.

Every dotted spelling in this file is a real input shape used by browsers or
inet_aton-style parsers. The generated methods keep each vector visible to
unittest as an individual test instead of hiding failures inside one loop.
"""

from __future__ import annotations

import itertools

from _support import GuardTestCase


def encodings(number):
    decimal = str(number)
    hexadecimal = "0x%x" % number
    octal = "0" + oct(number)[2:]
    return (decimal, hexadecimal, octal)


def quad_variants(parts):
    choices = [encodings(part) for part in parts]
    return [".".join(items) for items in itertools.product(*choices)]


LOCALHOST_QUADS = quad_variants((127, 0, 0, 1))
PUBLIC_QUADS = quad_variants((1, 1, 1, 1))

LOCALHOST_SHORTHAND = [
    "127.1",
    "127.0.1",
    "127.0.0.1",
    "0177.01",
    "0x7f.0x1",
    "127.0x1",
    "127.0.0x1",
    "127.0x000001",
    "2130706433",
    "0x7f000001",
    "017700000001",
    "127.65537",
    "127.1.1",
    "0177.0x0.00.0x1",
    "0x7f.0.0.1",
]

PUBLIC_INTEGER_AND_SHORTHAND = [
    ("1.1", "https://1.0.0.1/"),
    ("1.1.1", "https://1.1.0.1/"),
    ("1.1.1.1", "https://1.1.1.1/"),
    ("1.0x1", "https://1.0.0.1/"),
    ("1.0.0x1", "https://1.0.0.1/"),
    ("16843009", "https://1.1.1.1/"),
    ("0x1010101", "https://1.1.1.1/"),
    ("0100200401", "https://1.1.1.1/"),
]

INVALID_NUMERIC_HOSTS = [
    "4294967296",
    "999999999999999999999",
    "0xfffffffff",
    "1.2.3.256",
    "1.2.3.999",
    "1.2.3.0x100",
    "1.2.3.08",
    "1.2.3.09",
    "1.2.65536",
    "1.2.99999",
    "1.16777216",
    "1.0x1000000",
    "256.1.1.1",
    "999.1.1.1",
    "1.2.3.4.5",
    "0000000017.0x0.0x0.0x100",
    "0377.0377.0377.0400",
    "0x100.0.0.0",
    "0.0.0.256",
    "0000000017.0x0.0x0.999",
]

ENCODED_AUTHORITY_CASES = [
    ("https://%31%2e%31%2e%31%2e%31/", True, "https://1.1.1.1/"),
    ("https://1%2e1%2e1%2e1/", True, "https://1.1.1.1/"),
    ("https://%31.1.1.1/", True, "https://1.1.1.1/"),
    ("https://127%2e%30%2e%30%2e%31/", False, "ip_blocked"),
    ("https://%31%32%37.0.0.1/", False, "ip_blocked"),
    ("https://127.%30%2e0.1/", False, "ip_blocked"),
]


class Ipv4ObfuscationMatrixTest(GuardTestCase):
    pass


def _make_blocked_numeric(host):
    def check(self):
        self.assertBlocked("https://" + host + "/", "ip_blocked")
    return check


def _make_public_quad(host):
    def check(self):
        result = self.assertAllowed("https://" + host + "/", expected="https://1.1.1.1/")
        self.assertEqual(result.host, "1.1.1.1")
        self.assertTrue(result.host_is_ip)
    return check


def _make_public_shortcut(host, expected):
    def check(self):
        self.assertAllowed("https://" + host + "/", expected=expected)
    return check


def _make_invalid_numeric(host):
    def check(self):
        self.assertBlocked("https://" + host + "/", "malformed_host")
    return check


def _make_encoded(url, allowed, expected):
    def check(self):
        if allowed:
            self.assertAllowed(url, expected=expected)
        else:
            self.assertBlocked(url, expected)
    return check


for index, host in enumerate(LOCALHOST_QUADS):
    setattr(
        Ipv4ObfuscationMatrixTest,
        "test_loopback_quad_variant_%03d" % index,
        _make_blocked_numeric(host),
    )

for index, host in enumerate(PUBLIC_QUADS):
    setattr(
        Ipv4ObfuscationMatrixTest,
        "test_public_quad_variant_%03d" % index,
        _make_public_quad(host),
    )

for index, host in enumerate(LOCALHOST_SHORTHAND):
    setattr(
        Ipv4ObfuscationMatrixTest,
        "test_loopback_shorthand_%02d" % index,
        _make_blocked_numeric(host),
    )

for index, (host, expected) in enumerate(PUBLIC_INTEGER_AND_SHORTHAND):
    setattr(
        Ipv4ObfuscationMatrixTest,
        "test_public_shorthand_%02d" % index,
        _make_public_shortcut(host, expected),
    )

for index, host in enumerate(INVALID_NUMERIC_HOSTS):
    setattr(
        Ipv4ObfuscationMatrixTest,
        "test_invalid_numeric_host_%02d" % index,
        _make_invalid_numeric(host),
    )

for index, (url, allowed, expected) in enumerate(ENCODED_AUTHORITY_CASES):
    setattr(
        Ipv4ObfuscationMatrixTest,
        "test_percent_encoded_authority_%02d" % index,
        _make_encoded(url, allowed, expected),
    )
