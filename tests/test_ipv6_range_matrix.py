"""Generated IPv6 range and transition-mechanism matrix."""

from __future__ import annotations

import ipaddress

from pyssrfcage import classify_ip

from _support import GuardTestCase


def six_to_four(ip):
    a, b, c, d = [int(part) for part in ip.split(".")]
    return "2002:%02x%02x:%02x%02x::" % (a, b, c, d)


def classify(text):
    return classify_ip(ipaddress.IPv6Address(text), False)


PRIVATE_V4 = [
    ("127.0.0.1", "loopback"),
    ("10.0.0.1", "private"),
    ("172.16.0.1", "private"),
    ("192.168.0.1", "private"),
    ("169.254.0.1", "link_local"),
    ("100.64.0.1", "cgnat"),
    ("0.0.0.0", "unspecified"),
    ("224.0.0.1", "multicast"),
    ("240.0.0.1", "reserved"),
    ("198.18.0.1", "benchmark"),
]

PUBLIC_V4 = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "139.130.4.5"]

ULA_CASES = [
    "%s:%x::1" % (head, second)
    for head in ("fc00", "fd00", "fd12", "fc99")
    for second in (0, 0x1234, 0xffff)
]
LINK_LOCAL_CASES = [
    "%s::1" % head
    for head in ("fe80", "fe90", "fea0", "feb0", "fe81", "fe9f", "feaf", "febf")
]
MULTICAST_CASES = ["ff02::1", "ff05::1", "ff0e::1", "ff12::1", "ff02::2", "ff01::1"]
DOCUMENTATION_CASES = [
    "2001:db8:%x::1" % group for group in (0, 1, 0x1234, 0xabcd, 0xffff, 0x20)
]
DISCARD_CASES = ["100::", "100::1", "100::ffff", "100:0:0:0:1::1"]
PUBLIC_IPV6_CASES = [
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2a03:2880:f10a:83:face:b00c:0:25de",
    "2400:cb00:2048:1::c629:d7a2",
    "2600:1406:3a00::b8f5",
    "2a00:1450:4001:81a::200e",
]


class Ipv6RangeMatrixTest(GuardTestCase):
    pass


def _make_category_case(text, category):
    def check(self):
        result = classify(text)
        self.assertIsNotNone(result, text)
        self.assertEqual(result[0], category, text)
    return check


def _make_public_case(text):
    def check(self):
        self.assertIsNone(classify(text), text)
        self.assertAllowed("https://[%s]/" % text)
    return check


def _make_embedded_case(text, category):
    def check(self):
        result = classify(text)
        self.assertIsNotNone(result, text)
        self.assertEqual(result[0], category, text)
        expected_code = "metadata_blocked" if category == "metadata" else "ip_blocked"
        self.assertBlocked("https://[%s]/" % text, expected_code)
    return check


for index, text in enumerate(ULA_CASES):
    setattr(Ipv6RangeMatrixTest, "test_ula_%02d" % index, _make_category_case(text, "unique_local"))

for index, text in enumerate(LINK_LOCAL_CASES):
    setattr(Ipv6RangeMatrixTest, "test_link_local_%02d" % index, _make_category_case(text, "link_local"))

for index, text in enumerate(MULTICAST_CASES):
    setattr(Ipv6RangeMatrixTest, "test_multicast_%02d" % index, _make_category_case(text, "multicast"))

for index, text in enumerate(DOCUMENTATION_CASES):
    setattr(Ipv6RangeMatrixTest, "test_documentation_%02d" % index, _make_category_case(text, "documentation"))

for index, text in enumerate(DISCARD_CASES):
    setattr(Ipv6RangeMatrixTest, "test_discard_%02d" % index, _make_category_case(text, "discard"))

for index, text in enumerate(PUBLIC_IPV6_CASES):
    setattr(Ipv6RangeMatrixTest, "test_public_ipv6_%02d" % index, _make_public_case(text))

for index, (ipv4, category) in enumerate(PRIVATE_V4):
    setattr(Ipv6RangeMatrixTest, "test_mapped_private_%02d" % index, _make_embedded_case("::ffff:" + ipv4, category))

for index, ipv4 in enumerate(PUBLIC_V4):
    setattr(Ipv6RangeMatrixTest, "test_mapped_public_%02d" % index, _make_public_case("::ffff:" + ipv4))

for index, ipv4 in enumerate(PUBLIC_V4[:3]):
    setattr(Ipv6RangeMatrixTest, "test_six_to_four_public_%02d" % index, _make_embedded_case(six_to_four(ipv4), "six_to_four"))

for index, (ipv4, category) in enumerate(PRIVATE_V4[:4]):
    setattr(Ipv6RangeMatrixTest, "test_six_to_four_private_%02d" % index, _make_embedded_case(six_to_four(ipv4), category))

for index, ipv4 in enumerate(PUBLIC_V4[:3]):
    setattr(Ipv6RangeMatrixTest, "test_nat64_public_%02d" % index, _make_embedded_case("64:ff9b::" + ipv4, "nat64"))
    setattr(Ipv6RangeMatrixTest, "test_nat64_local_public_%02d" % index, _make_embedded_case("64:ff9b:1::" + ipv4, "nat64_local"))

for index, (ipv4, category) in enumerate(PRIVATE_V4[:3]):
    setattr(Ipv6RangeMatrixTest, "test_nat64_private_%02d" % index, _make_embedded_case("64:ff9b::" + ipv4, category))

for index, ipv4 in enumerate(PUBLIC_V4[:2]):
    setattr(Ipv6RangeMatrixTest, "test_translated_public_%02d" % index, _make_embedded_case("::ffff:0:" + ipv4, "ipv4_translated"))

for index, (ipv4, category) in enumerate(PRIVATE_V4[:2]):
    setattr(Ipv6RangeMatrixTest, "test_translated_private_%02d" % index, _make_embedded_case("::ffff:0:" + ipv4, category))

for index, ipv4 in enumerate(PUBLIC_V4):
    setattr(Ipv6RangeMatrixTest, "test_isatap_public_%02d" % index, _make_embedded_case("2001:4860::5efe:" + ipv4, "isatap"))

for index, text in enumerate([
    "2001:0:0808:0808:8000:63bf:3fff:fdd2",
    "2001:0:0101:0101:8000:63bf:3fff:fdd2",
    "2001:0:0909:0909:8000:63bf:3fff:fdd2",
]):
    setattr(Ipv6RangeMatrixTest, "test_teredo_public_server_%02d" % index, _make_embedded_case(text, "teredo_server"))
