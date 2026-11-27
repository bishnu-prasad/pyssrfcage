"""Regression tests for the independent adversarial launch audit."""

import unittest

from pyssrfcage import (
    ResolvedUrl,
    SsrfCageError,
    check_redirect,
    strip_sensitive_headers,
    validate_url,
)


class SpecialUseRangeRegressionTests(unittest.TestCase):
    def assert_ip_blocked(self, url):
        with self.assertRaises(SsrfCageError) as caught:
            validate_url(url)
        self.assertEqual(caught.exception.code, "ip_blocked")

    def test_as112_ipv4_ranges_are_blocked(self):
        self.assert_ip_blocked("https://192.31.196.1/")
        self.assert_ip_blocked("https://192.175.48.1/")

    def test_as112_ipv6_ranges_are_blocked(self):
        self.assert_ip_blocked("https://[2001:4:112::1]/")
        self.assert_ip_blocked("https://[2620:4f:8000::1]/")

    def test_srv6_sid_range_is_blocked(self):
        self.assert_ip_blocked("https://[5f00::1]/")
        self.assert_ip_blocked("https://[5fff:ffff::1]/")

    def test_current_documentation_range_is_blocked(self):
        self.assert_ip_blocked("https://[3fff::1]/")

    def test_ietf_protocol_assignment_ranges_are_blocked(self):
        self.assert_ip_blocked("https://[2001:2::1]/")
        self.assert_ip_blocked("https://[2001:3::1]/")
        self.assert_ip_blocked("https://[2001:30::1]/")
        self.assert_ip_blocked("https://192.52.193.1/")

    def test_ipv6_outside_global_unicast_is_blocked(self):
        self.assert_ip_blocked("https://[4000::1]/")
        self.assert_ip_blocked("https://[a000::1]/")


class RedirectRegressionTests(unittest.TestCase):
    def assert_redirect_rejected(self, location):
        with self.assertRaises(SsrfCageError):
            check_redirect("https://example.com/start", location)

    def test_single_slash_absolute_redirect_is_rejected(self):
        self.assert_redirect_rejected("https:/example.com:0443/")
        self.assert_redirect_rejected("https:example.com/")

    def test_empty_authority_redirect_is_rejected(self):
        self.assert_redirect_rejected("https:///example.com/")
        self.assert_redirect_rejected("https://?x=1")

    def test_control_characters_in_location_are_rejected_before_urljoin(self):
        self.assert_redirect_rejected("/safe\n@127.0.0.1/")
        self.assert_redirect_rejected("https://example.com/\tpath")

    def test_csrf_and_xsrf_header_variants_are_stripped(self):
        headers = {
            "X-CSRF": "a",
            "X-XSRF": "b",
            "CSRF-Token": "c",
            "XSRF-Token": "d",
            "X-CSRFToken": "e",
            "X-XSRFTOKEN": "f",
            "Accept": "application/json",
        }
        self.assertEqual(strip_sensitive_headers(headers, True), {"Accept": "application/json"})


class PinnedIpRegressionTests(unittest.TestCase):
    def make_validated(self):
        return validate_url("https://example.com/")

    def test_non_string_pinned_ip_is_rejected_at_construction(self):
        validated = self.make_validated()
        for bad in (42, None, b"8.8.8.8"):
            with self.assertRaises(TypeError):
                ResolvedUrl(validated.url, validated, ("8.8.8.8",), bad)

    def test_pin_outside_answer_set_is_rejected(self):
        validated = self.make_validated()
        with self.assertRaises(ValueError):
            ResolvedUrl(validated.url, validated, ("8.8.8.8",), "1.1.1.1")

    def test_verify_rechecks_pin_after_forced_mutation(self):
        validated = self.make_validated()
        resolved = ResolvedUrl(validated.url, validated, ("8.8.8.8",), "8.8.8.8")
        object.__setattr__(resolved, "pinned_ip", 42)
        with self.assertRaises(SsrfCageError) as caught:
            resolved.verify()
        self.assertEqual(caught.exception.code, "dns_invalid")


if __name__ == "__main__":
    unittest.main()
