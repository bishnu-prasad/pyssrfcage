"""DNS rebinding, redirect loop, audit, scanner, and redaction tests."""

from __future__ import annotations

import unittest

from pyssrfcage import (
    GuardPolicy,
    SsrfCageError,
    audit_ip,
    audit_url,
    redact_input,
    resolve_and_validate,
    resolve_and_validate_async,
    scan_tool_arguments,
    validate_redirect_chain,
)

from _support import GuardTestCase


class RebindingDetectionTests(GuardTestCase):
    def test_rebinding_added_answer_is_rejected(self):
        answers = iter((("8.8.8.8",), ("8.8.8.8", "1.1.1.1")))
        policy = GuardPolicy(check_rebinding=True)
        with self.assertRaises(SsrfCageError) as caught:
            resolve_and_validate("https://example.com/", policy, lambda host: next(answers))
        self.assertEqual(caught.exception.code, "dns_rebinding")

    def test_rebinding_removed_answer_is_rejected(self):
        answers = iter((("8.8.8.8", "1.1.1.1"), ("8.8.8.8",)))
        policy = GuardPolicy(check_rebinding=True)
        with self.assertRaises(SsrfCageError) as caught:
            resolve_and_validate("https://example.com/", policy, lambda host: next(answers))
        self.assertEqual(caught.exception.code, "dns_rebinding")

    def test_rebinding_replaced_answer_is_rejected(self):
        answers = iter((("8.8.8.8",), ("1.1.1.1",)))
        policy = GuardPolicy(check_rebinding=True)
        with self.assertRaises(SsrfCageError) as caught:
            resolve_and_validate("https://example.com/", policy, lambda host: next(answers))
        self.assertEqual(caught.exception.code, "dns_rebinding")

    def test_reordered_same_answer_set_is_accepted(self):
        answers = iter((("8.8.8.8", "1.1.1.1"), ("1.1.1.1", "8.8.8.8")))
        policy = GuardPolicy(check_rebinding=True)
        resolved = resolve_and_validate("https://example.com/", policy, lambda host: next(answers))
        self.assertEqual(resolved.pinned_ip, "8.8.8.8")
        self.assertEqual(resolved.addresses, ("8.8.8.8", "1.1.1.1"))

    def test_identical_answer_set_is_accepted(self):
        answers = iter((("8.8.8.8",), ("8.8.8.8",)))
        policy = GuardPolicy(check_rebinding=True)
        resolved = resolve_and_validate("https://example.com/", policy, lambda host: next(answers))
        self.assertEqual(resolved.pinned_ip, "8.8.8.8")

    def test_private_second_answer_fails_closed(self):
        answers = iter((("8.8.8.8",), ("127.0.0.1",)))
        policy = GuardPolicy(check_rebinding=True)
        with self.assertRaises(SsrfCageError) as caught:
            resolve_and_validate("https://example.com/", policy, lambda host: next(answers))
        self.assertEqual(caught.exception.code, "ip_blocked")

    def test_default_policy_resolves_once(self):
        calls = []

        def resolver(host):
            calls.append(host)
            return ("8.8.8.8",)

        resolve_and_validate("https://example.com/", GuardPolicy(), resolver)
        self.assertEqual(calls, ["example.com"])

    def test_rebinding_policy_resolves_twice(self):
        calls = []

        def resolver(host):
            calls.append(host)
            return ("8.8.8.8",)

        resolve_and_validate("https://example.com/", GuardPolicy(check_rebinding=True), resolver)
        self.assertEqual(calls, ["example.com", "example.com"])


class AsyncRebindingTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_rebinding_change_is_rejected(self):
        answers = iter((("8.8.8.8",), ("1.1.1.1",)))

        async def resolver(host):
            return next(answers)

        with self.assertRaises(SsrfCageError) as caught:
            await resolve_and_validate_async(
                "https://example.com/",
                GuardPolicy(check_rebinding=True),
                resolver,
            )
        self.assertEqual(caught.exception.code, "dns_rebinding")

    async def test_async_reordered_answer_set_is_accepted(self):
        answers = iter((("8.8.8.8", "1.1.1.1"), ("1.1.1.1", "8.8.8.8")))

        async def resolver(host):
            return next(answers)

        resolved = await resolve_and_validate_async(
            "https://example.com/",
            GuardPolicy(check_rebinding=True),
            resolver,
        )
        self.assertEqual(resolved.pinned_ip, "8.8.8.8")


class RedirectLoopTests(GuardTestCase):
    def test_self_redirect_is_a_loop(self):
        with self.assertRaises(SsrfCageError) as caught:
            validate_redirect_chain("https://example.com/a", ["/a"])
        self.assertEqual(caught.exception.code, "redirect_loop")

    def test_two_hop_loop_is_rejected(self):
        with self.assertRaises(SsrfCageError) as caught:
            validate_redirect_chain(
                "https://example.com/a",
                ["https://example.com/b", "https://example.com/a"],
            )
        self.assertEqual(caught.exception.code, "redirect_loop")

    def test_repeated_final_target_is_rejected(self):
        with self.assertRaises(SsrfCageError) as caught:
            validate_redirect_chain(
                "https://example.com/a",
                ["https://example.com/b", "https://example.com/b"],
            )
        self.assertEqual(caught.exception.code, "redirect_loop")

    def test_distinct_chain_still_passes(self):
        chain = validate_redirect_chain(
            "https://example.com/a",
            ["https://example.com/b", "https://example.com/c"],
        )
        self.assertEqual(chain.final_url, "https://example.com/c")


class AuditApiTests(GuardTestCase):
    def test_audit_url_success_shape(self):
        result = audit_url("https://Example.com/a/../b?x=1")
        self.assertTrue(result["ok"])
        self.assertEqual(result["url"], "https://example.com/b?x=1")
        self.assertEqual(result["host"], "example.com")
        self.assertEqual(result["port"], 443)
        self.assertFalse(result["host_is_ip"])

    def test_audit_url_metadata_failure_shape(self):
        result = audit_url("https://169.254.169.254/latest/meta-data/")
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "metadata_blocked")
        self.assertIn("cloud metadata", result["detail"])

    def test_audit_url_non_string_failure(self):
        result = audit_url(None)  # type: ignore[arg-type]
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "empty_url")

    def test_audit_ip_success_shape(self):
        result = audit_ip("8.8.8.8")
        self.assertTrue(result["ok"])
        self.assertEqual(result["ip"], "8.8.8.8")
        self.assertEqual(result["version"], 4)

    def test_audit_ip_blocked_shape(self):
        result = audit_ip("127.0.0.1")
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "ip_blocked")


class ScannerTests(GuardTestCase):
    def test_scan_clean_nested_input(self):
        result = scan_tool_arguments({"url": "https://example.com/", "items": ["https://example.org/a"]})
        self.assertTrue(result.ok)
        self.assertEqual(result.rejected, 0)
        self.assertEqual(result.scanned, 2)

    def test_scan_rejects_nested_loopback(self):
        result = scan_tool_arguments({"nested": [{"callback": "https://127.0.0.1/hook"}]})
        self.assertFalse(result.ok)
        self.assertEqual(result.rejected, 1)
        self.assertEqual(result.findings[0].code, "ip_blocked")

    def test_scan_rejects_metadata_under_url_key(self):
        result = scan_tool_arguments({"webhook": "https://169.254.169.254/latest"})
        self.assertFalse(result.ok)
        self.assertEqual(result.findings[0].code, "metadata_blocked")

    def test_scan_ignores_plain_text(self):
        result = scan_tool_arguments({"note": "visit the example site tomorrow"})
        self.assertTrue(result.ok)
        self.assertEqual(result.scanned, 0)

    def test_scan_url_key_catches_non_hierarchical_scheme(self):
        result = scan_tool_arguments({"url": "javascript:alert(1)"})
        self.assertFalse(result.ok)
        self.assertEqual(result.findings[0].code, "scheme_not_allowed")

    def test_scan_cycle_does_not_recurse_forever(self):
        value = {"url": "https://example.com/"}
        value["self"] = value
        result = scan_tool_arguments(value)
        self.assertTrue(result.ok)
        self.assertEqual(result.scanned, 1)

    def test_scan_depth_bound_marks_truncation(self):
        value = current = {}
        for _ in range(20):
            child = {}
            current["child"] = child
            current = child
        current["url"] = "https://127.0.0.1/"
        result = scan_tool_arguments(value, max_depth=3)
        self.assertTrue(result.truncated)

    def test_scan_node_bound_marks_truncation(self):
        result = scan_tool_arguments({"items": list(range(100))}, max_nodes=5)
        self.assertTrue(result.truncated)

    def test_scan_rejects_bad_depth(self):
        with self.assertRaises(ValueError):
            scan_tool_arguments({}, max_depth=-1)

    def test_scan_rejects_bad_node_limit(self):
        with self.assertRaises(ValueError):
            scan_tool_arguments({}, max_nodes=0)


class RedactionTests(GuardTestCase):
    def test_userinfo_is_redacted_from_error(self):
        error = self.assertBlocked("https://user:pass@127.0.0.1/", "userinfo_not_allowed")
        self.assertNotIn("user:pass", error.url or "")
        self.assertIn("[redacted]@", error.url or "")

    def test_redact_input_masks_credentials(self):
        self.assertEqual(redact_input("https://user:pass@example.com/"), "https://[redacted]@example.com/")

    def test_redact_input_masks_control_characters(self):
        self.assertEqual(redact_input("abc\x00def"), "abc?def")

    def test_redact_input_truncates_long_values(self):
        text = redact_input("x" * 300)
        self.assertIsNotNone(text)
        self.assertTrue((text or "").endswith("...[truncated]"))
        self.assertLessEqual(len(text or ""), 255)

    def test_redact_input_preserves_none(self):
        self.assertIsNone(redact_input(None))
