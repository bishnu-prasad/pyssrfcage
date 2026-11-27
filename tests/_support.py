"""Shared assertions for the pyssrfcage test suite."""

import unittest

from pyssrfcage import SsrfCageError, validate_url


class GuardTestCase(unittest.TestCase):
    def assertBlocked(self, url, code=None, policy=None):
        with self.assertRaises(SsrfCageError) as caught:
            validate_url(url, policy)
        error = caught.exception
        if code is not None:
            self.assertEqual(
                error.code,
                code,
                "%r raised %s (%s), expected %s"
                % (url, error.code, error.reason, code),
            )
        return error

    def assertAllowed(self, url, policy=None, expected=None):
        result = validate_url(url, policy)
        if expected is not None:
            self.assertEqual(result.url, expected)
        return result
