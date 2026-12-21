import unittest

from scripts.isolation_verdict import (
    loopback_down_ok,
    network_probe_ok,
    redirect_probe_ok,
)


class IsolationVerdictTests(unittest.TestCase):
    def test_only_explicit_unreachable_errors_pass(self):
        for errno_name in ("ENETUNREACH", "EHOSTUNREACH", "ENETDOWN"):
            with self.subTest(errno_name=errno_name):
                self.assertTrue(network_probe_ok(errno_name))
        for ambiguous in ("ECONNREFUSED", "ETIMEDOUT", "PermissionError", "CONECTOU", ""):
            with self.subTest(ambiguous=ambiguous):
                self.assertFalse(network_probe_ok(ambiguous))

    def test_redirect_requires_local_control_and_explicit_block(self):
        self.assertTrue(redirect_probe_ok(1, "ENETUNREACH"))
        self.assertFalse(redirect_probe_ok(0, "ENETUNREACH"))
        self.assertFalse(redirect_probe_ok(1, "ECONNREFUSED"))
        self.assertFalse(redirect_probe_ok(1, "ETIMEDOUT"))

    def test_loopback_teardown_requires_positive_controls(self):
        self.assertTrue(loopback_down_ok(True, 0, "ENETUNREACH"))
        self.assertFalse(loopback_down_ok(False, 0, "ENETUNREACH"))
        self.assertFalse(loopback_down_ok(True, 1, "ENETUNREACH"))
        self.assertFalse(loopback_down_ok(True, 0, "ECONNREFUSED"))
        self.assertFalse(loopback_down_ok(True, 0, "ETIMEDOUT"))


if __name__ == "__main__":
    unittest.main()
