import unittest

from scripts.isolation_verdict import (
    exit_code,
    loopback_down_observation,
    loopback_down_ok,
    network_probe_ok,
    redirect_control_ok,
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

    def test_redirect_positive_control_proves_following_to_local_200(self):
        self.assertTrue(redirect_control_ok(1, 1, 200))
        self.assertFalse(redirect_control_ok(0, 1, 200))
        self.assertFalse(redirect_control_ok(1, 0, 200))
        self.assertFalse(redirect_control_ok(1, 1, 302))

    def test_redirect_negative_requires_local_control_and_explicit_block(self):
        self.assertTrue(redirect_probe_ok(1, "ENETUNREACH"))
        self.assertFalse(redirect_probe_ok(0, "ENETUNREACH"))
        self.assertFalse(redirect_probe_ok(1, "ECONNREFUSED"))
        self.assertFalse(redirect_probe_ok(1, "ETIMEDOUT"))

    def test_loopback_teardown_requires_same_live_listener_and_controls(self):
        self.assertTrue(loopback_down_ok(True, 0, True, "ENETUNREACH"))
        self.assertFalse(loopback_down_ok(False, 0, True, "ENETUNREACH"))
        self.assertFalse(loopback_down_ok(True, 1, True, "ENETUNREACH"))
        self.assertFalse(loopback_down_ok(True, 0, False, "ENETUNREACH"))
        self.assertFalse(loopback_down_ok(True, 0, True, "ECONNREFUSED"))
        self.assertFalse(loopback_down_ok(True, 0, True, "ETIMEDOUT"))
        self.assertTrue(loopback_down_ok(True, 0, True, "TimeoutError"))
        self.assertFalse(loopback_down_ok(False, 0, True, "TimeoutError"))
        self.assertFalse(loopback_down_ok(True, 1, True, "TimeoutError"))
        self.assertFalse(loopback_down_ok(True, 0, False, "TimeoutError"))
        self.assertEqual(loopback_down_observation(True, 0, True, "TimeoutError"),
                         "TIMEOUT_COM_INTERFACE_DOWN_CONFIRMADA")
        self.assertEqual(loopback_down_observation(False, 0, True, "TimeoutError"),
                         "TimeoutError")

    def test_partial_never_maps_to_success(self):
        self.assertEqual(exit_code(["OK", "NÃO_TESTADO"]), 0)
        self.assertEqual(exit_code(["OK", "UNKNOWN"]), 2)
        self.assertEqual(exit_code(["OK", "PARCIAL"]), 3)
        self.assertNotEqual(exit_code(["OK", "PARCIAL"]), 0)
        self.assertEqual(exit_code(["OK", "FALHA", "PARCIAL"]), 2)


if __name__ == "__main__":
    unittest.main()
