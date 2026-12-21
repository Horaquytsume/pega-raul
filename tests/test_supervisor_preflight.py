import os
import unittest
from unittest.mock import patch

import railway_supervisor as supervisor


class SupervisorPreflightTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"PEGA_RAILWAY_EXPERIMENTAL": "enable-explicitly"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_failed_preflight_never_launches_gateway(self):
        with patch.object(supervisor, "validate_config", return_value=supervisor.RuntimeConfig(8080, "/data/private.sqlite")), \
             patch.object(supervisor, "storage_preflight", return_value={"ready": False, "checks": []}) as preflight, \
             patch.object(supervisor, "run_supervised") as launch:
            self.assertEqual(supervisor.main(), 2)
        preflight.assert_called_once_with()
        launch.assert_not_called()

    def test_preflight_exception_fails_closed(self):
        with patch.object(supervisor, "validate_config", return_value=supervisor.RuntimeConfig(8080, "/data/private.sqlite")), \
             patch.object(supervisor, "storage_preflight", side_effect=OSError("synthetic failure")), \
             patch.object(supervisor, "run_supervised") as launch:
            self.assertEqual(supervisor.main(), 2)
        launch.assert_not_called()

    def test_successful_preflight_precedes_gateway_launch(self):
        order = []

        def preflight():
            order.append("preflight")
            return {"ready": True, "checks": []}

        def launch(*args, **kwargs):
            order.append("gateway")
            return 0

        with patch.object(supervisor, "validate_config", return_value=supervisor.RuntimeConfig(8080, "/data/private.sqlite")), \
             patch.object(supervisor, "storage_preflight", side_effect=preflight), \
             patch.object(supervisor, "run_supervised", side_effect=launch):
            self.assertEqual(supervisor.main(), 0)
        self.assertEqual(order, ["preflight", "gateway"])


if __name__ == "__main__":
    unittest.main()
