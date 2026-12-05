"""Smoke test for the in-process demo script."""
from __future__ import annotations

import contextlib
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from webhook_idempotency.demo import main  # noqa: E402


class DemoSmokeTests(unittest.TestCase):
    def test_demo_runs_and_declares_no_real_webhook(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = main([])
        text = output.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn("no real webhook", text.lower())
        self.assertIn("Scenario 1", text)
        self.assertIn("Scenario 2", text)
        self.assertIn("Scenario 3", text)
        self.assertIn("EFFECT_REPLAY_SUPPRESSED", text)
        self.assertIn("INVALID SIGNATURE", text)
        self.assertIn("RECOVERY", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
