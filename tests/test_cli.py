import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from edr_auditor.cli import main  # noqa: E402


class TestCliErrors(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_malformed_config_reports_error_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "mixed.yaml")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write("a:\n  b: 1\n  - c\n")
            code, out, err = self._run(
                ["audit", "--host", "fixture", "--config", cfg, "--report-dir", tmp])
        self.assertEqual(code, 1)
        self.assertIn("[!] mixed mapping/list", out)
        self.assertNotIn("Traceback", out + err)
        self.assertEqual(err, "")

    def test_unreadable_report_returns_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "missing.json")
            code, out, err = self._run(["score", bad])
        self.assertEqual(code, 1)
        self.assertIn("[!] could not read", out)
        self.assertNotIn("Traceback", out + err)


if __name__ == "__main__":
    unittest.main()
