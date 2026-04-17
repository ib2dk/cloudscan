"""Tests for the cloudscan CLI."""
from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cloudscan  # noqa: E402


class CliTests(unittest.TestCase):
    def test_dry_run(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cloudscan.main(["--dry-run", "--checks", "s3_public,sg_open"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["dry_run"])
        self.assertEqual(data["checks"], ["s3_public", "sg_open"])

    def test_unknown_check(self):
        buf = io.StringIO()
        with redirect_stdout(io.StringIO()):
            rc = cloudscan.main(["--dry-run", "--checks", "bogus"])
        self.assertEqual(rc, 2)

    def test_summarize(self):
        from core.finding import Finding, Severity

        f = [
            Finding("a", "r", "global", Severity.HIGH, "t"),
            Finding("a", "r", "global", Severity.HIGH, "t"),
            Finding("a", "r", "global", Severity.LOW, "t"),
        ]
        s = cloudscan.summarize(f)
        self.assertEqual(s["high"], 2)
        self.assertEqual(s["low"], 1)
        self.assertEqual(s["critical"], 0)


if __name__ == "__main__":
    unittest.main()
