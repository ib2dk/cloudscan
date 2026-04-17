"""Tests for the cloudtrail check."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

import boto3
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checks import cloudtrail  # noqa: E402


class CloudTrailTests(unittest.TestCase):
    def setUp(self):
        os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")

    @mock_aws
    def test_region_without_trail_flagged(self):
        session = boto3.Session(region_name="us-east-1")
        findings = cloudtrail.run(session, ["us-east-1"])
        self.assertTrue(any(f.region == "us-east-1" for f in findings))


if __name__ == "__main__":
    unittest.main()
