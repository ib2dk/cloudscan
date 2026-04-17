"""Tests for the ebs_encryption check."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

import boto3
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checks import ebs_encryption  # noqa: E402


class EbsTests(unittest.TestCase):
    def setUp(self):
        os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")

    @mock_aws
    def test_unencrypted_volume_flagged(self):
        ec2 = boto3.client("ec2", region_name="us-east-1")
        plain = ec2.create_volume(
            AvailabilityZone="us-east-1a", Size=10, Encrypted=False
        )["VolumeId"]
        enc = ec2.create_volume(
            AvailabilityZone="us-east-1a", Size=10, Encrypted=True
        )["VolumeId"]
        session = boto3.Session(region_name="us-east-1")
        findings = ebs_encryption.run(session, ["us-east-1"])
        ids = {f.resource for f in findings}
        self.assertIn(plain, ids)
        self.assertNotIn(enc, ids)


if __name__ == "__main__":
    unittest.main()
