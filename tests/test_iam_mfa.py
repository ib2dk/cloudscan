"""Tests for the iam_mfa check."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

import boto3
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checks import iam_mfa  # noqa: E402


class IamMfaTests(unittest.TestCase):
    def setUp(self):
        os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")

    @mock_aws
    def test_user_without_mfa_flagged(self):
        iam = boto3.client("iam")
        iam.create_user(UserName="alice")
        iam.create_login_profile(UserName="alice", Password="P@ssw0rd!1234")
        iam.create_user(UserName="bob")  # no console
        session = boto3.Session(region_name="us-east-1")
        findings = iam_mfa.run(session, [])
        names = {f.detail["user_name"] for f in findings}
        self.assertIn("alice", names)
        self.assertNotIn("bob", names)


if __name__ == "__main__":
    unittest.main()
