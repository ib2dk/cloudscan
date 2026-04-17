"""Tests for the sg_open check."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

import boto3
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checks import sg_open  # noqa: E402


class SgOpenTests(unittest.TestCase):
    def setUp(self):
        os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")

    @mock_aws
    def test_open_ssh_detected(self):
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        bad = ec2.create_security_group(
            GroupName="bad", Description="d", VpcId=vpc
        )["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=bad,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        good = ec2.create_security_group(
            GroupName="good", Description="d", VpcId=vpc
        )["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=good,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }
            ],
        )
        session = boto3.Session(region_name="us-east-1")
        findings = sg_open.run(session, ["us-east-1"])
        ids = {f.resource for f in findings}
        self.assertIn(bad, ids)
        self.assertNotIn(good, ids)


if __name__ == "__main__":
    unittest.main()
