"""Tests for the s3_public check."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

import boto3
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checks import s3_public  # noqa: E402


class S3PublicTests(unittest.TestCase):
    def setUp(self):
        os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")

    @mock_aws
    def test_public_acl_detected(self):
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="open-bucket")
        s3.put_bucket_acl(Bucket="open-bucket", ACL="public-read")
        s3.create_bucket(Bucket="closed-bucket")
        s3.put_public_access_block(
            Bucket="closed-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        session = boto3.Session(region_name="us-east-1")
        findings = s3_public.run(session, [])
        names = {f.resource for f in findings}
        self.assertIn("arn:aws:s3:::open-bucket", names)
        self.assertNotIn("arn:aws:s3:::closed-bucket", names)


if __name__ == "__main__":
    unittest.main()
