"""AWS session helpers."""
from __future__ import annotations

from functools import lru_cache

import boto3
from botocore.exceptions import ClientError


def build_session(profile: str | None = None) -> boto3.Session:
    """Return a boto3 Session using the default credential chain."""
    if profile:
        return boto3.Session(profile_name=profile)
    return boto3.Session()


@lru_cache(maxsize=4)
def _cached_regions(profile_key: str) -> tuple[str, ...]:
    session = build_session(profile_key or None)
    ec2 = session.client("ec2", region_name="us-east-1")
    resp = ec2.describe_regions(
        AllRegions=False,
        Filters=[
            {
                "Name": "opt-in-status",
                "Values": ["opt-in-not-required", "opted-in"],
            }
        ],
    )
    return tuple(sorted(r["RegionName"] for r in resp["Regions"]))


def list_enabled_regions(session: boto3.Session) -> list[str]:
    """Enumerate AWS regions enabled for this account."""
    ec2 = session.client("ec2", region_name="us-east-1")
    try:
        resp = ec2.describe_regions(
            AllRegions=False,
            Filters=[
                {
                    "Name": "opt-in-status",
                    "Values": ["opt-in-not-required", "opted-in"],
                }
            ],
        )
    except ClientError:
        raise
    return sorted(r["RegionName"] for r in resp["Regions"])
