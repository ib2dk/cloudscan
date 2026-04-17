"""Check for unencrypted EBS volumes."""
from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from core.finding import Finding, Severity

if TYPE_CHECKING:
    import boto3


def run(session: "boto3.Session", regions: list[str]) -> list[Finding]:
    """Flag EBS volumes that are not encrypted."""
    findings: list[Finding] = []
    for region in regions:
        ec2 = session.client("ec2", region_name=region)
        try:
            paginator = ec2.get_paginator("describe_volumes")
            pages = paginator.paginate()
        except ClientError:
            continue
        for page in pages:
            for vol in page.get("Volumes", []):
                if vol.get("Encrypted"):
                    continue
                findings.append(
                    Finding(
                        check="ebs_encryption",
                        resource=vol["VolumeId"],
                        region=region,
                        severity=Severity.MEDIUM,
                        title=(
                            f"EBS volume {vol['VolumeId']} is unencrypted"
                        ),
                        detail={
                            "size_gib": vol.get("Size"),
                            "state": vol.get("State"),
                        },
                    )
                )
    return findings
