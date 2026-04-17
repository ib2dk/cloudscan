"""Check for regions not covered by an active multi-region CloudTrail."""
from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from core.finding import Finding, Severity

if TYPE_CHECKING:
    import boto3


def run(session: "boto3.Session", regions: list[str]) -> list[Finding]:
    """Flag any region without a logging multi-region trail."""
    findings: list[Finding] = []
    for region in regions:
        client = session.client("cloudtrail", region_name=region)
        try:
            trails = client.describe_trails(includeShadowTrails=True).get(
                "trailList", []
            )
        except ClientError:
            continue
        covered = False
        for trail in trails:
            if not trail.get("IsMultiRegionTrail"):
                continue
            try:
                status = client.get_trail_status(Name=trail["TrailARN"])
            except ClientError:
                continue
            if status.get("IsLogging"):
                covered = True
                break
        if not covered:
            findings.append(
                Finding(
                    check="cloudtrail",
                    resource=f"region:{region}",
                    region=region,
                    severity=Severity.HIGH,
                    title=(
                        f"Region {region} has no active multi-region "
                        "CloudTrail"
                    ),
                    detail={"trail_count": len(trails)},
                )
            )
    return findings
