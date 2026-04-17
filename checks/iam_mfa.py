"""Check for IAM users with console access but no MFA."""
from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from core.finding import Finding, Severity

if TYPE_CHECKING:
    import boto3


def run(session: "boto3.Session", regions: list[str]) -> list[Finding]:
    """Flag IAM users with a login profile but zero MFA devices."""
    del regions
    iam = session.client("iam")
    findings: list[Finding] = []
    try:
        paginator = iam.get_paginator("list_users")
        pages = paginator.paginate()
    except ClientError:
        return findings

    for page in pages:
        for user in page.get("Users", []):
            name = user["UserName"]
            try:
                iam.get_login_profile(UserName=name)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                    continue
                continue
            try:
                mfa = iam.list_mfa_devices(UserName=name)
            except ClientError:
                continue
            if not mfa.get("MFADevices"):
                findings.append(
                    Finding(
                        check="iam_mfa",
                        resource=user.get("Arn", name),
                        region="global",
                        severity=Severity.HIGH,
                        title=f"IAM user {name} has console access without MFA",
                        detail={"user_name": name},
                    )
                )
    return findings
