"""Check for active IAM access keys older than the configured threshold."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from core.finding import Finding, Severity

if TYPE_CHECKING:
    import boto3


MAX_AGE_DAYS = 90


def run(
    session: "boto3.Session",
    regions: list[str],
    max_age_days: int = MAX_AGE_DAYS,
) -> list[Finding]:
    """Flag active access keys older than ``max_age_days``."""
    del regions
    iam = session.client("iam")
    findings: list[Finding] = []
    now = datetime.now(timezone.utc)
    try:
        paginator = iam.get_paginator("list_users")
        pages = paginator.paginate()
    except ClientError:
        return findings

    for page in pages:
        for user in page.get("Users", []):
            name = user["UserName"]
            try:
                keys = iam.list_access_keys(UserName=name).get(
                    "AccessKeyMetadata", []
                )
            except ClientError:
                continue
            for key in keys:
                if key.get("Status") != "Active":
                    continue
                created = key.get("CreateDate")
                if created is None:
                    continue
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                age_days = (now - created).days
                if age_days > max_age_days:
                    findings.append(
                        Finding(
                            check="access_keys",
                            resource=key["AccessKeyId"],
                            region="global",
                            severity=Severity.MEDIUM,
                            title=(
                                f"Access key {key['AccessKeyId']} for user "
                                f"{name} is {age_days} days old"
                            ),
                            detail={
                                "user_name": name,
                                "age_days": age_days,
                                "max_age_days": max_age_days,
                            },
                        )
                    )
    return findings
