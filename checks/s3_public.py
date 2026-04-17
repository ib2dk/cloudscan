"""Check for publicly accessible S3 buckets."""
from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from core.finding import Finding, Severity

if TYPE_CHECKING:
    import boto3


PUBLIC_GRANT_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _pab_blocks_public(pab: dict) -> bool:
    """Return True if the public access block fully blocks public access."""
    cfg = pab.get("PublicAccessBlockConfiguration", {})
    return all(
        cfg.get(k, False)
        for k in (
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        )
    )


def _acl_is_public(acl: dict) -> bool:
    """Return True if any ACL grant references a public group URI."""
    for grant in acl.get("Grants", []):
        grantee = grant.get("Grantee", {})
        if grantee.get("URI") in PUBLIC_GRANT_URIS:
            return True
    return False


def run(session: "boto3.Session", regions: list[str]) -> list[Finding]:
    """Scan all S3 buckets and flag public ones."""
    del regions  # S3 list is global
    s3 = session.client("s3")
    findings: list[Finding] = []
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError:
        return findings

    for bucket in buckets:
        name = bucket["Name"]
        reasons: list[str] = []

        try:
            pab = s3.get_public_access_block(Bucket=name)
            blocked = _pab_blocks_public(pab)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in (
                "NoSuchPublicAccessBlockConfiguration",
                "NoSuchBucket",
            ):
                blocked = False
            else:
                continue
        if blocked:
            continue

        try:
            acl = s3.get_bucket_acl(Bucket=name)
            if _acl_is_public(acl):
                reasons.append("public_acl")
        except ClientError:
            pass

        try:
            status = s3.get_bucket_policy_status(Bucket=name)
            if status.get("PolicyStatus", {}).get("IsPublic"):
                reasons.append("public_policy")
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchBucketPolicy":
                pass

        if reasons:
            findings.append(
                Finding(
                    check="s3_public",
                    resource=f"arn:aws:s3:::{name}",
                    region="global",
                    severity=Severity.HIGH,
                    title=f"S3 bucket {name} is publicly accessible",
                    detail={"reasons": reasons},
                )
            )
    return findings
