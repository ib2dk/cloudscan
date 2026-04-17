"""Check for security groups exposing SSH/RDP to the world."""
from __future__ import annotations

from typing import TYPE_CHECKING

from botocore.exceptions import ClientError

from core.finding import Finding, Severity

if TYPE_CHECKING:
    import boto3

RISKY_PORTS = {22: "SSH", 3389: "RDP"}


def _rule_covers_port(rule: dict, port: int) -> bool:
    """Return True if a security-group ingress rule covers the given port."""
    proto = rule.get("IpProtocol")
    if proto not in ("tcp", "-1"):
        return False
    if proto == "-1":
        return True
    from_port = rule.get("FromPort")
    to_port = rule.get("ToPort")
    if from_port is None or to_port is None:
        return False
    return from_port <= port <= to_port


def _is_world_open(rule: dict) -> bool:
    """Return True if the rule allows traffic from any IPv4 or IPv6 address."""
    for ip in rule.get("IpRanges", []):
        if ip.get("CidrIp") == "0.0.0.0/0":
            return True
    for ip in rule.get("Ipv6Ranges", []):
        if ip.get("CidrIpv6") == "::/0":
            return True
    return False


def run(session: "boto3.Session", regions: list[str]) -> list[Finding]:
    """Scan security groups in each region for world-open SSH/RDP."""
    findings: list[Finding] = []
    for region in regions:
        ec2 = session.client("ec2", region_name=region)
        try:
            paginator = ec2.get_paginator("describe_security_groups")
            pages = paginator.paginate()
        except ClientError:
            continue
        for page in pages:
            for sg in page.get("SecurityGroups", []):
                exposed: list[str] = []
                for rule in sg.get("IpPermissions", []):
                    if not _is_world_open(rule):
                        continue
                    for port, label in RISKY_PORTS.items():
                        if _rule_covers_port(rule, port):
                            exposed.append(f"{label}({port})")
                if exposed:
                    findings.append(
                        Finding(
                            check="sg_open",
                            resource=sg["GroupId"],
                            region=region,
                            severity=Severity.CRITICAL,
                            title=(
                                f"Security group {sg['GroupId']} exposes "
                                f"{', '.join(sorted(set(exposed)))} to 0.0.0.0/0"
                            ),
                            detail={
                                "group_name": sg.get("GroupName"),
                                "vpc_id": sg.get("VpcId"),
                                "exposed": sorted(set(exposed)),
                            },
                        )
                    )
    return findings
