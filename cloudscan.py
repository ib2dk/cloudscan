"""cloudscan — read-only AWS misconfiguration scanner CLI."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import Any

from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
)

from core.finding import Finding
from core.registry import CHECKS
from core.session import build_session, list_enabled_regions


def _parse_csv(value: str | None) -> list[str] | None:
    """Split a comma-separated CLI value into a list, or return None."""
    if not value:
        return None
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    """Construct the cloudscan argument parser."""
    p = argparse.ArgumentParser(
        prog="cloudscan",
        description="Read-only AWS misconfiguration scanner.",
    )
    p.add_argument("--profile", help="AWS profile name")
    region_group = p.add_mutually_exclusive_group()
    region_group.add_argument(
        "--regions", help="Comma-separated region list (overrides --all-regions)"
    )
    region_group.add_argument(
        "--all-regions",
        action="store_true",
        help="Scan every enabled region (default if no --regions given)",
    )
    p.add_argument(
        "--checks",
        help=f"Comma-separated subset of: {','.join(CHECKS)}",
    )
    p.add_argument(
        "--max-key-age",
        type=int,
        default=90,
        help="Threshold in days for access_keys check (default 90)",
    )
    p.add_argument("--pretty", action="store_true", help="Human-readable output")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print plan and exit without calling AWS",
    )
    return p


def select_checks(requested: list[str] | None) -> dict[str, Any]:
    """Filter the registry by requested check names."""
    if not requested:
        return dict(CHECKS)
    unknown = [c for c in requested if c not in CHECKS]
    if unknown:
        raise ValueError(f"Unknown check(s): {', '.join(unknown)}")
    return {c: CHECKS[c] for c in requested}


def run_checks(
    session: Any,
    regions: list[str],
    selected: dict[str, Any],
    max_key_age: int,
) -> list[Finding]:
    """Invoke each selected check and aggregate findings."""
    findings: list[Finding] = []
    for name, fn in selected.items():
        if name == "access_keys":
            findings.extend(fn(session, regions, max_age_days=max_key_age))
        else:
            findings.extend(fn(session, regions))
    return findings


def summarize(findings: list[Finding]) -> dict[str, int]:
    """Return a {severity: count} summary."""
    counts = Counter(f.severity.value for f in findings)
    return {k: counts.get(k, 0) for k in ("critical", "high", "medium", "low")}


def render_pretty(report: dict[str, Any]) -> str:
    """Render a report in a human-readable form."""
    lines = [
        f"Account        : {report.get('account', 'unknown')}",
        f"Regions scanned: {', '.join(report['scanned_regions']) or 'none'}",
        f"Checks run     : {', '.join(report['checks_run'])}",
        "Summary        : "
        + ", ".join(f"{k}={v}" for k, v in report["summary"].items()),
        "",
    ]
    for f in report["findings"]:
        lines.append(
            f"[{f['severity'].upper():8}] {f['check']:15} {f['region']:12} "
            f"{f['resource']}"
        )
        lines.append(f"           {f['title']}")
    if not report["findings"]:
        lines.append("No findings.")
    return "\n".join(lines)


def _resolve_regions(
    args: argparse.Namespace, session: Any
) -> list[str]:
    """Determine which regions to scan based on CLI args."""
    explicit = _parse_csv(args.regions)
    if explicit:
        return explicit
    return list_enabled_regions(session)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = build_parser().parse_args(argv)
    try:
        selected = select_checks(_parse_csv(args.checks))
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.dry_run:
        plan = {
            "dry_run": True,
            "checks": list(selected),
            "regions": _parse_csv(args.regions) or "<all-enabled>",
            "max_key_age": args.max_key_age,
        }
        print(json.dumps(plan, indent=2) if args.pretty else json.dumps(plan))
        return 0

    try:
        session = build_session(args.profile)
        regions = _resolve_regions(args, session)
        account = session.client("sts").get_caller_identity().get("Account", "")
        findings = run_checks(session, regions, selected, args.max_key_age)
    except NoCredentialsError as exc:
        print(json.dumps({"error": f"no credentials: {exc}"}), file=sys.stderr)
        return 2
    except EndpointConnectionError as exc:
        print(json.dumps({"error": f"endpoint error: {exc}"}), file=sys.stderr)
        return 2
    except ClientError as exc:
        print(json.dumps({"error": f"aws error: {exc}"}), file=sys.stderr)
        return 2

    report = {
        "account": account,
        "scanned_regions": regions,
        "checks_run": list(selected),
        "findings": [f.to_dict() for f in findings],
        "summary": summarize(findings),
    }
    if args.pretty:
        print(render_pretty(report))
    else:
        print(json.dumps(report, indent=2, default=str))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
