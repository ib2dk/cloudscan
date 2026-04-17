# cloudscan

Read-only AWS misconfiguration scanner. Six checks, JSON output, no mutating
API calls.

## Checks

| Name             | Severity | What it flags                                              |
|------------------|----------|------------------------------------------------------------|
| `s3_public`      | high     | S3 buckets public via ACL or policy and not blocked by PAB |
| `sg_open`        | critical | Security groups exposing SSH (22) or RDP (3389) to 0.0.0.0/0 |
| `iam_mfa`        | high     | IAM users with console password and no MFA device         |
| `access_keys`    | medium   | Active IAM access keys older than `--max-key-age` (90d)    |
| `cloudtrail`     | high     | Regions with no active multi-region CloudTrail            |
| `ebs_encryption` | medium   | EBS volumes created without encryption                    |

## Install

```bash
pip install -r requirements.txt
```

Python 3.11+. The `SecurityAudit` AWS managed policy is sufficient.

## Usage

```bash
# Scan all enabled regions, JSON output
python cloudscan.py

# Limit regions and checks, pretty output
python cloudscan.py --regions us-east-1,us-west-2 \
                    --checks sg_open,ebs_encryption --pretty

# Custom access-key age threshold
python cloudscan.py --checks access_keys --max-key-age 60

# Dry run — print plan, do not call AWS
python cloudscan.py --dry-run --pretty
```

## Output

Default JSON shape:

```json
{
  "account": "123456789012",
  "scanned_regions": ["us-east-1"],
  "checks_run": ["s3_public", "sg_open"],
  "findings": [
    {
      "check": "sg_open",
      "resource": "sg-abc123",
      "region": "us-east-1",
      "severity": "critical",
      "title": "Security group sg-abc123 exposes SSH(22) to 0.0.0.0/0",
      "detail": {"exposed": ["SSH(22)"]}
    }
  ],
  "summary": {"critical": 1, "high": 0, "medium": 0, "low": 0}
}
```

## Exit codes

| Code | Meaning                              |
|------|--------------------------------------|
| 0    | Scan completed; no findings          |
| 1    | Scan completed; findings present     |
| 2    | AWS auth error or invalid CLI input  |

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests use [moto](https://github.com/getmoto/moto) to mock AWS — no live calls.
