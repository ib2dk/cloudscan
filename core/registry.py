"""Registry mapping check names to their run() callables."""
from __future__ import annotations

from typing import Callable

from checks import (
    access_keys,
    cloudtrail,
    ebs_encryption,
    iam_mfa,
    s3_public,
    sg_open,
)
from core.finding import Finding

CheckFn = Callable[..., list[Finding]]

CHECKS: dict[str, CheckFn] = {
    "s3_public": s3_public.run,
    "sg_open": sg_open.run,
    "iam_mfa": iam_mfa.run,
    "access_keys": access_keys.run,
    "cloudtrail": cloudtrail.run,
    "ebs_encryption": ebs_encryption.run,
}
