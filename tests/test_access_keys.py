"""Tests for the access_keys check."""
from __future__ import annotations

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checks import access_keys  # noqa: E402


class AccessKeysTests(unittest.TestCase):
    def test_old_active_key_flagged(self):
        old = datetime.now(timezone.utc) - timedelta(days=120)
        recent = datetime.now(timezone.utc) - timedelta(days=10)
        iam = MagicMock()
        paginator = MagicMock()
        paginator.paginate.return_value = [
            {"Users": [{"UserName": "u1"}, {"UserName": "u2"}]}
        ]
        iam.get_paginator.return_value = paginator
        iam.list_access_keys.side_effect = [
            {
                "AccessKeyMetadata": [
                    {
                        "AccessKeyId": "AKIAOLD",
                        "Status": "Active",
                        "CreateDate": old,
                    },
                    {
                        "AccessKeyId": "AKIANEW",
                        "Status": "Active",
                        "CreateDate": recent,
                    },
                ]
            },
            {
                "AccessKeyMetadata": [
                    {
                        "AccessKeyId": "AKIAINACTIVE",
                        "Status": "Inactive",
                        "CreateDate": old,
                    }
                ]
            },
        ]
        session = MagicMock()
        session.client.return_value = iam
        findings = access_keys.run(session, [], max_age_days=90)
        ids = {f.resource for f in findings}
        self.assertEqual(ids, {"AKIAOLD"})


if __name__ == "__main__":
    unittest.main()
