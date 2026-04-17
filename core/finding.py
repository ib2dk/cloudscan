"""Finding dataclass and severity enum for cloudscan."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Ordered severity levels for findings."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    """A single misconfiguration finding."""

    check: str
    resource: str
    region: str
    severity: Severity
    title: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "check": self.check,
            "resource": self.resource,
            "region": self.region,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
        }
