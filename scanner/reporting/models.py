"""
Data models - Typed structures shared across the scanner.

These dataclasses define the canonical shape of a finding and a scan result so
that every module, the engine, and the reporting layer agree on one schema.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    """Severity levels, ordered from most to least critical."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        """Coerce an arbitrary string (e.g. from Nuclei) into a Severity."""
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            return cls.INFO

    @property
    def rank(self) -> int:
        """Sort rank (0 = most severe)."""
        order = [
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        ]
        return order.index(self)


class Confidence(str, Enum):
    """How sure the scanner is that a finding is a true positive."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Finding:
    """A single vulnerability finding."""

    type: str
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.MEDIUM
    url: str = ""
    parameter: Optional[str] = None
    payload: Optional[str] = None
    evidence: str = ""
    description: str = ""
    remediation: str = ""
    cwe: str = ""
    references: List[str] = field(default_factory=list)
    proof_of_concept: str = ""
    # Populated by the engine once the finding is attributed to a target/module.
    target: str = ""
    module: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a plain dict with enum values flattened to strings."""
        data = asdict(self)
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        return data


@dataclass
class ScanResult:
    """The outcome of running one module against one target."""

    target: str
    module: str
    status: str = "completed"  # completed | failed | skipped
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None
    duration_seconds: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "module": self.module,
            "status": self.status,
            "error": self.error,
            "duration_seconds": round(self.duration_seconds, 3),
            "findings": [f.to_dict() for f in self.findings],
        }
