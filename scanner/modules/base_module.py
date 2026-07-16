"""
Base Module - Abstract base class for all vulnerability scanner modules.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from scanner.reporting.models import Confidence, Finding, Severity
from scanner.utils.http_utils import create_session


class BaseModule(ABC):
    """Common functionality shared by every detection module.

    Subclasses implement :meth:`scan` and return a list of :class:`Finding`.
    A retry-enabled ``requests.Session`` is provided via ``self.session``.
    """

    #: Human-friendly name; override in subclasses if desired.
    name: str = "Base"

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.logger = logging.getLogger(self.__class__.__module__)
        self.name = self.name if self.name != "Base" else self.__class__.__name__
        self.session = create_session(config)
        general = config.get("general", {})
        self.timeout = general.get("request_timeout", 30)

    @abstractmethod
    def scan(self, target: str) -> List[Finding]:
        """Scan a single target and return a list of findings."""
        raise NotImplementedError

    def create_finding(
        self,
        vuln_type: str,
        *,
        severity: Severity,
        confidence: Confidence,
        url: str,
        parameter: Optional[str] = None,
        payload: Optional[str] = None,
        evidence: str = "",
        description: str = "",
        remediation: str = "",
        cwe: str = "",
        references: Optional[List[str]] = None,
        proof_of_concept: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Finding:
        """Build a standardized :class:`Finding` for this module."""
        return Finding(
            type=vuln_type,
            severity=severity,
            confidence=confidence,
            url=url,
            parameter=parameter,
            payload=payload,
            evidence=evidence,
            description=description,
            remediation=remediation,
            cwe=cwe,
            references=references or [],
            proof_of_concept=proof_of_concept,
            module=self.name,
            extra=extra or {},
        )
