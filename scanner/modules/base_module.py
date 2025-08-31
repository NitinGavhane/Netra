"""
Base Module - Abstract base class for all vulnerability scanner modules
"""

from abc import ABC, abstractmethod
import logging

class BaseModule(ABC):
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger(__name__)
        self.name = self.__class__.__name__
    
    @abstractmethod
    def scan(self, target: str) -> dict:
        """Scan a target for vulnerabilities"""
        pass
    
    def create_finding(self, vulnerability_type: str, details: dict) -> dict:
        """Create a standardized finding"""
        return {
            "type": vulnerability_type,
            "details": details,
            "severity": self._calculate_severity(details),
            "confidence": "medium",  # Can be low, medium, high
            "proof_of_concept": self._generate_proof_of_concept(details)
        }
    
    def _calculate_severity(self, details: dict) -> str:
        """Calculate severity based on vulnerability details"""
        # This should be implemented based on CVSS or other metrics
        return "high"
    
    def _generate_proof_of_concept(self, details: dict) -> str:
        """Generate proof of concept for the vulnerability"""
        # This should be implemented by each module
        return ""