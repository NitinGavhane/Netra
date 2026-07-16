"""
SQL Injection Module.

Detects SQL injection using two independent, low-false-positive techniques:

1. **Error-based** - inject a syntax-breaking character and look for known
   database error signatures in the response (high confidence).
2. **Boolean-based** - compare a logically-true payload and a logically-false
   payload against a clean baseline. If the true response mirrors the baseline
   while the false response diverges, the parameter is likely injectable
   (medium confidence).

The naive "response length changed" heuristic has been removed because it
flagged almost every dynamic page.
"""

from __future__ import annotations

import re
from typing import List, Optional

from scanner.modules.base_module import BaseModule
from scanner.reporting.models import Confidence, Finding, Severity
from scanner.utils.helpers import get_query_params, has_query_params, set_query_param
from scanner.utils.http_utils import safe_request

# Signatures that only appear when a database error message leaks to the page.
SQL_ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",
    r"warning:\s+mysqli?",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"sql command not properly ended",
    r"ora-\d{5}",
    r"microsoft ole db provider for odbc drivers",
    r"odbc sql server driver",
    r"postgresql query failed",
    r"pg_query\(\)",
    r"sqlite3?::",
    r"sqlite_error",
    r"unterminated quoted string",
    r"syntax error at or near",
]

# A pair of payloads that are semantically opposite but structurally similar.
BOOLEAN_TRUE = "' OR '1'='1"
BOOLEAN_FALSE = "' AND '1'='2"

ERROR_PAYLOADS = ["'", '"', "')", "';"]

_SIGNATURE_RE = re.compile("|".join(SQL_ERROR_SIGNATURES), re.IGNORECASE)

REMEDIATION = (
    "Use parameterized queries / prepared statements for all database access. "
    "Never build SQL by concatenating user input. Apply least-privilege "
    "database accounts and validate input against an allow-list."
)
REFERENCES = [
    "https://owasp.org/Top10/A03_2021-Injection/",
    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
]


class SQLInjectionModule(BaseModule):
    name = "SQL Injection"

    def scan(self, target: str) -> List[Finding]:
        if not has_query_params(target):
            self.logger.debug("No query parameters on %s; skipping SQLi.", target)
            return []

        findings: List[Finding] = []
        baseline = safe_request(self.session, target, timeout=self.timeout)
        if baseline is None:
            self.logger.warning("Could not fetch baseline for %s", target)
            return []

        for param in get_query_params(target):
            finding = self._test_parameter(target, param, baseline.text)
            if finding:
                findings.append(finding)
        return findings

    def _test_parameter(
        self, url: str, param: str, baseline_body: str
    ) -> Optional[Finding]:
        # 1. Error-based detection (high confidence).
        for payload in ERROR_PAYLOADS:
            response = safe_request(
                self.session, set_query_param(url, param, payload), timeout=self.timeout
            )
            if response is None:
                continue
            match = _SIGNATURE_RE.search(response.text)
            if match and not _SIGNATURE_RE.search(baseline_body):
                return self._build_finding(
                    url,
                    param,
                    payload,
                    Confidence.HIGH,
                    evidence=f"Database error signature reflected: {match.group(0)!r}",
                    technique="error-based",
                )

        # 2. Boolean-based detection (medium confidence).
        true_resp = safe_request(
            self.session, set_query_param(url, param, BOOLEAN_TRUE), timeout=self.timeout
        )
        false_resp = safe_request(
            self.session, set_query_param(url, param, BOOLEAN_FALSE), timeout=self.timeout
        )
        if true_resp is not None and false_resp is not None:
            from scanner.utils.helpers import similarity

            true_vs_base = similarity(true_resp.text, baseline_body)
            false_vs_base = similarity(false_resp.text, baseline_body)
            # TRUE should look like the original page; FALSE should not.
            if true_vs_base > 0.95 and false_vs_base < 0.85:
                return self._build_finding(
                    url,
                    param,
                    f"{BOOLEAN_TRUE} / {BOOLEAN_FALSE}",
                    Confidence.MEDIUM,
                    evidence=(
                        f"Boolean condition altered the response "
                        f"(true~{true_vs_base:.2f}, false~{false_vs_base:.2f} vs baseline)."
                    ),
                    technique="boolean-based",
                )
        return None

    def _build_finding(
        self,
        url: str,
        param: str,
        payload: str,
        confidence: Confidence,
        *,
        evidence: str,
        technique: str,
    ) -> Finding:
        return self.create_finding(
            "SQL Injection",
            severity=Severity.HIGH,
            confidence=confidence,
            url=url,
            parameter=param,
            payload=payload,
            evidence=evidence,
            description=(
                f"The '{param}' parameter appears vulnerable to {technique} SQL "
                "injection, allowing an attacker to alter the SQL query executed "
                "by the backend database."
            ),
            remediation=REMEDIATION,
            cwe="CWE-89",
            references=REFERENCES,
            proof_of_concept=set_query_param(url, param, payload),
            extra={"technique": technique},
        )
