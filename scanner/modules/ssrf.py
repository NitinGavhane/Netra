"""
Server-Side Request Forgery (SSRF) Module.

Tests URL parameters and forwarding headers by pointing them at internal
addresses and cloud metadata endpoints, then inspects the response for strong
evidence that the server actually fetched the internal resource (a leaked
``/etc/passwd``, cloud metadata markers, or private-range banners).

Note: purely reflection-based detection cannot confirm *blind* SSRF. Findings
here are reported at medium confidence at best; blind cases require an
out-of-band (OOB) interaction server to confirm, which is out of scope for this
lightweight module and is called out in the remediation guidance.
"""

from __future__ import annotations

import re
from typing import List

from scanner.modules.base_module import BaseModule
from scanner.reporting.models import Confidence, Finding, Severity
from scanner.utils.helpers import get_query_params, has_query_params, set_query_param
from scanner.utils.http_utils import safe_request

SSRF_PAYLOADS = [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://[::1]/",
    "http://169.254.169.254/latest/meta-data/",  # AWS IMDS
    "http://metadata.google.internal/computeMetadata/v1/",  # GCP
    "http://100.100.100.200/latest/meta-data/",  # Alibaba
    "file:///etc/passwd",
    "http://2130706433/",  # 127.0.0.1 as a decimal integer
]

FORWARDING_HEADERS = [
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Forwarded-Host",
    "X-Original-URL",
    "X-Rewrite-URL",
    "Referer",
]

# Strong evidence patterns - chosen so they appear only when the server actually
# fetched the internal resource, NOT merely because the payload was reflected.
# (The injected payload is stripped from the body before matching; see
# ``_find_evidence``.)
EVIDENCE_PATTERNS = [
    (r"root:[^:]*:0:0:", "Linux /etc/passwd contents leaked"),
    (r"\bami-id\b|iam/security-credentials|ASIA[0-9A-Z]{16}", "AWS instance metadata leaked"),
    (r"Metadata-Flavor:\s*Google", "GCP metadata leaked"),
    (r"EC2MetadataService|instance-data\.ec2", "Cloud metadata service reachable"),
]
_EVIDENCE_RE = [(re.compile(p, re.IGNORECASE), desc) for p, desc in EVIDENCE_PATTERNS]

REMEDIATION = (
    "Validate and allow-list outbound URLs, resolve and block private/link-local "
    "IP ranges (including decimal/hex/IPv6 encodings), disable unused URL schemes "
    "(file://, gopher://), and require IMDSv2 with hop-limit 1 on AWS. Confirm "
    "blind cases with an out-of-band interaction server."
)
REFERENCES = [
    "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
    "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
]


class SSRFModule(BaseModule):
    name = "SSRF"

    def scan(self, target: str) -> List[Finding]:
        findings: List[Finding] = []
        if has_query_params(target):
            findings.extend(self._test_parameters(target))
        findings.extend(self._test_headers(target))
        return findings

    def _test_parameters(self, url: str) -> List[Finding]:
        findings: List[Finding] = []
        for param in get_query_params(url):
            for payload in SSRF_PAYLOADS:
                response = safe_request(
                    self.session,
                    set_query_param(url, param, payload),
                    timeout=self.timeout,
                )
                if response is None:
                    continue
                evidence = self._find_evidence(response.text, payload)
                if evidence:
                    findings.append(
                        self._build_finding(url, payload, evidence, parameter=param)
                    )
                    break  # one confirmed payload per parameter is enough
        return findings

    def _test_headers(self, url: str) -> List[Finding]:
        findings: List[Finding] = []
        for header in FORWARDING_HEADERS:
            for payload in SSRF_PAYLOADS:
                response = safe_request(
                    self.session,
                    url,
                    headers={header: payload},
                    timeout=self.timeout,
                )
                if response is None:
                    continue
                evidence = self._find_evidence(response.text, payload)
                if evidence:
                    findings.append(
                        self._build_finding(url, payload, evidence, header=header)
                    )
                    break
        return findings

    @staticmethod
    def _find_evidence(body: str, payload: str) -> str:
        # Remove the reflected payload (and its URL-encoded form) so that a page
        # merely echoing the injected URL cannot trigger an evidence match.
        from urllib.parse import quote

        cleaned = body.replace(payload, "").replace(quote(payload, safe=""), "")
        for pattern, description in _EVIDENCE_RE:
            if pattern.search(cleaned):
                return description
        return ""

    def _build_finding(
        self,
        url: str,
        payload: str,
        evidence: str,
        *,
        parameter: str = None,
        header: str = None,
    ) -> Finding:
        vector = f"parameter '{parameter}'" if parameter else f"header '{header}'"
        return self.create_finding(
            "Server-Side Request Forgery (SSRF)",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            url=url,
            parameter=parameter,
            payload=payload,
            evidence=evidence,
            description=(
                f"The {vector} caused the server to fetch an internal resource. "
                f"Evidence: {evidence}."
            ),
            remediation=REMEDIATION,
            cwe="CWE-918",
            references=REFERENCES,
            proof_of_concept=(
                set_query_param(url, parameter, payload)
                if parameter
                else f"curl -H '{header}: {payload}' {url}"
            ),
            extra={"vector": "parameter" if parameter else "header", "header": header},
        )
