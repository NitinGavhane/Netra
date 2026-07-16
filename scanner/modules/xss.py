"""
Cross-Site Scripting (XSS) Module.

Detects reflected XSS by injecting a uniquely-tagged payload and confirming that
the payload is reflected **unencoded** in the response. Using a per-request
canary token avoids matching unrelated markup already on the page, and checking
for verbatim (non-entity-encoded) reflection removes the false positives caused
by the old "does the page contain <script> anywhere" heuristic.
"""

from __future__ import annotations

import secrets
from typing import List, Optional

from scanner.modules.base_module import BaseModule
from scanner.reporting.models import Confidence, Finding, Severity
from scanner.utils.helpers import get_query_params, has_query_params, set_query_param
from scanner.utils.http_utils import safe_request

REMEDIATION = (
    "Contextually encode all user input on output (HTML, attribute, JS, URL "
    "contexts). Prefer a framework that auto-escapes by default, set a strict "
    "Content-Security-Policy, and validate input against an allow-list."
)
REFERENCES = [
    "https://owasp.org/Top10/A03_2021-Injection/",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
]


class XSSModule(BaseModule):
    name = "Cross-Site Scripting"

    def scan(self, target: str) -> List[Finding]:
        if not has_query_params(target):
            self.logger.debug("No query parameters on %s; skipping XSS.", target)
            return []

        findings: List[Finding] = []
        for param in get_query_params(target):
            finding = self._test_parameter(target, param)
            if finding:
                findings.append(finding)
        return findings

    def _test_parameter(self, url: str, param: str) -> Optional[Finding]:
        token = "netra" + secrets.token_hex(4)

        # High-confidence payloads: if any reflects verbatim, the sink executes.
        exec_payloads = [
            f"<script>alert('{token}')</script>",
            f"\"><svg onload=alert('{token}')>",
            f"'><img src=x onerror=alert('{token}')>",
        ]
        for payload in exec_payloads:
            response = safe_request(
                self.session, set_query_param(url, param, payload), timeout=self.timeout
            )
            if response is None:
                continue
            # Verbatim reflection means the angle brackets/quotes were NOT
            # entity-encoded, so the injected markup is live.
            if payload in response.text:
                return self._build_finding(
                    url,
                    param,
                    payload,
                    Confidence.HIGH,
                    evidence=f"Payload reflected unencoded in the response body ({token}).",
                    context="markup",
                )

        # Medium confidence: the token reflects but special characters are
        # stripped/encoded. Worth reporting as a potential attribute-context sink.
        probe = f"{token}\"'<>"
        response = safe_request(
            self.session, set_query_param(url, param, probe), timeout=self.timeout
        )
        if response is not None and token in response.text and probe not in response.text:
            return self._build_finding(
                url,
                param,
                probe,
                Confidence.LOW,
                evidence=(
                    "Input is reflected but special characters appear filtered/encoded; "
                    "manual review recommended for context-specific bypasses."
                ),
                context="reflected-filtered",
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
        context: str,
    ) -> Finding:
        severity = Severity.MEDIUM if confidence == Confidence.HIGH else Severity.LOW
        return self.create_finding(
            "Cross-Site Scripting (Reflected)",
            severity=severity,
            confidence=confidence,
            url=url,
            parameter=param,
            payload=payload,
            evidence=evidence,
            description=(
                f"The '{param}' parameter reflects attacker input into the "
                "response, which can allow execution of arbitrary JavaScript in "
                "a victim's browser."
            ),
            remediation=REMEDIATION,
            cwe="CWE-79",
            references=REFERENCES,
            proof_of_concept=set_query_param(url, param, payload),
            extra={"context": context},
        )
