"""Tests for the SSRF module."""

from scanner.modules.ssrf import SSRFModule
from scanner.reporting.models import Confidence, Severity


def test_detects_real_ssrf_evidence(mock_server, config):
    # Server "fetches" the URL and returns metadata-flavored content.
    def respond(path, params, headers):
        if params.get("url", [""])[0]:
            return "<html>Fetched. Metadata-Flavor: Google</html>"
        return "<html>home</html>"

    mock_server.response_fn = respond
    findings = SSRFModule(config).scan(mock_server.url("/fetch?url=x"))
    param_findings = [f for f in findings if f.parameter == "url"]
    assert param_findings
    assert param_findings[0].severity == Severity.HIGH
    assert param_findings[0].confidence == Confidence.MEDIUM
    assert param_findings[0].cwe == "CWE-918"


def test_no_false_positive_on_payload_reflection(mock_server, config):
    # Server merely echoes the injected payload (which contains "computeMetadata").
    # This must NOT be flagged as SSRF.
    mock_server.response_fn = lambda p, params, h: (
        "<html>You requested: " + params.get("q", [""])[0] + "</html>"
    )
    findings = SSRFModule(config).scan(mock_server.url("/search?q=hello"))
    assert findings == []
