"""Tests for the XSS module."""

from scanner.modules.xss import XSSModule
from scanner.reporting.models import Confidence


def test_reflected_xss_unencoded(mock_server, config):
    # Echo the parameter back verbatim -> unencoded reflection -> executable.
    mock_server.response_fn = lambda p, params, h: (
        "<html>You searched for: " + params.get("q", [""])[0] + "</html>"
    )
    findings = XSSModule(config).scan(mock_server.url("/search?q=hello"))
    assert len(findings) == 1
    assert findings[0].confidence == Confidence.HIGH
    assert findings[0].cwe == "CWE-79"


def test_no_false_positive_when_encoded(mock_server, config):
    import html as html_lib

    # Properly HTML-encode the reflected value -> not executable -> no HIGH finding.
    mock_server.response_fn = lambda p, params, h: (
        "<html>You searched for: " + html_lib.escape(params.get("q", [""])[0]) + "</html>"
    )
    findings = XSSModule(config).scan(mock_server.url("/search?q=hello"))
    assert all(f.confidence != Confidence.HIGH for f in findings)


def test_no_false_positive_on_static_script(mock_server, config):
    # Page already contains <script> but does NOT reflect input -> no finding.
    mock_server.response_fn = lambda p, params, h: "<html><script>console.log(1)</script></html>"
    findings = XSSModule(config).scan(mock_server.url("/search?q=hello"))
    assert findings == []
