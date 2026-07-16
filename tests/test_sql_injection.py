"""Tests for the SQL Injection module."""

from scanner.modules.sql_injection import SQLInjectionModule
from scanner.reporting.models import Confidence, Severity


def test_error_based_detection(mock_server, config):
    def respond(path, params, headers):
        val = params.get("id", [""])[0]
        if "'" in val or '"' in val:
            return "<html>You have an error in your SQL syntax near '%s'</html>" % val
        return "<html>Product 1</html>"

    mock_server.response_fn = respond
    findings = SQLInjectionModule(config).scan(mock_server.url("/item?id=1"))

    assert len(findings) == 1
    f = findings[0]
    assert f.type == "SQL Injection"
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.HIGH
    assert f.parameter == "id"
    assert f.cwe == "CWE-89"


def test_no_false_positive_on_clean_page(mock_server, config):
    mock_server.response_fn = lambda p, params, h: "<html>Static content, no DB.</html>"
    findings = SQLInjectionModule(config).scan(mock_server.url("/item?id=1"))
    assert findings == []


def test_skips_urls_without_parameters(mock_server, config):
    mock_server.response_fn = lambda p, params, h: "sql error you have an error in your sql syntax"
    findings = SQLInjectionModule(config).scan(mock_server.url("/nolquery"))
    assert findings == []


def test_boolean_based_detection(mock_server, config):
    # Return the "real" page for a true condition, an empty page for false.
    def respond(path, params, headers):
        val = params.get("id", [""])[0]
        if val == "1" or "OR '1'='1" in val:
            return "<html>" + ("Product details " * 50) + "</html>"
        return "<html>No results</html>"

    mock_server.response_fn = respond
    findings = SQLInjectionModule(config).scan(mock_server.url("/item?id=1"))
    assert any(f.confidence == Confidence.MEDIUM for f in findings)
