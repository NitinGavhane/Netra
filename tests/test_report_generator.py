"""Tests for the ReportGenerator."""

import json

import pytest

from scanner.reporting.models import Confidence, Finding, ScanResult, Severity
from scanner.reporting.report_generator import ReportGenerator


def _results():
    return [
        ScanResult(
            target="http://x/item?id=1",
            module="SQL Injection",
            findings=[
                Finding(type="SQL Injection", severity=Severity.HIGH, confidence=Confidence.HIGH),
                Finding(type="XSS", severity=Severity.MEDIUM, confidence=Confidence.HIGH),
            ],
        ),
        ScanResult(target="http://x", module="Nuclei", status="failed", error="boom"),
    ]


@pytest.fixture
def config():
    return {"general": {"name": "Netra", "version": "1.0.0"}}


def test_json_report(tmp_path, config):
    path = ReportGenerator(config, str(tmp_path), "json").generate_report(_results())
    data = json.loads(open(path, encoding="utf-8").read())
    assert data["summary"]["high"] == 1
    assert data["summary"]["medium"] == 1
    assert data["summary"]["total"] == 2
    assert data["summary"]["tasks_failed"] == 1
    # Findings are sorted most-severe first.
    assert data["findings"][0]["severity"] == "high"


def test_html_report(tmp_path, config):
    path = ReportGenerator(config, str(tmp_path), "html").generate_report(_results())
    html = open(path, encoding="utf-8").read()
    assert "Security Scan Report" in html
    assert "SQL Injection" in html


def test_unsupported_format_raises(tmp_path, config):
    with pytest.raises(ValueError):
        ReportGenerator(config, str(tmp_path), "pdf")


def test_empty_results(tmp_path, config):
    path = ReportGenerator(config, str(tmp_path), "html").generate_report([])
    html = open(path, encoding="utf-8").read()
    assert "No vulnerabilities were identified" in html
