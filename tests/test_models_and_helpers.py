"""Tests for data models and helper utilities."""

from scanner.reporting.models import Confidence, Finding, ScanResult, Severity
from scanner.utils.helpers import (
    dedupe_findings,
    get_query_params,
    has_query_params,
    set_query_param,
    similarity,
)


def test_severity_from_string_and_rank():
    assert Severity.from_string("HIGH") is Severity.HIGH
    assert Severity.from_string("bogus") is Severity.INFO
    assert Severity.CRITICAL.rank < Severity.HIGH.rank < Severity.INFO.rank


def test_finding_to_dict_flattens_enums():
    f = Finding(type="XSS", severity=Severity.MEDIUM, confidence=Confidence.HIGH)
    d = f.to_dict()
    assert d["severity"] == "medium"
    assert d["confidence"] == "high"
    assert d["type"] == "XSS"


def test_scan_result_to_dict():
    r = ScanResult(target="http://x", module="SQLi", findings=[Finding(type="SQL Injection")])
    d = r.to_dict()
    assert d["target"] == "http://x"
    assert len(d["findings"]) == 1


def test_query_param_helpers():
    url = "http://example.com/p?a=1&b=2"
    assert has_query_params(url)
    assert set(get_query_params(url)) == {"a", "b"}
    assert set_query_param(url, "a", "X").count("a=X") == 1
    assert not has_query_params("http://example.com/p")


def test_similarity_bounds():
    assert similarity("abc", "abc") == 1.0
    assert 0.0 <= similarity("abcdef", "zzzzzz") < 0.5


def test_dedupe_findings():
    a = Finding(type="SSRF", target="t", parameter=None, payload="http://127.0.0.1/")
    b = Finding(type="SSRF", target="t", parameter=None, payload="http://127.0.0.1/")
    c = Finding(type="SSRF", target="t", parameter="url", payload="http://127.0.0.1/")
    assert len(dedupe_findings([a, b, c])) == 2
