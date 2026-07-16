"""
Helpers - Small pure functions shared across modules.
"""

from __future__ import annotations

from difflib import SequenceMatcher
from typing import Dict, Iterable, List
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from scanner.reporting.models import Finding


def get_query_params(url: str) -> Dict[str, List[str]]:
    """Return the parsed query parameters of ``url``."""
    return parse_qs(urlparse(url).query, keep_blank_values=True)


def has_query_params(url: str) -> bool:
    """True if ``url`` carries at least one query parameter."""
    return bool(get_query_params(url))


def set_query_param(url: str, param: str, value: str) -> str:
    """Return ``url`` with ``param`` replaced by ``value`` (single value)."""
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    new_query = urlencode(query, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def similarity(a: str, b: str) -> float:
    """Return a 0..1 similarity ratio between two response bodies.

    Long bodies are truncated so the comparison stays fast.
    """
    limit = 20_000
    return SequenceMatcher(None, a[:limit], b[:limit]).ratio()


def dedupe_findings(findings: Iterable[Finding]) -> List[Finding]:
    """Drop duplicate findings that share type, target, parameter and payload."""
    seen = set()
    unique: List[Finding] = []
    for finding in findings:
        key = (finding.type, finding.target, finding.parameter, finding.payload)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique
