"""
HTTP Utilities - Shared requests session with retries and safe helpers.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)

# The detection modules deliberately talk to targets with self-signed or invalid
# certificates, so certificate verification is disabled per-request. Silence the
# resulting warning once, centrally, instead of spamming the console.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def create_session(config: Dict[str, Any]) -> requests.Session:
    """Create a ``requests.Session`` with retry logic and default headers."""
    session = requests.Session()

    # Keep retries light: a scanner issues thousands of requests, so aggressive
    # connect/read retries with backoff make full scans crawl. Retry only on
    # transient server-side status codes, not on connect/read errors.
    retry_strategy = Retry(
        total=1,
        connect=0,
        read=0,
        backoff_factor=0.3,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=frozenset(["GET", "POST", "HEAD", "OPTIONS"]),
    )
    adapter = HTTPAdapter(max_retries=retry_strategy, pool_maxsize=32)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    general = config.get("general", {})
    session.headers.update(
        {"User-Agent": general.get("user_agent", "NetraSecurityScanner/1.0")}
    )
    return session


def safe_request(
    session: requests.Session,
    url: str,
    method: str = "GET",
    timeout: int = 30,
    **kwargs: Any,
) -> Optional[requests.Response]:
    """Perform an HTTP request, returning ``None`` on any network error.

    Certificate verification is disabled by design (see module docstring).
    """
    kwargs.setdefault("verify", False)
    kwargs.setdefault("timeout", timeout)
    kwargs.setdefault("allow_redirects", True)
    try:
        return session.request(method, url, **kwargs)
    except requests.RequestException as exc:
        logger.debug("Request to %s failed: %s", url, exc)
        return None
