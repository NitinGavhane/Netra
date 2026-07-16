"""
Parser - Lightweight HTML parsing for form discovery.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List
from urllib.parse import urljoin

from bs4 import BeautifulSoup


@dataclass
class HTMLForm:
    """A discovered HTML form and its input fields."""

    action: str
    method: str = "get"
    inputs: Dict[str, str] = field(default_factory=dict)

    @property
    def is_post(self) -> bool:
        return self.method.lower() == "post"


def parse_forms(html: str, base_url: str) -> List[HTMLForm]:
    """Extract forms and their inputs from an HTML document.

    ``action`` is resolved to an absolute URL against ``base_url``. Input
    fields keep their default ``value`` so callers can preserve them while
    fuzzing a single field.
    """
    soup = BeautifulSoup(html, "html.parser")
    forms: List[HTMLForm] = []

    for form_tag in soup.find_all("form"):
        action = form_tag.get("action") or base_url
        method = (form_tag.get("method") or "get").strip().lower()
        inputs: Dict[str, str] = {}

        for field_tag in form_tag.find_all(["input", "textarea", "select"]):
            name = field_tag.get("name")
            if not name:
                continue
            inputs[name] = field_tag.get("value", "")

        forms.append(
            HTMLForm(
                action=urljoin(base_url, action),
                method=method,
                inputs=inputs,
            )
        )

    return forms
