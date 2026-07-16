"""
Target Manager - Parses and validates scan targets.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class TargetManager:
    """Resolves the CLI target argument into a list of valid URLs.

    Accepts either a single URL or a path to a file containing one URL per line
    (``#`` comments and blank lines are ignored).
    """

    def __init__(self, target_input: str):
        self.target_input = target_input
        self.targets = self._parse_input()

    def _parse_input(self) -> List[str]:
        path = Path(self.target_input)
        if path.is_file():
            return self._read_targets_from_file(path)
        if self._is_valid_url(self.target_input):
            return [self.target_input]
        logger.error("Invalid URL (expected scheme://host): %s", self.target_input)
        return []

    def _read_targets_from_file(self, path: Path) -> List[str]:
        targets: List[str] = []
        try:
            for raw in path.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if self._is_valid_url(line):
                    targets.append(line)
                else:
                    logger.warning("Skipping invalid URL in file: %s", line)
        except OSError as exc:
            logger.error("Error reading targets file %s: %s", path, exc)
        return targets

    @staticmethod
    def _is_valid_url(url: str) -> bool:
        try:
            result = urlparse(url)
            return result.scheme in ("http", "https") and bool(result.netloc)
        except ValueError:
            return False

    def get_targets(self) -> List[str]:
        return self.targets
