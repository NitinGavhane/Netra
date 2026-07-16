"""
Nuclei API Interface - Thin programmatic wrapper around the Nuclei CLI.

This mirrors the ``SQLMapAPI`` / ``ZAPAPI`` interfaces so external tools can be
driven consistently. The higher-level detection logic lives in
``scanner.modules.nuclei_integration``; this class exposes lower-level helpers
(availability check, version, template update).
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class NucleiAPI:
    """Locate and invoke the Nuclei binary."""

    def __init__(self, config: Dict[str, Any]):
        nuclei_cfg = config.get("modules", {}).get("nuclei", {})
        self.templates_path = nuclei_cfg.get("templates_path")
        self.binary = shutil.which("nuclei")

    @property
    def is_available(self) -> bool:
        return self.binary is not None

    def version(self) -> Optional[str]:
        if not self.is_available:
            return None
        try:
            proc = subprocess.run(
                [self.binary, "-version"], capture_output=True, text=True, timeout=15
            )
            return (proc.stdout + proc.stderr).strip() or None
        except (subprocess.SubprocessError, OSError) as exc:
            logger.debug("Failed to read Nuclei version: %s", exc)
            return None

    def update_templates(self) -> bool:
        """Update the local Nuclei template store. Returns True on success."""
        if not self.is_available:
            logger.warning("Nuclei not installed; cannot update templates.")
            return False
        try:
            proc = subprocess.run(
                [self.binary, "-update-templates"],
                capture_output=True, text=True, timeout=600,
            )
            if proc.returncode == 0:
                logger.info("Nuclei templates updated.")
                return True
            logger.error("Template update failed: %s", proc.stderr.strip())
            return False
        except (subprocess.SubprocessError, OSError) as exc:
            logger.error("Template update error: %s", exc)
            return False
