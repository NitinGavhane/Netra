"""
Scan Engine - Orchestrates modules across targets with a thread pool.
"""

from __future__ import annotations

import concurrent.futures
import logging
import time
from typing import Any, Dict, List

from scanner.modules import get_module_by_type
from scanner.reporting.models import ScanResult
from scanner.utils.helpers import dedupe_findings

logger = logging.getLogger(__name__)


class ScanEngine:
    """Runs the selected modules against every target concurrently."""

    def __init__(self, config: Dict[str, Any], scan_type: str = "full", threads: int = None):
        self.config = config
        self.scan_type = scan_type
        general = config.get("general", {})
        self.max_workers = threads or general.get("max_threads", 10)

    def _module_types(self) -> List[str]:
        if self.scan_type == "full":
            return list(self.config.get("scanning", {}).get(
                "scan_types", ["sql", "xss", "ssrf", "nuclei"]
            ))
        return [self.scan_type]

    def _build_modules(self):
        modules = []
        for module_type in self._module_types():
            try:
                modules.append(get_module_by_type(module_type)(self.config))
            except Exception as exc:  # noqa: BLE001
                logger.error("Failed to initialize '%s' module: %s", module_type, exc)
        return modules

    def scan(self, targets: List[str]) -> List[ScanResult]:
        modules = self._build_modules()
        if not modules:
            logger.error("No modules could be initialized; nothing to scan.")
            return []

        logger.info(
            "Scanning %d target(s) with %d module(s): %s",
            len(targets), len(modules), ", ".join(m.name for m in modules),
        )

        results: List[ScanResult] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_map = {
                executor.submit(self._scan_one, target, module): (target, module)
                for target in targets
                for module in modules
            }
            for future in concurrent.futures.as_completed(future_map):
                results.append(future.result())

        total_findings = sum(len(r.findings) for r in results)
        logger.info("Scan complete: %d finding(s) across %d task(s).",
                    total_findings, len(results))
        return results

    def _scan_one(self, target: str, module) -> ScanResult:
        started = time.perf_counter()
        logger.info("Scanning %s with %s", target, module.name)
        try:
            findings = dedupe_findings(module.scan(target))
            for finding in findings:
                finding.target = target
                finding.module = module.name
            return ScanResult(
                target=target,
                module=module.name,
                findings=findings,
                duration_seconds=time.perf_counter() - started,
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("Error scanning %s with %s: %s", target, module.name, exc)
            return ScanResult(
                target=target,
                module=module.name,
                status="failed",
                error=str(exc),
                duration_seconds=time.perf_counter() - started,
            )
