"""
Report Generator - Renders scan results to HTML or JSON.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List

from jinja2 import Environment, FileSystemLoader, select_autoescape

from scanner.reporting.models import ScanResult, Severity

logger = logging.getLogger(__name__)

SUPPORTED_FORMATS = ("html", "json")


class ReportGenerator:
    """Turns a list of :class:`ScanResult` into a report file."""

    def __init__(self, config: Dict[str, Any], output_dir: str, fmt: str = "html"):
        fmt = fmt.lower()
        if fmt not in SUPPORTED_FORMATS:
            raise ValueError(
                f"Unsupported report format: {fmt!r}. "
                f"Choose from {', '.join(SUPPORTED_FORMATS)}."
            )
        self.config = config
        self.output_dir = output_dir
        self.format = fmt
        os.makedirs(output_dir, exist_ok=True)

        template_dir = os.path.join(os.path.dirname(__file__), "templates")
        self.env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=select_autoescape(["html"]),
        )

    def generate_report(self, results: List[ScanResult]) -> str:
        data = self._build_report_data(results)
        if self.format == "json":
            return self._write_json(data)
        return self._write_html(data)

    def _build_report_data(self, results: List[ScanResult]) -> Dict[str, Any]:
        findings = [f for r in results for f in r.findings]
        findings.sort(key=lambda f: (f.severity.rank, f.type))
        general = self.config.get("general", {})
        return {
            "scan_date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "scanner_name": general.get("name", "Netra Scanner"),
            "scanner_version": general.get("version", "1.0.0"),
            "targets": sorted({r.target for r in results}),
            "summary": self._summarize(findings, results),
            "findings": [f.to_dict() for f in findings],
        }

    @staticmethod
    def _summarize(findings, results: List[ScanResult]) -> Dict[str, Any]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in findings:
            counts[finding.severity.value] += 1
        return {
            **counts,
            "total": len(findings),
            "tasks_run": len(results),
            "tasks_failed": sum(1 for r in results if r.status == "failed"),
        }

    def _write_html(self, data: Dict[str, Any]) -> str:
        template = self.env.get_template("report_template.html")
        html = template.render(**data)
        path = self._output_path("html")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        logger.info("HTML report written to %s", path)
        return path

    def _write_json(self, data: Dict[str, Any]) -> str:
        path = self._output_path("json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        logger.info("JSON report written to %s", path)
        return path

    def _output_path(self, ext: str) -> str:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return os.path.join(self.output_dir, f"netra_report_{stamp}.{ext}")
