"""
Nuclei Integration Module.

Shells out to ProjectDiscovery's Nuclei (if installed) and normalizes its
JSONL output into Netra :class:`Finding` objects. If Nuclei is not present the
module degrades gracefully by returning no findings and logging a hint.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from typing import List, Optional

from scanner.modules.base_module import BaseModule
from scanner.reporting.models import Confidence, Finding, Severity


class NucleiIntegrationModule(BaseModule):
    name = "Nuclei"

    def __init__(self, config):
        super().__init__(config)
        nuclei_cfg = config.get("modules", {}).get("nuclei", {})
        self.templates_path = nuclei_cfg.get("templates_path")
        self.rate_limit = nuclei_cfg.get("rate_limit", 150)
        self.nuclei_timeout = nuclei_cfg.get("timeout", 5)
        self.severity_filter = nuclei_cfg.get("severity")
        self.nuclei_path = self._find_nuclei()

    def scan(self, target: str) -> List[Finding]:
        if not self.nuclei_path:
            self.logger.warning(
                "Nuclei not found on PATH; skipping. Install from "
                "https://github.com/projectdiscovery/nuclei"
            )
            return []

        output_file = None
        try:
            fd, output_file = tempfile.mkstemp(suffix=".jsonl")
            os.close(fd)

            cmd = [
                self.nuclei_path,
                "-u", target,
                "-jsonl",
                "-o", output_file,
                "-timeout", str(self.nuclei_timeout),
                "-rate-limit", str(self.rate_limit),
                "-silent",
                "-disable-update-check",
            ]
            if self.templates_path and os.path.exists(self.templates_path):
                cmd += ["-t", self.templates_path]
            if self.severity_filter:
                cmd += ["-severity", str(self.severity_filter)]

            self.logger.info("Running Nuclei: %s", " ".join(cmd))
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.nuclei_timeout * 60 + 60
            )
            # Nuclei exits 0 whether or not it finds anything; treat other codes
            # as soft failures but still try to parse whatever was written.
            if proc.returncode not in (0, 1):
                self.logger.error("Nuclei exited %s: %s", proc.returncode, proc.stderr.strip())

            return self._parse_results(output_file)
        except subprocess.TimeoutExpired:
            self.logger.error("Nuclei timed out scanning %s", target)
            return []
        except Exception as exc:  # noqa: BLE001 - external tool, log and continue
            self.logger.error("Error running Nuclei: %s", exc)
            return []
        finally:
            if output_file and os.path.exists(output_file):
                os.unlink(output_file)

    @staticmethod
    def _find_nuclei() -> Optional[str]:
        found = shutil.which("nuclei")
        if found:
            return found
        for candidate in (
            "/usr/local/bin/nuclei",
            "/usr/bin/nuclei",
            "/opt/homebrew/bin/nuclei",
            os.path.expanduser("~/go/bin/nuclei"),
        ):
            if os.path.exists(candidate):
                return candidate
        return None

    def _parse_results(self, output_file: str) -> List[Finding]:
        findings: List[Finding] = []
        try:
            with open(output_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw = json.loads(line)
                    except json.JSONDecodeError:
                        self.logger.debug("Skipping unparsable Nuclei line: %s", line[:120])
                        continue
                    findings.append(self._to_finding(raw))
        except FileNotFoundError:
            self.logger.debug("Nuclei produced no output file.")
        return findings

    def _to_finding(self, raw: dict) -> Finding:
        info = raw.get("info", {})
        severity = Severity.from_string(info.get("severity", "info"))
        references = info.get("reference") or []
        if isinstance(references, str):
            references = [references]

        return self.create_finding(
            info.get("name", "Nuclei detection"),
            severity=severity,
            confidence=Confidence.HIGH,
            url=raw.get("matched-at") or raw.get("host", ""),
            evidence=raw.get("matcher-name", ""),
            description=info.get("description", ""),
            remediation=info.get("remediation", ""),
            references=references,
            proof_of_concept=raw.get("curl-command", ""),
            extra={
                "template_id": raw.get("template-id", ""),
                "tags": info.get("tags", []),
            },
        )
