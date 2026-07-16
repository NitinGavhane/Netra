"""
Scheduler - Recurring scans via APScheduler.

Wraps a background scheduler so Netra can run the same scan on a cron-like or
fixed-interval schedule, e.g. for continuous security monitoring.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from scanner.core.engine import ScanEngine
from scanner.reporting.report_generator import ReportGenerator

logger = logging.getLogger(__name__)


class ScanScheduler:
    """Schedule recurring scans and write a report after each run."""

    def __init__(self, config: Dict[str, Any], output_dir: str, fmt: str = "html"):
        self.config = config
        self.output_dir = output_dir
        self.format = fmt
        self._scheduler = BackgroundScheduler()

    def _run_scan(self, targets: List[str], scan_type: str) -> None:
        logger.info("Scheduled scan starting for %d target(s).", len(targets))
        results = ScanEngine(self.config, scan_type=scan_type).scan(targets)
        path = ReportGenerator(self.config, self.output_dir, self.format).generate_report(results)
        logger.info("Scheduled scan finished. Report: %s", path)

    def add_interval_job(
        self, targets: List[str], scan_type: str = "full", *, minutes: int = 60,
        job_id: Optional[str] = None,
    ) -> str:
        job = self._scheduler.add_job(
            self._run_scan,
            trigger=IntervalTrigger(minutes=minutes),
            args=[targets, scan_type],
            id=job_id,
            replace_existing=bool(job_id),
        )
        logger.info("Registered interval scan every %d min (job %s).", minutes, job.id)
        return job.id

    def add_cron_job(
        self, targets: List[str], scan_type: str = "full", *, cron: str = "0 3 * * *",
        job_id: Optional[str] = None,
    ) -> str:
        """Schedule using a standard 5-field cron expression (default: 03:00 daily)."""
        job = self._scheduler.add_job(
            self._run_scan,
            trigger=CronTrigger.from_crontab(cron),
            args=[targets, scan_type],
            id=job_id,
            replace_existing=bool(job_id),
        )
        logger.info("Registered cron scan '%s' (job %s).", cron, job.id)
        return job.id

    def start(self) -> None:
        self._scheduler.start()
        logger.info("Scheduler started.")

    def shutdown(self, wait: bool = True) -> None:
        self._scheduler.shutdown(wait=wait)
        logger.info("Scheduler stopped.")
