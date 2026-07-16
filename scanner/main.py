#!/usr/bin/env python3
"""
Netra - Web Vulnerability Scanner
Command-line entry point.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

import yaml

from scanner.core.engine import ScanEngine
from scanner.core.target_manager import TargetManager
from scanner.modules import available_modules
from scanner.reporting.report_generator import ReportGenerator
from scanner.utils.logger import setup_logging

BANNER = r"""
   _   _      _
  | \ | | ___| |_ _ __ __ _   Netra - Web Vulnerability Scanner
  |  \| |/ _ \ __| '__/ _` |  OWASP Top 10 focused
  | |\  |  __/ |_| | | (_| |
  |_| \_|\___|\__|_|  \__,_|  Use only against systems you are authorized to test.
"""

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config" / "config.yaml"


def load_config(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except FileNotFoundError:
        print(f"[!] Configuration file not found: {path}", file=sys.stderr)
        sys.exit(2)
    except yaml.YAMLError as exc:
        print(f"[!] Error parsing configuration file: {exc}", file=sys.stderr)
        sys.exit(2)


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="netra",
        description="Netra - a web application vulnerability scanner (OWASP Top 10).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("target", help="Target URL, or a file containing one URL per line.")
    parser.add_argument(
        "-t", "--type", choices=["full", *available_modules()], default="full",
        help="Scan type to run.",
    )
    parser.add_argument("-o", "--output", default="./outputs/reports",
                        help="Directory to write the report to.")
    parser.add_argument("-f", "--format", choices=["html", "json"], default="html",
                        help="Report format.")
    parser.add_argument("-c", "--config", type=Path, default=DEFAULT_CONFIG,
                        help="Path to the YAML config file.")
    parser.add_argument("--threads", type=int, default=None,
                        help="Number of concurrent workers (overrides config).")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging.")
    parser.add_argument("--no-banner", action="store_true", help="Suppress the banner.")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if not args.no_banner:
        print(BANNER)

    setup_logging(logging.DEBUG if args.verbose else logging.INFO)
    config = load_config(args.config)

    targets = TargetManager(args.target).get_targets()
    if not targets:
        print("[!] No valid targets found.", file=sys.stderr)
        return 1

    engine = ScanEngine(config, scan_type=args.type, threads=args.threads)
    results = engine.scan(targets)

    reporter = ReportGenerator(config, args.output, args.format)
    report_path = reporter.generate_report(results)

    total = sum(len(r.findings) for r in results)
    print(f"\n[+] Scan complete: {total} finding(s). Report saved to: {report_path}")
    # Exit code 3 signals "findings present" for CI pipelines; 0 means clean.
    return 3 if total else 0


if __name__ == "__main__":
    sys.exit(main())
