#!/usr/bin/env python3
"""
Netra - Web Vulnerability Scanner
Main CLI entry point
"""

import argparse
import sys
import yaml
import logging
from pathlib import Path

from scanner.core.engine import ScanEngine
from scanner.utils.logger import setup_logging
from scanner.core.target_manager import TargetManager

def load_config():
    """Load configuration from YAML file"""
    config_path = Path(__file__).parent.parent / "config" / "config.yaml"
    try:
        with open(config_path, 'r') as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        print(f"Configuration file not found: {config_path}")
        sys.exit(1)
    except yaml.YAMLError as e:
        print(f"Error parsing configuration file: {e}")
        sys.exit(1)

def parse_args():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(description="Netra - Web Vulnerability Scanner")
    parser.add_argument("target", help="URL or file containing URLs to scan")
    parser.add_argument("-t", "--type", choices=["full", "sql", "xss", "ssrf", "nuclei"], 
                        default="full", help="Type of scan to perform")
    parser.add_argument("-o", "--output", default="./outputs/reports", 
                        help="Output directory for reports")
    parser.add_argument("-f", "--format", choices=["html", "json", "pdf"], 
                        default="html", help="Report format")
    parser.add_argument("-v", "--verbose", action="store_true", 
                        help="Enable verbose output")
    parser.add_argument("--threads", type=int, default=10, 
                        help="Number of concurrent threads")
    
    return parser.parse_args()

def main():
    """Main function"""
    args = parse_args()
    config = load_config()
    
    # Setup logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    setup_logging(log_level)
    
    # Initialize target manager
    target_manager = TargetManager(args.target)
    targets = target_manager.get_targets()
    
    if not targets:
        print("No valid targets found")
        return
    
    # Initialize and run scan engine
    engine = ScanEngine(config, args)
    results = engine.scan(targets)
    
    # Generate report
    from scanner.reporting.report_generator import ReportGenerator
    reporter = ReportGenerator(config, args.output, args.format)
    report_path = reporter.generate_report(results)
    
    print(f"Scan completed. Report saved to: {report_path}")

if __name__ == "__main__":
    main()