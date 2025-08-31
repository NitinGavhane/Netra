"""
Report Generator - Creates vulnerability reports in various formats
"""

import json
import os
from datetime import datetime
from typing import List, Dict, Any
from jinja2 import Environment, FileSystemLoader

class ReportGenerator:
    def __init__(self, config: Dict[str, Any], output_dir: str, format: str = "html"):
        self.config = config
        self.output_dir = output_dir
        self.format = format
        os.makedirs(output_dir, exist_ok=True)
        
        # Setup Jinja2 environment
        template_dir = os.path.join(os.path.dirname(__file__), 'templates')
        self.env = Environment(loader=FileSystemLoader(template_dir))
    
    def generate_report(self, results: List[Dict[str, Any]]) -> str:
        """Generate a report from scan results"""
        if self.format == "html":
            return self._generate_html_report(results)
        elif self.format == "json":
            return self._generate_json_report(results)
        else:
            raise ValueError(f"Unsupported report format: {self.format}")
    
    def _generate_html_report(self, results: List[Dict[str, Any]]) -> str:
        """Generate HTML report"""
        template = self.env.get_template('report_template.html')
        
        # Process results for reporting
        report_data = {
            "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "scanner_name": self.config['general']['name'],
            "scanner_version": self.config['general']['version'],
            "vulnerabilities": self._process_vulnerabilities(results),
            "summary": self._generate_summary(results)
        }
        
        # Render template
        html_content = template.render(report_data)
        
        # Save report
        filename = f"netra_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        report_path = os.path.join(self.output_dir, filename)
        
        with open(report_path, 'w') as f:
            f.write(html_content)
        
        return report_path
    
    def _generate_json_report(self, results: List[Dict[str, Any]]) -> str:
        """Generate JSON report"""
        report_data = {
            "scan_date": datetime.now().isoformat(),
            "scanner_name": self.config['general']['name'],
            "scanner_version": self.config['general']['version'],
            "vulnerabilities": self._process_vulnerabilities(results),
            "summary": self._generate_summary(results)
        }
        
        filename = f"netra_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        report_path = os.path.join(self.output_dir, filename)
        
        with open(report_path, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        return report_path
    
    def _process_vulnerabilities(self, results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Process vulnerabilities for reporting"""
        vulnerabilities = []
        
        for result in results:
            if result and 'vulnerabilities' in result:
                for vuln in result['vulnerabilities']:
                    vuln['target'] = result['target']
                    vuln['module'] = result['module']
                    vulnerabilities.append(vuln)
        
        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        vulnerabilities.sort(key=lambda x: severity_order.get(x.get('severity', 'low'), 3))
        
        return vulnerabilities
    
    def _generate_summary(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate report summary"""
        vuln_count = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": 0
        }
        
        for result in results:
            if result and 'vulnerabilities' in result:
                for vuln in result['vulnerabilities']:
                    severity = vuln.get('severity', 'low')
                    vuln_count[severity] += 1
                    vuln_count['total'] += 1
        
        return vuln_count