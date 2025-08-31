"""
Nuclei Integration Module - Integrates with Nuclei for comprehensive vulnerability scanning
"""

import subprocess
import json
import tempfile
import os
from typing import Dict, Any
from scanner.modules.base_module import BaseModule

class NucleiIntegrationModule(BaseModule):
    def __init__(self, config):
        super().__init__(config)
        self.nuclei_path = self._find_nuclei()
        self.templates_path = config['modules']['nuclei']['templates_path']
    
    def scan(self, target: str) -> Dict[str, Any]:
        """Scan using Nuclei"""
        findings = []
        
        if not self.nuclei_path:
            self.logger.error("Nuclei not found. Please install it from https://github.com/projectdiscovery/nuclei")
            return {
                "vulnerabilities": findings,
                "scan_status": "failed",
                "error": "Nuclei not installed"
            }
        
        try:
            # Create a temporary file for Nuclei output
            with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
                output_file = temp_file.name
            
            # Build Nuclei command
            cmd = [
                self.nuclei_path,
                '-u', target,
                '-t', self.templates_path,
                '-json',
                '-o', output_file,
                '-timeout', str(self.config['modules']['nuclei']['timeout']),
                '-rate-limit', str(self.config['modules']['nuclei']['rate_limit']),
                '-silent'
            ]
            
            # Add severity filters if configured
            if 'severity' in self.config['modules']['nuclei']:
                cmd.extend(['-severity', self.config['modules']['nuclei']['severity']])
            
            self.logger.info(f"Running Nuclei command: {' '.join(cmd)}")
            
            # Execute Nuclei
            process = subprocess.Popen(
                cmd, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE,
                universal_newlines=True
            )
            
            stdout, stderr = process.communicate()
            
            if process.returncode != 0 and process.returncode != 1:  # Nuclei returns 1 when findings are found
                self.logger.error(f"Nuclei execution failed: {stderr}")
                return {
                    "vulnerabilities": findings,
                    "scan_status": "failed",
                    "error": stderr
                }
            
            # Parse Nuclei results
            findings = self._parse_nuclei_results(output_file)
            
            # Clean up
            os.unlink(output_file)
            
            return {
                "vulnerabilities": findings,
                "scan_status": "completed",
                "nuclei_output": stdout
            }
            
        except Exception as e:
            self.logger.error(f"Error running Nuclei: {e}")
            return {
                "vulnerabilities": findings,
                "scan_status": "failed",
                "error": str(e)
            }
    
    def _find_nuclei(self) -> str:
        """Find Nuclei executable path"""
        # Check common locations
        possible_paths = [
            "nuclei",  # In PATH
            "/usr/local/bin/nuclei",
            "/usr/bin/nuclei",
            "/opt/homebrew/bin/nuclei",  # Homebrew on Apple Silicon
            os.path.expanduser("~/go/bin/nuclei")  # Go install path
        ]
        
        for path in possible_paths:
            try:
                subprocess.run([path, '-version'], 
                              stdout=subprocess.PIPE, 
                              stderr=subprocess.PIPE, 
                              check=True)
                return path
            except (subprocess.SubprocessError, FileNotFoundError):
                continue
        
        return None
    
    def _parse_nuclei_results(self, output_file: str) -> list:
        """Parse Nuclei JSON output into findings"""
        findings = []
        
        try:
            with open(output_file, 'r') as f:
                for line in f:
                    if line.strip():
                        try:
                            nuclei_finding = json.loads(line.strip())
                            
                            # Convert Nuclei finding to our format
                            finding = self.create_finding(
                                nuclei_finding.get('info', {}).get('name', 'Unknown Vulnerability'),
                                {
                                    "template": nuclei_finding.get('template', 'Unknown'),
                                    "matcher": nuclei_finding.get('matcher-name', 'Unknown'),
                                    "severity": nuclei_finding.get('info', {}).get('severity', 'unknown').lower(),
                                    "description": nuclei_finding.get('info', {}).get('description', ''),
                                    "reference": nuclei_finding.get('info', {}).get('reference', []),
                                    "request": nuclei_finding.get('request', ''),
                                    "response": nuclei_finding.get('response', ''),
                                    "curl_command": nuclei_finding.get('curl-command', '')
                                }
                            )
                            
                            # Override severity from Nuclei
                            finding['severity'] = nuclei_finding.get('info', {}).get('severity', 'unknown').lower()
                            
                            findings.append(finding)
                        except json.JSONDecodeError:
                            self.logger.warning(f"Failed to parse Nuclei output line: {line}")
        except FileNotFoundError:
            self.logger.warning(f"Nuclei output file not found: {output_file}")
        
        return findings