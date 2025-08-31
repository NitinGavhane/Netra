"""
SSRF Module - Detects Server-Side Request Forgery vulnerabilities
"""

import requests
import re
from typing import Dict, Any
from scanner.modules.base_module import BaseModule
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

class SSRFModule(BaseModule):
    def __init__(self, config):
        super().__init__(config)
        # Test payloads for SSRF
        self.test_payloads = [
            "http://localhost/",
            "http://127.0.0.1/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "file:///etc/passwd",
            "gopher://127.0.0.1:22/",
            "dict://127.0.0.1:22/",
            "http://169.254.169.254/",  # AWS metadata endpoint
            "http://metadata.google.internal/",  # GCP metadata endpoint
            "http://169.254.169.254/latest/meta-data/",  # AWS metadata
            "http://localhost:22/",
            "http://127.0.0.1:22/",
            "http://2130706433/",  # 127.0.0.1 in decimal
            "http://0x7f000001/",  # 127.0.0.1 in hex
            "http://0177.0.0.1/",  # 127.0.0.1 in octal
        ]
        
        # Patterns to detect internal IP addresses or sensitive data in responses
        self.internal_patterns = [
            r"root:.*:0:0:",
            r"172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}",
            r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}",
            r"192\.168\.\d{1,3}\.\d{1,3}",
            r"EC2MetadataService",  # AWS metadata service indicator
            r"instance-data",  # AWS metadata
            r"metadata\.google",  # GCP metadata
            r"Microsoft Azure",  # Azure indicator
        ]
    
    def scan(self, target: str) -> Dict[str, Any]:
        """Scan for SSRF vulnerabilities"""
        findings = []
        
        # Test for SSRF in URL parameters
        if "?" in target:
            findings.extend(self._test_url_parameters(target))
        
        # Test for SSRF in headers
        findings.extend(self._test_headers(target))
        
        return {
            "vulnerabilities": findings,
            "scan_status": "completed",
            "total_tests": len(self.test_payloads)
        }
    
    def _test_url_parameters(self, url: str) -> list:
        """Test URL parameters for SSRF"""
        findings = []
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)
        
        for param in query_params:
            for payload in self.test_payloads:
                test_url = self._inject_payload(url, param, payload)
                if self._is_vulnerable(test_url, payload):
                    finding = self.create_finding(
                        "Server-Side Request Forgery (SSRF)",
                        {
                            "parameter": param,
                            "payload": payload,
                            "url": test_url,
                            "vulnerability_type": "URL Parameter SSRF"
                        }
                    )
                    findings.append(finding)
        
        return findings
    
    def _test_headers(self, url: str) -> list:
        """Test HTTP headers for SSRF"""
        findings = []
        
        # Headers that might be vulnerable to SSRF
        test_headers = [
            "X-Forwarded-For",
            "X-Real-IP",
            "X-Forwarded-Host",
            "X-Host",
            "X-Original-URL",
            "Referer",
            "Origin"
        ]
        
        for header in test_headers:
            for payload in self.test_payloads:
                try:
                    headers = {header: payload}
                    response = requests.get(
                        url,
                        headers=headers,
                        timeout=self.config['general']['request_timeout'],
                        verify=False
                    )
                    
                    if self._check_response_for_ssrf(response, payload):
                        finding = self.create_finding(
                            "Server-Side Request Forgery (SSRF)",
                            {
                                "header": header,
                                "payload": payload,
                                "url": url,
                                "vulnerability_type": "Header-Based SSRF"
                            }
                        )
                        findings.append(finding)
                except requests.RequestException:
                    continue
        
        return findings
    
    def _inject_payload(self, url: str, param: str, payload: str) -> str:
        """Inject payload into URL parameter"""
        parsed = urlparse(url)
        query_dict = parse_qs(parsed.query)
        
        # Replace the parameter value with our payload
        if param in query_dict:
            query_dict[param] = [payload]
        
        # Rebuild the URL
        new_query = urlencode(query_dict, doseq=True)
        return urlunparse((
            parsed.scheme, 
            parsed.netloc, 
            parsed.path, 
            parsed.params, 
            new_query, 
            parsed.fragment
        ))
    
    def _is_vulnerable(self, url: str, payload: str) -> bool:
        """Check if the URL is vulnerable to SSRF"""
        try:
            response = requests.get(
                url, 
                timeout=self.config['general']['request_timeout'],
                headers={'User-Agent': self.config['general']['user_agent']},
                verify=False
            )
            
            return self._check_response_for_ssrf(response, payload)
                    
        except requests.RequestException as e:
            # Sometimes SSRF vulnerabilities cause errors that reveal internal information
            error_msg = str(e).lower()
            for pattern in self.internal_patterns:
                if re.search(pattern, error_msg, re.IGNORECASE):
                    return True
                    
        return False
    
    def _check_response_for_ssrf(self, response, payload) -> bool:
        """Check response for signs of SSRF vulnerability"""
        content = response.text
        
        # Check if the response contains internal IP addresses or sensitive data
        for pattern in self.internal_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True
        
        # Check if the response indicates a local file was read
        if "root:" in content and ":0:0:" in content:
            return True
        
        # Check for specific cloud metadata service responses
        if any(indicator in content for indicator in ["instance-id", "ami-id", "availability-zone"]):
            return True
        
        # Check if the response time is significantly different (might indicate internal network access)
        # This would need a baseline response time for comparison
        
        return False