"""
XSS Module - Detects Cross-Site Scripting vulnerabilities
"""

import re
import requests
from typing import Dict, Any
from scanner.modules.base_module import BaseModule
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

class XSSModule(BaseModule):
    def __init__(self, config):
        super().__init__(config)
        self.test_payloads = [
            "<script>alert('XSS')</script>",
            "\"><script>alert('XSS')</script>",
            "javascript:alert('XSS')",
            "onerror=alert('XSS')",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "alert(String.fromCharCode(88,83,83))",
            "confirm('XSS')",
            "prompt('XSS')",
            "eval(String.fromCharCode(97,108,101,114,116,40,39,88,83,83,39,41))"
        ]
    
    def scan(self, target: str) -> Dict[str, Any]:
        """Scan for XSS vulnerabilities"""
        findings = []
        
        # Test for XSS in URL parameters
        if "?" in target:
            findings.extend(self._test_url_parameters(target))
        
        # TODO: Test forms if we have a way to discover them
        # findings.extend(self._test_forms(target))
        
        return {
            "vulnerabilities": findings,
            "scan_status": "completed",
            "total_tests": len(self.test_payloads)
        }
    
    def _test_url_parameters(self, url: str) -> list:
        """Test URL parameters for XSS"""
        findings = []
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)
        
        for param in query_params:
            for payload in self.test_payloads:
                test_url = self._inject_payload(url, param, payload)
                if self._is_vulnerable(test_url, payload):
                    finding = self.create_finding(
                        "Cross-Site Scripting (XSS)",
                        {
                            "parameter": param,
                            "payload": payload,
                            "url": test_url,
                            "vulnerability_type": "Reflected XSS"
                        }
                    )
                    findings.append(finding)
        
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
        """Check if the URL is vulnerable to XSS"""
        try:
            response = requests.get(
                url, 
                timeout=self.config['general']['request_timeout'],
                headers={'User-Agent': self.config['general']['user_agent']},
                verify=False
            )
            
            # Check if the payload is reflected in the response
            content = response.text
            
            # Check for unencoded reflection
            if payload in content:
                return True
                
            # Check for encoded reflection (common in some applications)
            encoded_payload = requests.utils.quote(payload)
            if encoded_payload in content:
                return True
                
            # Check for common XSS filter bypass patterns
            xss_patterns = [
                r"<script[^>]*>",
                r"javascript:",
                r"onerror=",
                r"onload=",
                r"onmouseover=",
                r"alert\(",
                r"confirm\(",
                r"prompt\("
            ]
            
            for pattern in xss_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return True
                    
        except requests.RequestException:
            pass
            
        return False