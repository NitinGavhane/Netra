"""
SQL Injection Module - Detects SQL injection vulnerabilities
"""

import re
import requests
from typing import Dict, Any
from scanner.modules.base_module import BaseModule

class SQLInjectionModule(BaseModule):
    def __init__(self, config):
        super().__init__(config)
        self.test_payloads = [
            "'",
            "''",
            "`",
            "``",
            ",",
            "\"",
            "\"\"",
            "/",
            "//",
            "\\",
            "\\\\",
            ";",
            "' or '1'='1",
            "' or 1=1--",
            "' UNION SELECT NULL--",
            "AND 1=1",
            "AND 1=0",
            "OR 1=1",
            "OR 1=0",
        ]
    
    def scan(self, target: str) -> Dict[str, Any]:
        """Scan for SQL injection vulnerabilities"""
        findings = []
        
        # Test for SQLi in URL parameters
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
        """Test URL parameters for SQL injection"""
        findings = []
        parsed_url = requests.utils.urlparse(url)
        query_params = requests.utils.parse_qs(parsed_url.query)
        
        for param in query_params:
            for payload in self.test_payloads:
                test_url = self._inject_payload(url, param, payload)
                if self._is_vulnerable(test_url, payload):
                    finding = self.create_finding(
                        "SQL Injection",
                        {
                            "parameter": param,
                            "payload": payload,
                            "url": test_url
                        }
                    )
                    findings.append(finding)
        
        return findings
    
    def _inject_payload(self, url: str, param: str, payload: str) -> str:
        """Inject payload into URL parameter"""
        from urllib.parse import urlencode, parse_qs, urlparse
        
        parsed = urlparse(url)
        query_dict = parse_qs(parsed.query)
        
        # Replace the parameter value with our payload
        if param in query_dict:
            query_dict[param] = [payload]
        
        # Rebuild the URL
        new_query = urlencode(query_dict, doseq=True)
        return parsed._replace(query=new_query).geturl()
    
    def _is_vulnerable(self, url: str, payload: str) -> bool:
        """Check if the URL is vulnerable to SQL injection"""
        try:
            response = requests.get(
                url, 
                timeout=self.config['general']['request_timeout'],
                headers={'User-Agent': self.config['general']['user_agent']},
                verify=False  # For testing purposes only
            )
            
            # Check for common SQL error messages
            error_patterns = [
                r"you have an error in your sql syntax",
                r"warning: mysql",
                r"unclosed quotation mark",
                r"quoted string not properly terminated",
                r"sql command not properly ended",
                r"oracle error",
                r"microsoft odbc",
                r"postgresql error",
                r"syntax error"
            ]
            
            content = response.text.lower()
            for pattern in error_patterns:
                if re.search(pattern, content):
                    return True
                    
            # Check for differential responses
            # This is a simple approach - in a real scanner you'd need more sophisticated logic
            control_response = requests.get(
                url.split('?')[0],  # URL without parameters
                timeout=self.config['general']['request_timeout'],
                headers={'User-Agent': self.config['general']['user_agent']},
                verify=False
            )
            
            # If the response with payload is significantly different from control
            if abs(len(response.text) - len(control_response.text)) > 100:
                return True
                
        except requests.RequestException:
            pass
            
        return False