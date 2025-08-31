"""
OWASP ZAP API Interface - Wrapper for ZAP API integration
"""

import requests
import time
from typing import Dict, Any

class ZAPAPI:
    def __init__(self, config):
        self.api_key = config['modules']['zap']['api_key']
        self.proxy = config['modules']['zap']['proxy']
        self.api_url = f"http://{config['modules']['zap']['proxy'].split('://')[1]}/JSON"
        self.session = requests.Session()
        self.session.proxies = {'http': self.proxy, 'https': self.proxy}
    
    def spider(self, url: str) -> str:
        """Start a spider scan on the target URL"""
        try:
            response = self.session.get(f"{self.api_url}/spider/action/scan/", params={
                'apikey': self.api_key,
                'url': url,
                'maxChildren': 50,
                'recurse': True
            })
            
            if response.status_code == 200:
                return response.json().get('scan', '')
        except requests.RequestException as e:
            raise Exception(f"Failed to start ZAP spider: {e}")
        
        return ''
    
    def active_scan(self, url: str) -> str:
        """Start an active scan on the target URL"""
        try:
            response = self.session.get(f"{self.api_url}/ascan/action/scan/", params={
                'apikey': self.api_key,
                'url': url,
                'recurse': True,
                'inScopeOnly': True
            })
            
            if response.status_code == 200:
                return response.json().get('scan', '')
        except requests.RequestException as e:
            raise Exception(f"Failed to start ZAP active scan: {e}")
        
        return ''
    
    def get_spider_status(self, scan_id: str) -> Dict[str, Any]:
        """Get the status of the spider scan"""
        try:
            response = self.session.get(f"{self.api_url}/spider/view/status/", params={
                'apikey': self.api_key,
                'scanId': scan_id
            })
            
            if response.status_code == 200:
                return response.json()
        except requests.RequestException:
            pass
        
        return {}
    
    def get_ascan_status(self, scan_id: str) -> Dict[str, Any]:
        """Get the status of the active scan"""
        try:
            response = self.session.get(f"{self.api_url}/ascan/view/status/", params={
                'apikey': self.api_key,
                'scanId': scan_id
            })
            
            if response.status_code == 200:
                return response.json()
        except requests.RequestException:
            pass
        
        return {}
    
    def get_alerts(self, baseurl: str = None) -> Dict[str, Any]:
        """Get alerts from ZAP"""
        params = {'apikey': self.api_key}
        if baseurl:
            params['baseurl'] = baseurl
            
        try:
            response = self.session.get(f"{self.api_url}/core/view/alerts/", params=params)
            
            if response.status_code == 200:
                return response.json()
        except requests.RequestException:
            pass
        
        return {}
    
    def wait_for_completion(self, scan_type: str, scan_id: str, check_interval: int = 5) -> bool:
        """Wait for the scan to complete"""
        while True:
            if scan_type == 'spider':
                status = self.get_spider_status(scan_id)
                progress = status.get('status', 0)
            else:  # active scan
                status = self.get_ascan_status(scan_id)
                progress = status.get('status', 0)
            
            try:
                progress = int(progress)
            except (ValueError, TypeError):
                progress = 0
                
            if progress >= 100:
                return True
            elif progress == -1:  # Error
                return False
            else:
                time.sleep(check_interval)