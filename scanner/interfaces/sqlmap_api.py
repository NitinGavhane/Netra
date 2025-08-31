"""
SQLMap API Interface - Wrapper for SQLMap API integration
"""

import requests
import time
from typing import Dict, Any

class SQLMapAPI:
    def __init__(self, config):
        self.api_url = config['modules']['sqlmap']['api_url']
        self.session = requests.Session()
        self.task_id = None
    
    def create_task(self) -> str:
        """Create a new SQLMap task"""
        try:
            response = self.session.get(f"{self.api_url}/task/new")
            if response.status_code == 200:
                data = response.json()
                self.task_id = data.get('taskid')
                return self.task_id
        except requests.RequestException as e:
            raise Exception(f"Failed to create SQLMap task: {e}")
        
        return None
    
    def start_scan(self, url: str, options: Dict[str, Any] = None) -> bool:
        """Start a SQLMap scan"""
        if not self.task_id:
            self.create_task()
        
        if not self.task_id:
            return False
        
        # Default options
        if options is None:
            options = {
                "url": url,
                "batch": True,
                "risk": 3,
                "level": 5
            }
        
        try:
            response = self.session.post(
                f"{self.api_url}/scan/{self.task_id}/start",
                json=options,
                headers={'Content-Type': 'application/json'}
            )
            
            if response.status_code == 200:
                return response.json().get('success', False)
        except requests.RequestException as e:
            raise Exception(f"Failed to start SQLMap scan: {e}")
        
        return False
    
    def get_scan_status(self) -> Dict[str, Any]:
        """Get the status of the current scan"""
        if not self.task_id:
            return {"status": "no_task"}
        
        try:
            response = self.session.get(f"{self.api_url}/scan/{self.task_id}/status")
            if response.status_code == 200:
                return response.json()
        except requests.RequestException:
            pass
        
        return {"status": "error"}
    
    def get_scan_results(self) -> Dict[str, Any]:
        """Get the results of the scan"""
        if not self.task_id:
            return {}
        
        try:
            response = self.session.get(f"{self.api_url}/scan/{self.task_id}/data")
            if response.status_code == 200:
                return response.json()
        except requests.RequestException:
            pass
        
        return {}
    
    def wait_for_completion(self, check_interval: int = 5) -> Dict[str, Any]:
        """Wait for the scan to complete and return results"""
        if not self.task_id:
            return {}
        
        while True:
            status = self.get_scan_status()
            if status.get('status') == 'terminated':
                break
            elif status.get('status') == 'running':
                time.sleep(check_interval)
            else:
                # Some error occurred
                return {}
        
        return self.get_scan_results()