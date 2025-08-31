"""
Target Manager - Handles parsing and management of scan targets
"""

import re
from urllib.parse import urlparse, urljoin
from pathlib import Path
from typing import List

class TargetManager:
    def __init__(self, target_input: str):
        self.target_input = target_input
        self.targets = self._parse_input()
    
    def _parse_input(self) -> List[str]:
        """Parse input which could be a single URL or a file containing URLs"""
        # Check if input is a file
        if Path(self.target_input).is_file():
            return self._read_targets_from_file(self.target_input)
        else:
            # Assume it's a single URL
            if self._is_valid_url(self.target_input):
                return [self.target_input]
            else:
                print(f"Invalid URL: {self.target_input}")
                return []
    
    def _read_targets_from_file(self, file_path: str) -> List[str]:
        """Read URLs from a file"""
        targets = []
        try:
            with open(file_path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#') and self._is_valid_url(line):
                        targets.append(line)
        except Exception as e:
            print(f"Error reading targets from file: {e}")
        
        return targets
    
    def _is_valid_url(self, url: str) -> bool:
        """Check if a URL is valid"""
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except:
            return False
    
    def get_targets(self) -> List[str]:
        """Get the parsed targets"""
        return self.targets