"""
Scan Engine - Core scanning functionality with multi-threading
"""

import concurrent.futures
import logging
from typing import List, Dict, Any
from urllib.parse import urlparse

from scanner.modules import get_module_by_type

class ScanEngine:
    def __init__(self, config: Dict[str, Any], args):
        self.config = config
        self.args = args
        self.logger = logging.getLogger(__name__)
        self.results = []
        
    def scan(self, targets: List[str]) -> List[Dict[str, Any]]:
        """Scan multiple targets"""
        self.logger.info(f"Starting scan on {len(targets)} targets")
        
        # Determine which modules to use based on scan type
        if self.args.type == "full":
            module_types = ["sql", "xss", "ssrf", "nuclei"]
        else:
            module_types = [self.args.type]
        
        # Initialize modules
        modules = []
        for module_type in module_types:
            try:
                module_class = get_module_by_type(module_type)
                module = module_class(self.config)
                modules.append(module)
            except Exception as e:
                self.logger.error(f"Failed to initialize {module_type} module: {e}")
        
        # Scan each target with each module
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.config['general']['max_threads']
        ) as executor:
            futures = []
            for target in targets:
                for module in modules:
                    futures.append(
                        executor.submit(self._scan_target, target, module)
                    )
            
            # Collect results as they complete
            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                    if result:
                        self.results.append(result)
                except Exception as e:
                    self.logger.error(f"Scan task failed: {e}")
        
        return self.results
    
    def _scan_target(self, target: str, module) -> Dict[str, Any]:
        """Scan a single target with a specific module"""
        try:
            self.logger.info(f"Scanning {target} with {module.__class__.__name__}")
            result = module.scan(target)
            result['target'] = target
            result['module'] = module.__class__.__name__
            return result
        except Exception as e:
            self.logger.error(f"Error scanning {target} with {module.__class__.__name__}: {e}")
            return None