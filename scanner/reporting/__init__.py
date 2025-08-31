"""
Netra Scanner Package
"""

from scanner.modules.sql_injection import SQLInjectionModule
from scanner.modules.xss import XSSModule
from scanner.modules.ssrf import SSRFModule
from scanner.modules.nuclei_integration import NucleiIntegrationModule

def get_module_by_type(module_type: str):
    """Get module class by type"""
    modules = {
        "sql": SQLInjectionModule,
        "xss": XSSModule,
        "ssrf": SSRFModule,
        "nuclei": NucleiIntegrationModule
    }
    
    if module_type not in modules:
        raise ValueError(f"Unknown module type: {module_type}")
    
    return modules[module_type]