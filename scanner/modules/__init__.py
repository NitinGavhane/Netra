"""
Vulnerability scanner modules.

Each module implements ``BaseModule`` and detects one class of vulnerability.
The registry below maps a scan-type keyword to its module class.
"""

from typing import Dict, List, Type

from scanner.modules.base_module import BaseModule
from scanner.modules.sql_injection import SQLInjectionModule
from scanner.modules.xss import XSSModule
from scanner.modules.ssrf import SSRFModule
from scanner.modules.nuclei_integration import NucleiIntegrationModule

# Keyword -> module class. Keep in sync with the CLI ``--type`` choices.
MODULE_REGISTRY: Dict[str, Type[BaseModule]] = {
    "sql": SQLInjectionModule,
    "xss": XSSModule,
    "ssrf": SSRFModule,
    "nuclei": NucleiIntegrationModule,
}


def get_module_by_type(module_type: str) -> Type[BaseModule]:
    """Return the module class registered for ``module_type``.

    Raises:
        ValueError: if ``module_type`` is not a known module.
    """
    try:
        return MODULE_REGISTRY[module_type]
    except KeyError:
        known = ", ".join(sorted(MODULE_REGISTRY))
        raise ValueError(
            f"Unknown module type: {module_type!r}. Known types: {known}"
        ) from None


def available_modules() -> List[str]:
    """Return the list of registered module keywords."""
    return sorted(MODULE_REGISTRY)


__all__ = [
    "BaseModule",
    "MODULE_REGISTRY",
    "get_module_by_type",
    "available_modules",
]
