"""
Logger - Colorized console logging configuration.
"""

from __future__ import annotations

import logging

try:
    import colorama
    from colorama import Fore, Style

    colorama.init()
    _COLORS = {
        logging.DEBUG: Fore.CYAN,
        logging.INFO: Fore.GREEN,
        logging.WARNING: Fore.YELLOW,
        logging.ERROR: Fore.RED,
        logging.CRITICAL: Fore.RED + Style.BRIGHT,
    }
    _RESET = Style.RESET_ALL
except ImportError:  # colorama is optional; fall back to plain output.
    _COLORS = {}
    _RESET = ""


class _ColorFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        message = super().format(record)
        color = _COLORS.get(record.levelno)
        return f"{color}{message}{_RESET}" if color else message


def setup_logging(level: int = logging.INFO) -> None:
    """Configure the root logger with a colorized console handler."""
    handler = logging.StreamHandler()
    handler.setFormatter(
        _ColorFormatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%H:%M:%S")
    )
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(level)
    root.addHandler(handler)
