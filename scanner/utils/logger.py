"""
Logger - Custom logging configuration
"""

import logging
import colorama
from colorama import Fore, Style

def setup_logging(level=logging.INFO):
    """Setup colorful logging"""
    colorama.init()
    
    class ColorFormatter(logging.Formatter):
        def format(self, record):
            if record.levelno == logging.DEBUG:
                color = Fore.BLUE
            elif record.levelno == logging.INFO:
                color = Fore.GREEN
            elif record.levelno == logging.WARNING:
                color = Fore.YELLOW
            elif record.levelno == logging.ERROR:
                color = Fore.RED
            elif record.levelno == logging.CRITICAL:
                color = Fore.RED + Style.BRIGHT
            else:
                color = Fore.WHITE
                
            record.msg = f"{color}{record.msg}{Style.RESET_ALL}"
            return super().format(record)
    
    handler = logging.StreamHandler()
    handler.setFormatter(ColorFormatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s'))
    
    logging.basicConfig(
        level=level,
        handlers=[handler]
    )