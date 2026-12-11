"""Logging configuration using loguru."""

import sys
from loguru import logger

from config.settings import PROJECT_ROOT


def setup_logging(level: str = "INFO") -> None:
    """Configure loguru logger."""
    logger.remove()
    log_format = (
        "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
        "<level>{level: <8}</level> | "
        "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> | "
        "<level>{message}</level>"
    )
    logger.add(sys.stderr, format=log_format, level=level, colorize=True)
    log_file = PROJECT_ROOT / "threatpulse.log"
    logger.add(str(log_file), format=log_format, level="DEBUG", rotation="10 MB", retention="7 days")


setup_logging()
