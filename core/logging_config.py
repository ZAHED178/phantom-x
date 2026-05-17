"""
PHANTOM-X Logging Configuration
Structured logging with loguru
"""
import sys
from pathlib import Path
from loguru import logger
from config.settings import LOGS_DIR


def setup_logging(log_level: str = "INFO", scan_id: str = None) -> None:
    """Configure loguru logging for PHANTOM-X."""

    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    # Remove default handler
    logger.remove()

    # Console handler — pretty format for terminal
    logger.add(
        sys.stderr,
        level=log_level,
        format=(
            "<green>{time:HH:mm:ss}</green> | "
            "<level>{level: <8}</level> | "
            "<cyan>{name}</cyan>:<cyan>{line}</cyan> — "
            "<level>{message}</level>"
        ),
        colorize=True,
    )

    # File handler — structured JSON for machine parsing
    log_file = LOGS_DIR / (f"{scan_id}.log" if scan_id else "phantom_x.log")
    logger.add(
        str(log_file),
        level="DEBUG",
        format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {name}:{line} | {message}",
        rotation="50 MB",
        retention="30 days",
        compression="gz",
        serialize=False,
    )

    logger.info("PHANTOM-X logging initialized")


def get_logger(name: str):
    """Get a named logger instance."""
    return logger.bind(module=name)
