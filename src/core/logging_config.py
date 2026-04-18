#!/usr/bin/env python3
"""
Logging configuration for the Security Analyst application.
Routes verbose logging to files while keeping console output clean and informative.
Supports structured JSON logging for production environments.
"""

import json
import logging
import logging.handlers
import os
import traceback
from datetime import datetime
from typing import Any, Dict, Optional


class StructuredLogFormatter(logging.Formatter):
    """JSON formatter for structured logging in production."""

    def __init__(self, include_extras: bool = True):
        super().__init__()
        self.include_extras = include_extras

    def format(self, record: logging.LogRecord) -> str:
        """Format log record as JSON."""
        log_data: Dict[str, Any] = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Add location info
        if record.pathname:
            log_data["location"] = {
                "file": record.pathname,
                "line": record.lineno,
                "function": record.funcName,
            }

        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = {
                "type": record.exc_info[0].__name__ if record.exc_info[0] else None,
                "message": str(record.exc_info[1]) if record.exc_info[1] else None,
                "traceback": traceback.format_exception(*record.exc_info) if record.exc_info[0] else None,
            }

        # Add extra fields (for structured context)
        if self.include_extras and hasattr(record, "__dict__"):
            extras = {}
            skip_keys = {
                "name", "msg", "args", "created", "filename", "funcName",
                "levelname", "levelno", "lineno", "module", "msecs",
                "pathname", "process", "processName", "relativeCreated",
                "stack_info", "exc_info", "exc_text", "thread", "threadName",
                "message", "asctime",
            }
            for key, value in record.__dict__.items():
                if key not in skip_keys and not key.startswith("_"):
                    try:
                        # Ensure value is JSON serializable
                        json.dumps(value)
                        extras[key] = value
                    except (TypeError, ValueError):
                        extras[key] = str(value)
            if extras:
                log_data["context"] = extras

        return json.dumps(log_data)


class SecurityContextFilter(logging.Filter):
    """Filter that adds security context to log records."""

    def __init__(self, default_context: Optional[Dict[str, Any]] = None):
        super().__init__()
        self.default_context = default_context or {}

    def filter(self, record: logging.LogRecord) -> bool:
        """Add context to the log record."""
        for key, value in self.default_context.items():
            if not hasattr(record, key):
                setattr(record, key, value)
        return True


def setup_logging(use_json: bool = False, log_level: str = "INFO"):
    """Setup logging configuration with file rotation and clean console output.

    Args:
        use_json: If True, use JSON structured logging (recommended for production).
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL).
    """
    # Create logs directory if it doesn't exist (exist_ok=True avoids race condition)
    logs_dir = "logs"
    os.makedirs(logs_dir, exist_ok=True)

    # Create timestamp for log files
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # Parse log level
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)

    # Remove any existing handlers
    root_logger.handlers = []

    # Choose formatter based on mode
    if use_json:
        console_formatter = StructuredLogFormatter(include_extras=True)
        verbose_formatter = StructuredLogFormatter(include_extras=True)
    else:
        console_formatter = logging.Formatter(
            '%(message)s'  # Just the message for clean console output
        )
        verbose_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s'
        )

    # Console handler - clean, minimal output
    console_handler = logging.StreamHandler()
    console_handler.setLevel(numeric_level)
    console_handler.setFormatter(console_formatter)
    root_logger.addHandler(console_handler)

    # File handler for verbose logging
    verbose_log_file = os.path.join(logs_dir, f"security_analyst_verbose_{timestamp}.log")
    verbose_handler = logging.handlers.RotatingFileHandler(
        verbose_log_file, maxBytes=10*1024*1024, backupCount=5
    )
    verbose_handler.setLevel(logging.DEBUG)
    verbose_handler.setFormatter(verbose_formatter)
    root_logger.addHandler(verbose_handler)

    # Separate handler for web search debug logs
    web_search_log_file = os.path.join(logs_dir, f"web_search_debug_{timestamp}.log")
    web_search_handler = logging.handlers.RotatingFileHandler(
        web_search_log_file, maxBytes=10*1024*1024, backupCount=3
    )
    web_search_handler.setLevel(logging.DEBUG)
    web_search_handler.setFormatter(verbose_formatter)

    # Create a separate logger for web search
    web_search_logger = logging.getLogger('web_search')
    web_search_logger.setLevel(logging.DEBUG)
    web_search_logger.addHandler(web_search_handler)
    web_search_logger.propagate = False  # Don't propagate to root logger

    return {
        'verbose_log_file': verbose_log_file,
        'web_search_log_file': web_search_log_file,
        'console_handler': console_handler,
        'use_json': use_json,
        'log_level': log_level,
    }

def get_logger(name):
    """Get a logger instance."""
    return logging.getLogger(name)

def log_web_search_debug(message):
    """Log web search debug information to dedicated file."""
    logger = logging.getLogger('web_search')
    logger.debug(message)

def log_verbose(message):
    """Log verbose information to file."""
    logger = logging.getLogger('security_analyst')
    logger.debug(message)

def log_info(message):
    """Log info message to console."""
    logger = logging.getLogger()
    logger.info(message)

def log_error(message):
    """Log error message to console."""
    logger = logging.getLogger()
    logger.error(message)

def log_warning(message):
    """Log warning message to console."""
    logger = logging.getLogger()
    logger.warning(message)