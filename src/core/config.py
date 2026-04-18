"""
Configuration module for EVAA MDR Security Ticket Processing System.
All configuration is loaded from environment variables.
"""

import os
import logging
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

logger = logging.getLogger(__name__)


def _get_int(key: str, default: int) -> int:
    """Safely get an integer from environment variable."""
    value = os.getenv(key)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        logger.warning(f"Invalid integer value for {key}: '{value}', using default: {default}")
        return default


def _get_float(key: str, default: float) -> float:
    """Safely get a float from environment variable."""
    value = os.getenv(key)
    if value is None:
        return default
    try:
        return float(value)
    except ValueError:
        logger.warning(f"Invalid float value for {key}: '{value}', using default: {default}")
        return default


def _get_bool(key: str, default: bool) -> bool:
    """Safely get a boolean from environment variable."""
    value = os.getenv(key)
    if value is None:
        return default
    return value.lower() in ("true", "1", "yes", "on")


# ============================================================
# OpenAI API Configuration
# ============================================================
OPENAI_API_BASE = os.getenv("OPENAI_API_BASE")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")

# ============================================================
# Internal Proxy API Configuration
# ============================================================
# Main app uses these to call the internal proxy service.
# Proxy service also uses PROXY_INTERNAL_TOKEN to authenticate callers.
PROXY_BASE_URL = os.getenv("PROXY_BASE_URL", "")
PROXY_INTERNAL_TOKEN = os.getenv("PROXY_INTERNAL_TOKEN")

# ============================================================
# Tavily Search API Configuration (proxy service only)
# ============================================================
TAVILY_API_KEY = os.getenv("TAVILY_API_KEY")
TAVILY_API_URL = os.getenv("TAVILY_API_URL", "https://api.tavily.com/search")

# ============================================================
# Model Configuration
# ============================================================
DEFAULT_MODEL = os.getenv("DEFAULT_MODEL", "gpt-4o-mini")
DEFAULT_TEMPERATURE = _get_float("DEFAULT_TEMPERATURE", 0.7)
DEFAULT_MAX_TOKENS = _get_int("DEFAULT_MAX_TOKENS", 1000)

# ============================================================
# VirusTotal API Configuration (proxy service only)
# ============================================================
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
VIRUSTOTAL_API_URL = os.getenv("VIRUSTOTAL_API_URL", "https://www.virustotal.com/api/v3")

# ============================================================
# ManageEngine Endpoint Central Configuration (proxy service only)
# Uses session-based auth (username/password), not static API keys
# ============================================================
ENDPOINT_CENTRAL_URL = os.getenv("ENDPOINT_CENTRAL_URL") or os.getenv("ENDPOINT_CENTRAL_API_URL", "")
ENDPOINT_CENTRAL_USERNAME = os.getenv("ENDPOINT_CENTRAL_USERNAME", "")
ENDPOINT_CENTRAL_PASSWORD = os.getenv("ENDPOINT_CENTRAL_PASSWORD", "")
ENDPOINT_CENTRAL_AUTH_TYPE = os.getenv("ENDPOINT_CENTRAL_AUTH_TYPE", "local_authentication")
ENDPOINT_CENTRAL_DOMAIN = os.getenv("ENDPOINT_CENTRAL_DOMAIN", "")

# Legacy variable names (backward compatibility)
ENDPOINT_CENTRAL_API_KEY = os.getenv("ENDPOINT_CENTRAL_API_KEY")  # Deprecated
ENDPOINT_CENTRAL_API_URL = os.getenv("ENDPOINT_CENTRAL_API_URL", "")  # Use ENDPOINT_CENTRAL_URL instead


# ============================================================
# AWS Configuration (loaded in main, but available here too)
# ============================================================
AWS_ACCESS_KEY_ID = os.getenv("AWS_ACCESS_KEY_ID")
AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY")
AWS_SESSION_TOKEN = os.getenv("AWS_SESSION_TOKEN")  # For temporary credentials (STS)
AWS_PROFILE = os.getenv("AWS_PROFILE")  # For named profiles (local dev)
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
DYNAMODB_TABLE = os.getenv("DYNAMODB_TABLE", "SecurityTickets")
USE_DYNAMODB = _get_bool("USE_DYNAMODB", False)
DYNAMO_DUAL_WRITE = _get_bool("DYNAMO_DUAL_WRITE", False)
DYNAMODB_ENDPOINT = os.getenv("DYNAMODB_ENDPOINT", "")


# ============================================================
# Defendify API Configuration
# ============================================================
DEFENDIFY_API_URL = os.getenv("DEFENDIFY_API_URL", "")
DEFENDIFY_API_KEY = os.getenv("DEFENDIFY_API_KEY", "")

# ============================================================
# Email Configuration (SMTP or SendGrid)
# ============================================================
# SMTP settings
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = _get_int("SMTP_PORT", 587)
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")

# SendGrid settings (preferred over SMTP if set)
SENDGRID_API_KEY = os.getenv("SENDGRID_API_KEY", "")

# Common email settings
EMAIL_FROM_ADDRESS = os.getenv("EMAIL_FROM_ADDRESS", "evaa@company.com")
EMAIL_DEFAULT_RECIPIENTS = os.getenv("EMAIL_DEFAULT_RECIPIENTS", "")

# ============================================================
# Microsoft Teams Integration
# ============================================================
TEAMS_WEBHOOK_URL = os.getenv("TEAMS_WEBHOOK_URL", "")
TEAMS_ONCALL_MENTION = os.getenv("TEAMS_ONCALL_MENTION", "")

# ============================================================
# Feedback Configuration
# ============================================================
FEEDBACK_CALLBACK_URL = os.getenv("FEEDBACK_CALLBACK_URL", "")

# ============================================================
# DynamoDB Table Names (for new tables)
# ============================================================
DYNAMODB_RECOMMENDATIONS_TABLE = os.getenv("DYNAMODB_RECOMMENDATIONS_TABLE", "Recommendations")
DYNAMODB_FEEDBACK_TABLE = os.getenv("DYNAMODB_FEEDBACK_TABLE", "Feedback")
DYNAMODB_METRICS_TABLE = os.getenv("DYNAMODB_METRICS_TABLE", "Metrics")
DYNAMODB_CAMPAIGNS_TABLE = os.getenv("DYNAMODB_CAMPAIGNS_TABLE", "Campaigns")

# ============================================================
# Application Settings
# ============================================================
EVAA_PORT = _get_int("EVAA_PORT", 8000)
EVAA_LOG_LEVEL = os.getenv("EVAA_LOG_LEVEL", "info")

# ============================================================
# Intelligent Analyst Settings
# ============================================================
# Feature flag to enable new AI-powered intelligent analyst
USE_INTELLIGENT_ANALYST = _get_bool("USE_INTELLIGENT_ANALYST", False)
# Gradual rollout percentage (0-100) - only applies if USE_INTELLIGENT_ANALYST=true
INTELLIGENT_ANALYST_ROLLOUT_PERCENT = _get_int("INTELLIGENT_ANALYST_ROLLOUT_PERCENT", 10)


class ConfigValidationResult:
    """Result of configuration validation."""
    def __init__(self):
        self.errors = []  # Critical errors that should fail startup
        self.warnings = []  # Non-critical warnings

    def is_valid(self) -> bool:
        """Return True if no critical errors."""
        return len(self.errors) == 0

    def add_error(self, message: str):
        """Add a critical error."""
        self.errors.append(message)

    def add_warning(self, message: str):
        """Add a warning."""
        self.warnings.append(message)


def validate_config(strict: bool = False) -> ConfigValidationResult:
    """
    Validate required configuration.

    Args:
        strict: If True, treat warnings as errors (useful for production)

    Returns:
        ConfigValidationResult with errors and warnings
    """
    result = ConfigValidationResult()

    # Critical: OpenAI API key required for LLM features
    if not OPENAI_API_KEY:
        result.add_error("OPENAI_API_KEY is not set - LLM features will not work")

    # Critical in production: Proxy configuration
    if not PROXY_BASE_URL:
        if strict:
            result.add_error("PROXY_BASE_URL is not set - external API lookups will fail")
        else:
            result.add_warning("PROXY_BASE_URL is not set - external API lookups will fail")

    if not PROXY_INTERNAL_TOKEN:
        if strict:
            result.add_error("PROXY_INTERNAL_TOKEN is not set - proxy authentication will fail")
        else:
            result.add_warning("PROXY_INTERNAL_TOKEN is not set - proxy authentication will fail")
    elif len(PROXY_INTERNAL_TOKEN) < 32:
        result.add_warning("PROXY_INTERNAL_TOKEN should be at least 32 characters for security")

    # Check DynamoDB config if enabled
    if USE_DYNAMODB:
        if not DYNAMODB_TABLE:
            result.add_error("DYNAMODB_TABLE is not set but USE_DYNAMODB is enabled")
        # AWS credentials are optional (can use IAM roles on EC2)

    return result


def validate_config_legacy() -> list:
    """Legacy function for backward compatibility. Returns list of warnings."""
    result = validate_config(strict=False)
    return result.warnings + result.errors
