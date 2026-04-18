"""
Custom exception types for EVAA MDR Analyst System.
Provides structured error handling with context preservation.
"""

from typing import Optional, Dict, Any


class EVAAException(Exception):
    """Base exception for all EVAA-specific errors"""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        """Convert exception to dictionary for API responses"""
        return {
            "error": self.__class__.__name__,
            "message": self.message,
            "details": self.details,
        }


# ===================== DATABASE EXCEPTIONS =====================
class DatabaseException(EVAAException):
    """Base exception for database-related errors"""
    pass


class TicketNotFoundException(DatabaseException):
    """Raised when a ticket cannot be found in the database"""

    def __init__(self, case_number: str):
        super().__init__(
            f"Ticket not found: {case_number}",
            {"case_number": case_number}
        )
        self.case_number = case_number


class DatabaseConnectionException(DatabaseException):
    """Raised when database connection fails"""
    pass


class DatabaseOperationException(DatabaseException):
    """Raised when a database operation fails"""
    pass


# ===================== ANALYSIS EXCEPTIONS =====================
class AnalysisException(EVAAException):
    """Base exception for analysis-related errors"""
    pass


class PhaseFailureException(AnalysisException):
    """Raised when an analysis phase fails"""

    def __init__(self, phase_name: str, reason: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(
            f"Analysis phase '{phase_name}' failed: {reason}",
            {**(details or {}), "phase": phase_name}
        )
        self.phase_name = phase_name
        self.reason = reason


class ContextOverflowException(AnalysisException):
    """Raised when context window exceeds maximum capacity"""

    def __init__(self, current_size: int, max_size: int):
        super().__init__(
            f"Context overflow: {current_size} exceeds maximum {max_size}",
            {"current_size": current_size, "max_size": max_size}
        )
        self.current_size = current_size
        self.max_size = max_size


class InsufficientDataException(AnalysisException):
    """Raised when insufficient data is available for analysis"""

    def __init__(self, required_fields: list, missing_fields: list):
        super().__init__(
            f"Insufficient data for analysis. Missing fields: {', '.join(missing_fields)}",
            {"required": required_fields, "missing": missing_fields}
        )
        self.required_fields = required_fields
        self.missing_fields = missing_fields


# ===================== THREAT INTELLIGENCE EXCEPTIONS =====================
class ThreatIntelException(EVAAException):
    """Base exception for threat intelligence errors"""
    pass


class WebSearchException(ThreatIntelException):
    """Raised when web search operation fails"""

    def __init__(self, query: str, reason: str):
        super().__init__(
            f"Web search failed for query '{query}': {reason}",
            {"query": query}
        )
        self.query = query


class VirusTotalException(ThreatIntelException):
    """Raised when VirusTotal API call fails"""

    def __init__(self, indicator: str, reason: str):
        super().__init__(
            f"VirusTotal lookup failed for '{indicator}': {reason}",
            {"indicator": indicator}
        )
        self.indicator = indicator


class ProxyAuthenticationException(ThreatIntelException):
    """Raised when proxy API authentication fails"""

    def __init__(self, endpoint: str):
        super().__init__(
            f"Proxy authentication failed for endpoint: {endpoint}",
            {"endpoint": endpoint}
        )
        self.endpoint = endpoint


# ===================== STATE MANAGEMENT EXCEPTIONS =====================
class StateException(EVAAException):
    """Base exception for state management errors"""
    pass


class InvalidStateTransitionException(StateException):
    """Raised when an invalid state transition is attempted"""

    def __init__(self, from_state: str, to_state: str):
        super().__init__(
            f"Invalid state transition from '{from_state}' to '{to_state}'",
            {"from_state": from_state, "to_state": to_state}
        )
        self.from_state = from_state
        self.to_state = to_state


class StateTimeoutException(StateException):
    """Raised when a state operation times out"""

    def __init__(self, state: str, timeout_seconds: int):
        super().__init__(
            f"State '{state}' operation timed out after {timeout_seconds} seconds",
            {"state": state, "timeout": timeout_seconds}
        )
        self.state = state
        self.timeout_seconds = timeout_seconds


# ===================== CONFIGURATION EXCEPTIONS =====================
class ConfigurationException(EVAAException):
    """Base exception for configuration errors"""
    pass


class MissingConfigException(ConfigurationException):
    """Raised when required configuration is missing"""

    def __init__(self, config_key: str):
        super().__init__(
            f"Required configuration missing: {config_key}",
            {"config_key": config_key}
        )
        self.config_key = config_key


class InvalidConfigException(ConfigurationException):
    """Raised when configuration value is invalid"""

    def __init__(self, config_key: str, value: Any, reason: str):
        super().__init__(
            f"Invalid configuration for '{config_key}': {reason}",
            {"config_key": config_key, "value": str(value)}
        )
        self.config_key = config_key
        self.value = value


# ===================== API EXCEPTIONS =====================
class APIException(EVAAException):
    """Base exception for API-related errors"""
    pass


class RateLimitException(APIException):
    """Raised when API rate limit is exceeded"""

    def __init__(self, service: str, retry_after: Optional[int] = None):
        details = {"service": service}
        if retry_after:
            details["retry_after_seconds"] = retry_after

        super().__init__(
            f"Rate limit exceeded for {service}",
            details
        )
        self.service = service
        self.retry_after = retry_after


class ExternalServiceException(APIException):
    """Raised when an external service is unavailable or fails"""

    def __init__(self, service: str, reason: str):
        super().__init__(
            f"External service '{service}' failed: {reason}",
            {"service": service}
        )
        self.service = service


# ===================== VALIDATION EXCEPTIONS =====================
class ValidationException(EVAAException):
    """Base exception for validation errors"""
    pass


class IOCValidationException(ValidationException):
    """Raised when IOC validation fails"""

    def __init__(self, ioc_type: str, ioc_value: str, reason: str):
        super().__init__(
            f"Invalid {ioc_type}: '{ioc_value}' - {reason}",
            {"ioc_type": ioc_type, "ioc_value": ioc_value}
        )
        self.ioc_type = ioc_type
        self.ioc_value = ioc_value


class TicketValidationException(ValidationException):
    """Raised when ticket data validation fails"""

    def __init__(self, field: str, reason: str):
        super().__init__(
            f"Ticket validation failed for field '{field}': {reason}",
            {"field": field}
        )
        self.field = field
