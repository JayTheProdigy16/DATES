"""
Security middleware for EVAA FastAPI application.

Provides:
- Security headers (X-Frame-Options, CSP, etc.)
- Rate limiting
- Input validation helpers
- Authentication middleware (optional - can be enabled/disabled)
"""

import os
import time
import hashlib
import secrets
import logging
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Callable, Dict, Optional, Set, Tuple
from functools import wraps

from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger(__name__)

# Minimum token length for security
MIN_AUTH_TOKEN_LENGTH = 32

# =============================================================================
# Configuration
# =============================================================================

# Rate limiting configuration
RATE_LIMIT_REQUESTS = int(os.getenv("EVAA_RATE_LIMIT_REQUESTS", "100"))  # per window
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("EVAA_RATE_LIMIT_WINDOW", "60"))

# Trusted proxy IPs (only trust X-Forwarded-For from these sources)
_trusted_proxies_raw = os.getenv("EVAA_TRUSTED_PROXIES", "")
TRUSTED_PROXIES = {ip.strip() for ip in _trusted_proxies_raw.split(",") if ip.strip()}

# Authentication configuration - enabled by default for production safety
AUTH_ENABLED = os.getenv("EVAA_AUTH_ENABLED", "true").lower() == "true"
AUTH_TOKEN = os.getenv("EVAA_AUTH_TOKEN", "")  # API token for simple auth
AUTH_SKIP_PATHS = {"/health", "/static", "/favicon.ico"}


# =============================================================================
# Security Headers Middleware
# =============================================================================

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to all responses."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)

        # Prevent clickjacking
        response.headers["X-Frame-Options"] = "DENY"

        # Prevent MIME type sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"

        # Enable XSS filter in browsers
        response.headers["X-XSS-Protection"] = "1; mode=block"

        # Control referrer information
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # Content Security Policy - allows inline scripts for Jinja templates
        # In production, consider using nonces for inline scripts
        csp_directives = [
            "default-src 'self'",
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",  # Chart.js CDN
            "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com",
            "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com",
            "img-src 'self' data: https:",
            "connect-src 'self' https://cdn.jsdelivr.net",  # For source maps
            "frame-ancestors 'none'",
            "base-uri 'self'",
            "form-action 'self'",
        ]
        response.headers["Content-Security-Policy"] = "; ".join(csp_directives)

        # Permissions Policy (formerly Feature-Policy)
        response.headers["Permissions-Policy"] = (
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
            "magnetometer=(), microphone=(), payment=(), usb=()"
        )

        # Strict Transport Security (only in production with HTTPS)
        if os.getenv("EVAA_ENABLE_HSTS", "false").lower() == "true":
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )

        return response


# =============================================================================
# Rate Limiting Middleware
# =============================================================================

class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Simple in-memory rate limiting middleware.

    For production with multiple instances, consider using Redis-based rate limiting.
    """

    # Maximum number of tracked client keys to prevent memory exhaustion
    MAX_TRACKED_CLIENTS = 10000

    def __init__(self, app: FastAPI, requests_per_window: int = None, window_seconds: int = None):
        super().__init__(app)
        self.requests_per_window = requests_per_window or RATE_LIMIT_REQUESTS
        self.window_seconds = window_seconds or RATE_LIMIT_WINDOW_SECONDS
        self.request_counts: Dict[str, list] = defaultdict(list)
        self._cleanup_interval = 60  # seconds
        self._last_cleanup = time.time()
        self._lock = threading.Lock()  # Thread-safe rate limiting

    def _get_client_key(self, request: Request) -> str:
        """Get a key to identify the client (IP address).

        Only trusts X-Forwarded-For when the direct connection is from a
        configured trusted proxy, preventing rate-limit bypass via header spoofing.
        """
        direct_ip = request.client.host if request.client else "unknown"

        # Only trust X-Forwarded-For if request comes from a trusted proxy
        if TRUSTED_PROXIES and direct_ip in TRUSTED_PROXIES:
            forwarded = request.headers.get("X-Forwarded-For")
            if forwarded:
                return forwarded.split(",")[0].strip()

        return direct_ip

    def _cleanup_old_requests(self):
        """Remove old request timestamps to prevent memory leak."""
        current_time = time.time()
        if current_time - self._last_cleanup < self._cleanup_interval:
            return

        cutoff = current_time - self.window_seconds
        keys_to_delete = []

        for key in list(self.request_counts.keys()):
            self.request_counts[key] = [
                ts for ts in self.request_counts[key] if ts > cutoff
            ]
            # Remove empty entries
            if not self.request_counts[key]:
                keys_to_delete.append(key)

        for key in keys_to_delete:
            del self.request_counts[key]

        # Prevent memory exhaustion: if too many clients, remove oldest entries
        if len(self.request_counts) > self.MAX_TRACKED_CLIENTS:
            # Sort by most recent request and keep only MAX_TRACKED_CLIENTS
            sorted_keys = sorted(
                self.request_counts.keys(),
                key=lambda k: max(self.request_counts[k]) if self.request_counts[k] else 0,
                reverse=True
            )
            for key in sorted_keys[self.MAX_TRACKED_CLIENTS:]:
                del self.request_counts[key]
            logger.warning(f"Rate limiter trimmed to {self.MAX_TRACKED_CLIENTS} tracked clients")

        self._last_cleanup = current_time

    def _is_rate_limited(self, client_key: str) -> Tuple[bool, int]:
        """
        Check if client is rate limited.

        Returns:
            Tuple of (is_limited, requests_remaining)
        """
        current_time = time.time()
        cutoff = current_time - self.window_seconds

        # Thread-safe check and update
        with self._lock:
            # Filter to requests within window
            self.request_counts[client_key] = [
                ts for ts in self.request_counts[client_key] if ts > cutoff
            ]

            request_count = len(self.request_counts[client_key])
            remaining = max(0, self.requests_per_window - request_count)

            if request_count >= self.requests_per_window:
                return True, 0

            # Record this request atomically with the check
            self.request_counts[client_key].append(current_time)
            return False, remaining - 1

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Skip rate limiting for static files and health checks
        if request.url.path.startswith("/static") or request.url.path == "/health":
            return await call_next(request)

        # Periodic cleanup
        self._cleanup_old_requests()

        client_key = self._get_client_key(request)
        is_limited, remaining = self._is_rate_limited(client_key)

        if is_limited:
            logger.warning(f"Rate limit exceeded for client {client_key}")
            return JSONResponse(
                status_code=429,
                content={
                    "error": "Too many requests",
                    "message": f"Rate limit exceeded. Please wait {self.window_seconds} seconds.",
                    "retry_after": self.window_seconds,
                },
                headers={
                    "Retry-After": str(self.window_seconds),
                    "X-RateLimit-Limit": str(self.requests_per_window),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(time.time()) + self.window_seconds),
                },
            )

        response = await call_next(request)

        # Add rate limit headers to response
        response.headers["X-RateLimit-Limit"] = str(self.requests_per_window)
        response.headers["X-RateLimit-Remaining"] = str(remaining)

        return response


# =============================================================================
# Authentication Middleware
# =============================================================================

class AuthenticationMiddleware(BaseHTTPMiddleware):
    """
    Simple token-based authentication middleware.

    Can be enabled/disabled via EVAA_AUTH_ENABLED environment variable.
    When enabled, requires Authorization header with Bearer token.
    """

    # Paths that exactly match (no prefix matching)
    _SKIP_PATHS_EXACT: Set[str] = {"/health", "/favicon.ico"}
    # Paths that use prefix matching (must end with /)
    _SKIP_PATHS_PREFIX: Set[str] = {"/static/"}

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Skip if auth is disabled
        if not AUTH_ENABLED:
            return await call_next(request)

        # Validate AUTH_TOKEN is properly configured when auth is enabled
        if not AUTH_TOKEN or len(AUTH_TOKEN) < MIN_AUTH_TOKEN_LENGTH:
            logger.error(
                f"EVAA_AUTH_ENABLED is true but EVAA_AUTH_TOKEN is missing or too short "
                f"(minimum {MIN_AUTH_TOKEN_LENGTH} characters required)"
            )
            return JSONResponse(
                status_code=500,
                content={"error": "Authentication misconfigured on server"},
            )

        # Skip for certain paths (exact match only for security)
        path = request.url.path
        if path in self._SKIP_PATHS_EXACT:
            return await call_next(request)
        # Prefix match only for explicitly defined prefixes
        if any(path.startswith(prefix) for prefix in self._SKIP_PATHS_PREFIX):
            return await call_next(request)

        # Check Authorization header
        auth_header = request.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required"},
                headers={"WWW-Authenticate": "Bearer"},
            )

        token = auth_header[7:]  # Remove "Bearer " prefix

        # Reject empty tokens explicitly
        if not token or len(token) < MIN_AUTH_TOKEN_LENGTH:
            client_ip = request.client.host if request.client else "unknown"
            logger.warning(
                f"Invalid authentication attempt (empty/short token) from {client_ip} "
                f"for path {path}"
            )
            return JSONResponse(
                status_code=401,
                content={"error": "Invalid authentication token"},
                headers={"WWW-Authenticate": "Bearer"},
            )

        # Validate token using constant-time comparison
        if not secrets.compare_digest(token, AUTH_TOKEN):
            client_ip = request.client.host if request.client else "unknown"
            logger.warning(
                f"Invalid authentication attempt from {client_ip} for path {path}"
            )
            return JSONResponse(
                status_code=401,
                content={"error": "Invalid authentication token"},
                headers={"WWW-Authenticate": "Bearer"},
            )

        return await call_next(request)


# =============================================================================
# Input Validation Helpers
# =============================================================================

def validate_limit(limit: int, min_val: int = 1, max_val: int = 100, default: int = 20) -> int:
    """
    Validate and constrain a limit parameter.

    Args:
        limit: The input limit value
        min_val: Minimum allowed value
        max_val: Maximum allowed value
        default: Default value if limit is invalid

    Returns:
        Validated limit within bounds
    """
    if limit is None:
        return default

    try:
        limit = int(limit)
    except (TypeError, ValueError):
        return default

    return max(min_val, min(limit, max_val))


def validate_case_number(case_number: str) -> str:
    """
    Validate a case number format.

    Raises:
        HTTPException if case number is invalid
    """
    if not case_number:
        raise HTTPException(status_code=400, detail="Case number is required")

    # Sanitize - allow alphanumeric, hyphens, underscores
    sanitized = "".join(c for c in case_number if c.isalnum() or c in "-_")

    if len(sanitized) > 100:
        raise HTTPException(status_code=400, detail="Case number too long")

    if sanitized != case_number:
        raise HTTPException(status_code=400, detail="Invalid case number format")

    return sanitized


def sanitize_error_message(error: Exception) -> str:
    """
    Sanitize an error message for external display.

    Removes potentially sensitive information like file paths,
    stack traces, and internal details.
    """
    error_str = str(error)

    # Common patterns to sanitize
    sensitive_patterns = [
        (r"/home/[^/\s]+", "/home/***"),
        (r"/var/[^\s]+", "/var/***"),
        (r"password[=:]\s*\S+", "password=***"),
        (r"api[_-]?key[=:]\s*\S+", "api_key=***"),
        (r"token[=:]\s*\S+", "token=***"),
    ]

    import re
    for pattern, replacement in sensitive_patterns:
        error_str = re.sub(pattern, replacement, error_str, flags=re.IGNORECASE)

    # Truncate long messages
    if len(error_str) > 200:
        error_str = error_str[:200] + "..."

    return error_str


# =============================================================================
# Setup Function
# =============================================================================

def setup_security(app: FastAPI,
                   enable_rate_limiting: bool = True,
                   enable_auth: bool = None,
                   enable_security_headers: bool = True) -> None:
    """
    Configure security middleware for the FastAPI application.

    Args:
        app: FastAPI application instance
        enable_rate_limiting: Enable rate limiting middleware
        enable_auth: Enable authentication middleware (defaults to EVAA_AUTH_ENABLED env var)
        enable_security_headers: Enable security headers middleware
    """
    logger.info("Setting up security middleware")

    # Security headers should be added first (outermost layer)
    if enable_security_headers:
        app.add_middleware(SecurityHeadersMiddleware)
        logger.info("Security headers middleware enabled")

    # Rate limiting
    if enable_rate_limiting:
        app.add_middleware(
            RateLimitMiddleware,
            requests_per_window=RATE_LIMIT_REQUESTS,
            window_seconds=RATE_LIMIT_WINDOW_SECONDS,
        )
        logger.info(
            f"Rate limiting enabled: {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW_SECONDS}s"
        )

    # Authentication (if explicitly enabled or env var is true)
    auth_enabled = enable_auth if enable_auth is not None else AUTH_ENABLED
    if auth_enabled:
        app.add_middleware(AuthenticationMiddleware)
        logger.info("Authentication middleware enabled")
    else:
        logger.warning(
            "WARNING: Authentication is DISABLED. All endpoints are publicly accessible. "
            "Set EVAA_AUTH_ENABLED=true and EVAA_AUTH_TOKEN=<token> for production use."
        )
