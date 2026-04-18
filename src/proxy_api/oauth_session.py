"""
OAuth 2.0 session manager for Endpoint Central Cloud.

Handles token storage, refresh, and authentication for Zoho OAuth flow.
"""

import os
import json
import time
import logging
from typing import Dict, Optional
from pathlib import Path
from threading import Lock

import requests
from fastapi import HTTPException, status


logger = logging.getLogger(__name__)


class EndpointCentralOAuthSession:
    """
    Manages OAuth 2.0 tokens for Endpoint Central Cloud.

    Automatically refreshes access tokens when they expire using the refresh token.
    Stores tokens persistently to survive restarts.
    """

    # Zoho OAuth endpoints
    TOKEN_URL = "https://accounts.zoho.com/oauth/v2/token"

    # Token file location (persists across restarts)
    TOKEN_FILE = Path(os.getenv("HOME", "/tmp")) / ".evaa_ec_oauth_tokens.json"

    # Token lifetime buffer (refresh 5 minutes before expiry)
    TOKEN_BUFFER_SECONDS = 300

    def __init__(self):
        self._access_token: Optional[str] = None
        self._refresh_token: Optional[str] = None
        self._token_expiry: float = 0
        self._lock = Lock()

        # Load OAuth config from environment
        self.client_id = os.getenv("ENDPOINT_CENTRAL_CLIENT_ID", "")
        self.client_secret = os.getenv("ENDPOINT_CENTRAL_CLIENT_SECRET", "")
        self.base_url = (
            os.getenv("ENDPOINT_CENTRAL_CLOUD_URL") or
            "https://endpointcentral.manageengine.com"
        ).rstrip("/")

        # Load stored tokens if available
        self._load_tokens()

    def _load_tokens(self):
        """Load stored tokens from disk."""
        try:
            if self.TOKEN_FILE.exists():
                with open(self.TOKEN_FILE, "r") as f:
                    data = json.load(f)
                    self._refresh_token = data.get("refresh_token")
                    self._access_token = data.get("access_token")
                    self._token_expiry = data.get("expiry", 0)
                    logger.info("Loaded OAuth tokens from disk")
        except Exception as e:
            logger.warning(f"Could not load stored OAuth tokens: {e}")

    def _save_tokens(self):
        """Save tokens to disk for persistence."""
        try:
            self.TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
            # Write with restricted permissions from the start (no race window)
            fd = os.open(str(self.TOKEN_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({
                    "access_token": self._access_token,
                    "refresh_token": self._refresh_token,
                    "expiry": self._token_expiry,
                }, f)
            logger.debug("Saved OAuth tokens to disk")
        except Exception as e:
            logger.warning(f"Could not save OAuth tokens: {e}")

    def set_initial_tokens(self, access_token: str, refresh_token: str, expires_in: int = 3600):
        """
        Set initial OAuth tokens (called after first authorization).

        Args:
            access_token: Initial access token from OAuth flow
            refresh_token: Permanent refresh token
            expires_in: Token lifetime in seconds (default 1 hour)
        """
        with self._lock:
            self._access_token = access_token
            self._refresh_token = refresh_token
            self._token_expiry = time.time() + expires_in
            self._save_tokens()
            logger.info("Initial OAuth tokens set and saved")

    def _refresh_access_token(self) -> str:
        """
        Refresh the access token using the refresh token.

        Returns:
            New access token

        Raises:
            HTTPException: If refresh fails
        """
        if not self._refresh_token:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="No refresh token available. Run initial OAuth setup.",
            )

        if not self.client_id or not self.client_secret:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="ENDPOINT_CENTRAL_CLIENT_ID and CLIENT_SECRET must be configured",
            )

        logger.info("Refreshing OAuth access token...")

        try:
            response = requests.post(
                self.TOKEN_URL,
                data={
                    "refresh_token": self._refresh_token,
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "grant_type": "refresh_token",
                },
                timeout=30,
            )

            if response.status_code != 200:
                logger.error(f"Token refresh failed: {response.status_code} - {response.text}")
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"OAuth token refresh failed: {response.text[:200]}",
                )

            data = response.json()

            if "access_token" not in data:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Token refresh response missing access_token",
                )

            self._access_token = data["access_token"]
            expires_in = data.get("expires_in", 3600)
            self._token_expiry = time.time() + expires_in

            # Save the new tokens
            self._save_tokens()

            logger.info(f"OAuth token refreshed successfully (expires in {expires_in}s)")
            return self._access_token

        except requests.RequestException as e:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to connect to Zoho OAuth server: {str(e)}",
            )

    def get_access_token(self) -> str:
        """
        Get a valid access token, refreshing if needed.

        Returns:
            Valid access token

        Raises:
            HTTPException: If token cannot be obtained
        """
        with self._lock:
            current_time = time.time()

            # Check if token is still valid (with buffer)
            if self._access_token and current_time < (self._token_expiry - self.TOKEN_BUFFER_SECONDS):
                return self._access_token

            # Need to refresh
            return self._refresh_access_token()

    def get_headers(self) -> Dict[str, str]:
        """Get HTTP headers with valid OAuth access token."""
        token = self.get_access_token()
        return {
            "Authorization": f"Zoho-oauthtoken {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def get_base_url(self) -> str:
        """Get the Endpoint Central Cloud base URL."""
        if not self.base_url:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="ENDPOINT_CENTRAL_CLOUD_URL is not configured",
            )
        return self.base_url

    def invalidate(self):
        """Invalidate cached tokens (force refresh on next request)."""
        with self._lock:
            self._access_token = None
            self._token_expiry = 0
            logger.info("OAuth tokens invalidated")


# Global OAuth session manager
_oauth_session: Optional[EndpointCentralOAuthSession] = None


def get_oauth_session() -> EndpointCentralOAuthSession:
    """Get the global OAuth session manager (singleton)."""
    global _oauth_session
    if _oauth_session is None:
        _oauth_session = EndpointCentralOAuthSession()
    return _oauth_session
