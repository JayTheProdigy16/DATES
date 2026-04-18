"""
ManageEngine Endpoint Central proxy routes.

Provides device lookup and management operations via the internal proxy.
The main EVAA app authenticates with X-Internal-Token; this proxy handles
Endpoint Central session-based authentication automatically.

API Reference: https://www.manageengine.com/products/desktop-central/api/
"""

import os
import base64
import time
import logging
from typing import Any, Dict, Optional
from threading import Lock

import requests
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from proxy_api.security import require_internal_token


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/endpoint-central", tags=["endpoint-central"])

# Detect deployment mode: cloud (OAuth) vs on-prem (session-based)
EC_DEPLOYMENT_MODE = os.getenv("ENDPOINT_CENTRAL_DEPLOYMENT", "onprem").lower()  # "cloud" or "onprem"


# =============================================================================
# Session Management - Token caching with auto-refresh
# =============================================================================

class EndpointCentralSession:
    """
    Manages Endpoint Central API session with automatic token refresh.

    Tokens expire after 1 hour, so we cache and refresh proactively.
    """

    def __init__(self):
        self._token: Optional[str] = None
        self._token_expiry: float = 0
        self._lock = Lock()
        # Refresh 5 minutes before expiry to avoid edge cases
        self._expiry_buffer = 300
        # Token lifetime is 1 hour (3600 seconds)
        self._token_lifetime = 3600

    def _get_config(self) -> Dict[str, str]:
        """Get Endpoint Central configuration from environment."""
        url = (os.getenv("ENDPOINT_CENTRAL_URL") or os.getenv("ENDPOINT_CENTRAL_API_URL", "")).rstrip("/")

        # Validate URL scheme to prevent SSRF credential exfiltration
        if url and not url.startswith(("https://", "http://")):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="ENDPOINT_CENTRAL_URL must use http or https scheme",
            )

        return {
            "url": url,
            "username": os.getenv("ENDPOINT_CENTRAL_USERNAME", ""),
            "password": os.getenv("ENDPOINT_CENTRAL_PASSWORD", ""),
            "auth_type": os.getenv("ENDPOINT_CENTRAL_AUTH_TYPE", "local_authentication"),
            "domain": os.getenv("ENDPOINT_CENTRAL_DOMAIN", ""),
        }

    def _authenticate(self, config: Dict[str, str]) -> str:
        """
        Authenticate with Endpoint Central and get a session token.

        Args:
            config: Configuration dict with url, username, password, etc.

        Returns:
            Authentication token string.

        Raises:
            HTTPException: If authentication fails.
        """
        auth_url = f"{config['url']}/api/1.4/desktop/authentication"

        # Password must be base64 encoded
        password_b64 = base64.b64encode(config["password"].encode()).decode()

        payload = {
            "username": config["username"],
            "password": password_b64,
            "auth_type": config["auth_type"],
        }

        # Add domain for AD authentication
        if config["auth_type"] == "ad_authentication" and config["domain"]:
            payload["domainName"] = config["domain"]

        logger.info(f"Authenticating to Endpoint Central at {config['url']}")

        try:
            response = requests.post(
                auth_url,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=30,
            )

            if response.status_code == 401:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Endpoint Central authentication failed - invalid credentials",
                )

            if response.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Endpoint Central authentication failed: {response.status_code} - {response.text[:500]}",
                )

            data = response.json()

            # Check for 2FA requirement (not supported in automated flow)
            if data.get("two_factor_enabled") or data.get("twoFactorEnabled"):
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Endpoint Central 2FA is enabled - automated authentication not supported. Disable 2FA for the service account.",
                )

            # Extract token from response
            # Response format: {"auth_data": {"auth_token": "xxx"}} or {"message_response": {"authtoken": "xxx"}}
            token = (
                data.get("auth_data", {}).get("auth_token") or
                data.get("auth_data", {}).get("authtoken") or
                data.get("message_response", {}).get("authtoken") or
                data.get("authtoken") or
                data.get("auth_token")
            )

            if not token:
                logger.error(f"No token in auth response: {data}")
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Endpoint Central authentication succeeded but no token returned",
                )

            logger.info("Endpoint Central authentication successful")
            return token

        except requests.RequestException as e:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Endpoint Central connection failed: {str(e)}",
            )

    def get_token(self) -> str:
        """
        Get a valid authentication token, refreshing if needed.

        Returns:
            Valid authentication token.

        Raises:
            HTTPException: If token cannot be obtained.
        """
        with self._lock:
            current_time = time.time()

            # Check if token is still valid (with buffer)
            if self._token and current_time < (self._token_expiry - self._expiry_buffer):
                return self._token

            # Need to authenticate
            config = self._get_config()

            if not config["url"]:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="ENDPOINT_CENTRAL_URL is not configured",
                )

            if not config["username"] or not config["password"]:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="ENDPOINT_CENTRAL_USERNAME and ENDPOINT_CENTRAL_PASSWORD must be configured",
                )

            self._token = self._authenticate(config)
            self._token_expiry = current_time + self._token_lifetime

            return self._token

    def get_headers(self) -> Dict[str, str]:
        """Get headers with valid authentication token."""
        token = self.get_token()
        return {
            "Authorization": token,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def get_base_url(self) -> str:
        """Get the Endpoint Central base URL."""
        url = (os.getenv("ENDPOINT_CENTRAL_URL") or os.getenv("ENDPOINT_CENTRAL_API_URL", "")).rstrip("/")
        if not url:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="ENDPOINT_CENTRAL_URL is not configured",
            )
        return url

    def invalidate(self):
        """Invalidate the cached token (force re-authentication)."""
        with self._lock:
            self._token = None
            self._token_expiry = 0


# Global session managers (choose based on deployment mode)
_session = EndpointCentralSession()  # On-prem session-based auth

# OAuth session for cloud (lazy-loaded)
_oauth_session = None

def _get_auth_headers_and_base_url() -> tuple[Dict[str, str], str]:
    """
    Get authentication headers and base URL based on deployment mode.

    Returns:
        Tuple of (headers_dict, base_url_string)

    Raises:
        HTTPException: If auth fails
    """
    global _oauth_session

    if EC_DEPLOYMENT_MODE == "cloud":
        # Use OAuth for cloud
        if _oauth_session is None:
            from proxy_api.oauth_session import get_oauth_session
            _oauth_session = get_oauth_session()

        headers = _oauth_session.get_headers()
        base_url = _oauth_session.get_base_url()
        return headers, base_url
    else:
        # Use session-based auth for on-prem
        headers = _session.get_headers()
        base_url = _session.get_base_url()
        return headers, base_url


# =============================================================================
# Request/Response Models
# =============================================================================

class DeviceLookupRequest(BaseModel):
    """Request model for device lookup."""
    hostname: str = Field(..., description="Hostname or device name to look up")
    include_software: bool = Field(default=False, description="Include installed software list")
    include_patches: bool = Field(default=True, description="Include patch status")


class DeviceLookupResponse(BaseModel):
    """Response model for device lookup."""
    success: bool
    hostname: str
    device_id: Optional[str] = None
    device_info: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


# =============================================================================
# API Endpoints
# =============================================================================

@router.post("/devices/lookup", dependencies=[Depends(require_internal_token)])
def lookup_device(request: DeviceLookupRequest) -> Dict[str, Any]:
    """
    Look up a device by hostname in Endpoint Central.

    The client provides only the hostname; the proxy handles authentication.

    Returns device info including:
    - Basic info: OS, domain, logged-in user
    - Security posture: patch status, agent status
    - Optionally: installed software
    """
    try:
        headers, base_url = _get_auth_headers_and_base_url()

        # Step 1: Search for device by hostname
        # Both Cloud and On-prem use /api/1.4/som/computers but with different param formats
        search_url = f"{base_url}/api/1.4/som/computers"

        if EC_DEPLOYMENT_MODE == "cloud":
            # Cloud API requires: searchtype, searchcolumn, searchvalue
            # Add pagelimit to increase results from default 25 to maximum 1000
            search_params = {
                "searchtype": "resources",
                "searchcolumn": "computername",
                "searchvalue": request.hostname,
                "pagelimit": "1000",  # Maximum allowed, default is 25
            }
        else:
            # On-prem API uses: searchValue, searchColumn
            search_params = {
                "searchValue": request.hostname,
                "searchColumn": "COMPUTER_NAME",
            }

        logger.debug(f"[SEARCH] URL: {search_url}, params: {search_params}")
        search_resp = requests.get(
            search_url,
            headers=headers,
            params=search_params,
            timeout=30,
        )
        logger.debug(f"[SEARCH] Response: status={search_resp.status_code}, content-type={search_resp.headers.get('content-type')}, body={search_resp.text[:200]}")

        # Handle auth errors - invalidate token and retry once
        if search_resp.status_code == 401:
            logger.warning("Token expired, re-authenticating...")
            if EC_DEPLOYMENT_MODE == "cloud":
                _oauth_session.invalidate()
            else:
                _session.invalidate()
            headers, base_url = _get_auth_headers_and_base_url()
            search_resp = requests.get(
                search_url,
                headers=headers,
                params=search_params,
                timeout=30,
            )

        if search_resp.status_code == 401:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Endpoint Central authentication failed after retry",
            )

        if search_resp.status_code == 404:
            return {
                "success": True,
                "hostname": request.hostname,
                "device_id": None,
                "device_info": None,
                "message": f"Device '{request.hostname}' not found in Endpoint Central",
            }

        if search_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Endpoint Central API error: {search_resp.status_code} - {search_resp.text[:500]}",
            )

        try:
            search_data = search_resp.json()
        except ValueError as e:
            logger.error(f"Failed to parse Endpoint Central search response: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Invalid JSON from Endpoint Central API: {str(e)}",
            )

        # Parse response - structure varies by API version
        computers = (
            search_data.get("computers") or
            search_data.get("message_response", {}).get("computers") or
            search_data.get("data", {}).get("computers") or
            search_data.get("computer_data") or
            []
        )

        # DEBUG: Log search results
        logger.debug(f"[SEARCH] Found {len(computers)} computers in search results")
        if computers:
            for idx, comp in enumerate(computers[:3]):  # Log first 3
                logger.debug(f"[SEARCH] Computer {idx+1} keys: {list(comp.keys())}")
                # Check all possible name fields
                for name_field in ['full_name', 'managedcomputer.friendly_name', 'COMPUTER_NAME',
                                  'computer_name', 'name', 'resource_name', 'computername',
                                  'device_name', 'hostname']:
                    if name_field in comp:
                        logger.debug(f"[SEARCH]   {name_field} = {comp.get(name_field)}")

        if not computers:
            return {
                "success": True,
                "hostname": request.hostname,
                "device_id": None,
                "device_info": None,
                "message": f"Device '{request.hostname}' not found in Endpoint Central",
            }

        # Find exact hostname match (case-insensitive)
        device = None
        for comp in computers:
            comp_name = (
                comp.get("full_name") or  # Cloud API
                comp.get("managedcomputer.friendly_name") or  # Cloud API alt
                comp.get("COMPUTER_NAME") or  # On-prem
                comp.get("computer_name") or
                comp.get("name") or
                comp.get("resource_name") or  # Fallback
                ""
            )
            if comp_name.lower() == request.hostname.lower():
                device = comp
                logger.debug(f"[SEARCH] Found exact match: {comp_name} (ID: {comp.get('resource_id')})")
                break

        # Only use device if exact match found (prevent false positives from fuzzy search)
        if device is None:
            if computers:
                first_result = computers[0].get('full_name') or computers[0].get('resource_name')
                logger.debug(f"[SEARCH] No exact match for '{request.hostname}'. Fuzzy search returned {len(computers)} results (first: {first_result}), but rejecting to avoid false positives")
            else:
                logger.debug(f"[SEARCH] No results for '{request.hostname}'")

            return {
                "success": True,
                "hostname": request.hostname,
                "device_id": None,
                "device_info": None,
                "message": f"Device '{request.hostname}' not found (exact match required)",
            }

        # Extract device ID for additional queries
        device_id = str(
            device.get("RESOURCE_ID") or
            device.get("resource_id") or
            device.get("computer_id") or
            device.get("id") or
            ""
        )

        # Build normalized device info
        device_info = _normalize_device_info(device)

        # Step 2: Get patch status if requested
        if request.include_patches and device_id:
            patch_info = _get_patch_status(base_url, headers, device_id)
            if patch_info:
                device_info["patch_status"] = patch_info

        # Step 3: Get installed software if requested
        if request.include_software and device_id:
            software_info = _get_installed_software(base_url, headers, device_id)
            if software_info:
                device_info["installed_software"] = software_info

        # Include the EC console URL so the main app can build evidence links
        # without needing direct access to EC credentials
        ec_console_url = base_url.rstrip("/")

        return {
            "success": True,
            "hostname": request.hostname,
            "device_id": device_id,
            "device_info": device_info,
            "ec_console_url": ec_console_url,
            "message": f"Device '{request.hostname}' found",
        }

    except HTTPException:
        raise
    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Endpoint Central request failed: {str(e)}",
        )
    except Exception as e:
        logger.exception("Unexpected error in device lookup")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Unexpected error: {str(e)}",
        )


def _normalize_device_info(device: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize device info from various API response formats.

    Handles both on-prem (uppercase/mixed-case fields) and Cloud (dot-notation keys).
    Cloud API uses keys like "managedcomputer.friendly_name" (not nested dicts).
    """
    def get_field(names: list) -> Any:
        """Get field value, checking multiple possible field names."""
        for name in names:
            # Direct field access (handles both nested dicts and dot-notation keys)
            if name in device and device[name] is not None and device[name] != "--":
                return device[name]
        return None

    # Extract hostname - Cloud uses full_name or managedcomputer.friendly_name
    hostname = get_field([
        # Cloud-specific (dot-notation keys, not nested)
        "full_name",
        "managedcomputer.friendly_name",
        "resource_name",
        # On-prem (uppercase keys)
        "COMPUTER_NAME",
        "computer_name",
        "name",
    ])

    # Extract agent status - Cloud uses numeric codes in managedcomputer.agent_status
    agent_status_raw = get_field([
        "managedcomputer.agent_status",
        "AGENT_STATUS",
        "agent_status",
        "status",
        "LIVE_STATUS",
        "computer_live_status",
    ])

    # Cloud agent_status is numeric: 32=online, 64=offline, etc.
    if isinstance(agent_status_raw, (int, str)) and str(agent_status_raw).isdigit():
        status_code = int(agent_status_raw)
        if status_code == 32:
            agent_status = "online"
        elif status_code == 64:
            agent_status = "offline"
        elif status_code == 1:
            agent_status = "managed"
        else:
            agent_status = f"status_{status_code}"
    else:
        agent_status = agent_status_raw

    # Extract last contact - Cloud uses agent_last_contact_time (epoch milliseconds)
    last_contact_raw = get_field([
        "agent_last_contact_time",
        "managedcomputer.agent_last_contact_time",
        "LAST_CONTACT_TIME",
        "last_contact_time",
        "last_seen",
        "LAST_SUCCESSFUL_SCAN",
    ])

    # Convert epoch milliseconds to ISO string for consistency
    last_contact = last_contact_raw
    if isinstance(last_contact_raw, (int, float)) and last_contact_raw > 1e12:
        # Epoch milliseconds
        try:
            from datetime import datetime
            last_contact = datetime.fromtimestamp(last_contact_raw / 1000).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OSError):
            pass
    elif isinstance(last_contact_raw, (int, float)) and last_contact_raw > 1e9:
        # Epoch seconds
        try:
            from datetime import datetime
            last_contact = datetime.fromtimestamp(last_contact_raw).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OSError):
            pass

    return {
        "hostname": hostname,
        "domain": get_field([
            "domain_netbios_name",
            "managedcomputer.domain_name",
            "DOMAIN_NAME",
            "domain_name",
            "domain",
        ]),
        "os_name": get_field([
            "os_name",
            "managedcomputer.os_name",
            "os_platform_name",
            "OS_NAME",
            "operating_system",
        ]),
        "os_version": get_field([
            "os_version",
            "managedcomputer.os_version",
            "OS_VERSION",
            "os_build",
        ]),
        "service_pack": get_field([
            "service_pack",
            "managedcomputer.service_pack",
            "SERVICE_PACK",
        ]),
        "logged_in_user": get_field([
            "agent_logged_on_users",
            "managedcomputer.logged_in_user",
            "managedcomputer.last_logged_in_user",
            "logged_in_user_name",
            "LOGGED_IN_USER",
            "logged_in_user",
            "last_user",
            "LAST_LOGGED_USER",
        ]),
        "ip_address": get_field([
            "ip_address",
            "managedcomputer.ip_address",
            "IP_ADDRESS",
            "ip",
        ]),
        "mac_address": get_field([
            "mac_address",
            "managedcomputer.mac_address",
            "MAC_ADDRESS",
            "mac",
        ]),
        "agent_version": get_field([
            "agent_version",
            "managedcomputer.agent_version",
            "AGENT_VERSION",
        ]),
        "agent_status": agent_status,
        "last_contact": last_contact,
        "branch_office": get_field([
            "branch_office_name",
            "managedcomputer.branch_office_name",
            "office",
            "BRANCH_OFFICE",
            "branch_office",
            "location",
            "BRANCH_OFFICE_NAME",
        ]),
        "manufacturer": get_field([
            "managedcomputer.manufacturer",
            "MANUFACTURER",
            "manufacturer",
        ]),
        "model": get_field([
            "managedcomputer.model",
            "MODEL",
            "model",
        ]),
        "serial_number": get_field([
            "managedcomputerextn.service_tag",
            "managedcomputer.serial_number",
            "SERIAL_NUMBER",
            "serial_number",
        ]),
        "is_server": get_field([
            "managedcomputer.is_server",
            "IS_SERVER",
            "is_server",
        ]) or False,
        "raw_data": device,  # Include raw data for debugging
    }


def _get_patch_status(base_url: str, headers: Dict[str, str], device_id: str) -> Optional[Dict[str, Any]]:
    """Get patch status for a device."""
    try:
        # Use /api/1.4/patch/systemreport for both Cloud and On-prem
        patch_url = f"{base_url}/api/1.4/patch/systemreport"
        params = {"resid": device_id}

        logger.debug(f"[PATCH] Requesting from: {patch_url} with params={params}")
        resp = requests.get(patch_url, headers=headers, params=params, timeout=30)
        logger.debug(f"[PATCH] Response: status={resp.status_code}, content-type={resp.headers.get('content-type')}, body_start={resp.text[:100]}")

        if resp.status_code != 200:
            logger.warning(f"Patch status unavailable: {resp.status_code} - {resp.text[:200]}")
            return None

        try:
            patch_data = resp.json()
        except ValueError as e:
            logger.warning(f"Patch response not JSON: {resp.text[:200]}")
            return None

        # Parse patch info
        patches = (
            patch_data.get("message_response", {}).get("systemreport") or
            patch_data.get("patches") or
            patch_data.get("message_response", {}).get("patches") or
            patch_data.get("data", {}).get("patches") or
            patch_data.get("patch_data") or
            []
        )

        missing_critical = 0
        missing_security = 0
        missing_total = 0
        installed_total = 0

        for patch in patches:
            patch_status = (patch.get("STATUS") or patch.get("status") or patch.get("PATCH_STATUS") or "").lower()
            patch_type = (patch.get("PATCH_TYPE") or patch.get("patch_type") or "").lower()
            severity = (patch.get("SEVERITY") or patch.get("severity") or "").lower()

            if patch_status in ["missing", "not installed", "applicable", "not_installed"]:
                missing_total += 1
                if severity == "critical":
                    missing_critical += 1
                elif patch_type == "security" or severity in ["important", "high"]:
                    missing_security += 1
            elif patch_status in ["installed", "applied"]:
                installed_total += 1

        return {
            "missing_critical": missing_critical,
            "missing_security": missing_security,
            "missing_total": missing_total,
            "installed_total": installed_total,
            "compliance_status": "compliant" if missing_critical == 0 else "non-compliant",
            "security_posture": _assess_patch_posture(missing_critical, missing_security),
        }

    except Exception as e:
        logger.warning(f"Error getting patch status: {e}")
        return None


def _get_installed_software(base_url: str, headers: Dict[str, str], device_id: str) -> Optional[list]:
    """Get installed software list for a device."""
    try:
        # Both Cloud and On-prem use /api/1.4/inventory/installedsoftware
        software_url = f"{base_url}/api/1.4/inventory/installedsoftware"
        params = {"resid": device_id}

        logger.debug(f"[SOFTWARE] Requesting from: {software_url} with params={params}")
        resp = requests.get(software_url, headers=headers, params=params, timeout=30)
        logger.debug(f"[SOFTWARE] Response: status={resp.status_code}, content-type={resp.headers.get('content-type')}, body_start={resp.text[:100]}")

        if resp.status_code != 200:
            logger.warning(f"Software list unavailable: {resp.status_code} - {resp.text[:200]}")
            return None

        try:
            software_data = resp.json()
        except ValueError as e:
            logger.warning(f"Software response not JSON: {resp.text[:200]}")
            return None

        software_list = (
            software_data.get("message_response", {}).get("installedsoftware") or
            software_data.get("software") or
            software_data.get("message_response", {}).get("software") or
            software_data.get("data", {}).get("software") or
            software_data.get("software_data") or
            []
        )

        # Return simplified software list
        return [
            {
                "name": sw.get("SOFTWARE_NAME") or sw.get("software_name") or sw.get("name"),
                "version": sw.get("VERSION") or sw.get("version") or sw.get("SOFTWARE_VERSION"),
                "vendor": sw.get("MANUFACTURER") or sw.get("vendor") or sw.get("VENDOR"),
            }
            for sw in software_list[:50]  # Limit to 50 entries
        ]

    except Exception as e:
        logger.warning(f"Error getting software list: {e}")
        return None


def _assess_patch_posture(missing_critical: int, missing_security: int) -> str:
    """Assess security posture based on patch status."""
    if missing_critical > 0:
        return "HIGH_RISK"
    elif missing_security > 5:
        return "MEDIUM_RISK"
    elif missing_security > 0:
        return "LOW_RISK"
    else:
        return "SECURE"


@router.get("/health", dependencies=[Depends(require_internal_token)])
def health_check() -> Dict[str, Any]:
    """Health check for Endpoint Central integration."""
    url = os.getenv("ENDPOINT_CENTRAL_URL") or os.getenv("ENDPOINT_CENTRAL_API_URL")
    username = os.getenv("ENDPOINT_CENTRAL_USERNAME")

    return {
        "status": "configured" if (url and username) else "unconfigured",
        "configured": bool(url and username),
    }


@router.post("/auth/test", dependencies=[Depends(require_internal_token)])
def test_authentication() -> Dict[str, Any]:
    """Test Endpoint Central authentication."""
    try:
        if EC_DEPLOYMENT_MODE == "cloud":
            # Test OAuth
            _oauth_session.invalidate()
            token = _oauth_session.get_access_token()
        else:
            # Test session-based
            _session.invalidate()
            token = _session.get_token()

        return {
            "success": True,
            "message": "Authentication successful",
            "deployment_mode": EC_DEPLOYMENT_MODE,
        }
    except HTTPException as e:
        return {
            "success": False,
            "message": str(e.detail),
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Unexpected error: {str(e)}",
        }


class OAuthSetupRequest(BaseModel):
    """Request model for OAuth initial setup."""
    authorization_code: str = Field(..., description="Authorization code from Zoho OAuth consent")


@router.post("/oauth/setup", dependencies=[Depends(require_internal_token)])
def oauth_setup(request: OAuthSetupRequest) -> Dict[str, Any]:
    """
    Initialize OAuth tokens using authorization code (cloud deployment only).

    This is a one-time setup step after obtaining the authorization code from Zoho.

    Steps to get the authorization code:
    1. Go to https://api-console.zoho.com
    2. Select your Self Client
    3. Click 'Generate Code'
    4. Enter scopes: DesktopCentral.computers.READ,DesktopCentral.patches.READ,DesktopCentral.software.READ
    5. Copy the authorization code
    6. Call this endpoint with the code

    Returns:
        Success status and token info
    """
    if EC_DEPLOYMENT_MODE != "cloud":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OAuth setup is only for cloud deployment. Set ENDPOINT_CENTRAL_DEPLOYMENT=cloud",
        )

    global _oauth_session
    if _oauth_session is None:
        from proxy_api.oauth_session import get_oauth_session
        _oauth_session = get_oauth_session()

    client_id = os.getenv("ENDPOINT_CENTRAL_CLIENT_ID")
    client_secret = os.getenv("ENDPOINT_CENTRAL_CLIENT_SECRET")

    if not client_id or not client_secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="ENDPOINT_CENTRAL_CLIENT_ID and CLIENT_SECRET must be configured",
        )

    try:
        # Exchange authorization code for tokens
        logger.info("Exchanging authorization code for OAuth tokens...")
        response = requests.post(
            "https://accounts.zoho.com/oauth/v2/token",
            data={
                "code": request.authorization_code,
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "authorization_code",
            },
            timeout=30,
        )

        if response.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"OAuth token exchange failed: {response.status_code} - {response.text[:200]}",
            )

        try:
            data = response.json()
        except ValueError as e:
            logger.error(f"Failed to parse OAuth token response: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Invalid JSON from OAuth token exchange: {str(e)}",
            )

        if "access_token" not in data or "refresh_token" not in data:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="OAuth response missing required tokens",
            )

        # Store the tokens
        _oauth_session.set_initial_tokens(
            access_token=data["access_token"],
            refresh_token=data["refresh_token"],
            expires_in=data.get("expires_in", 3600),
        )

        logger.info("OAuth setup complete - tokens stored successfully")

        return {
            "success": True,
            "message": "OAuth tokens configured successfully",
            "expires_in": data.get("expires_in", 3600),
        }

    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to connect to Zoho OAuth server: {str(e)}",
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Unexpected error during OAuth setup")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Unexpected error: {str(e)}",
        )
