"""
CrowdStrike Falcon API proxy routes.

Provides read-only detection and host queries via the internal proxy.
The main EVAA app authenticates with X-Internal-Token; this proxy handles
CrowdStrike OAuth 2.0 client credentials authentication automatically.

API Reference: https://falcon.crowdstrike.com/documentation/
"""

import os
import time
import json
import logging
from typing import Any, Dict, Optional, List
from threading import Lock

import requests
from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel, Field

from proxy_api.security import require_internal_token


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/crowdstrike", tags=["crowdstrike"])

# CrowdStrike cloud regions
CLOUD_REGIONS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}


# =============================================================================
# OAuth 2.0 Token Management - Client Credentials Flow
# =============================================================================

class CrowdStrikeSession:
    """
    Manages CrowdStrike Falcon API OAuth 2.0 authentication with automatic token refresh.

    Uses client credentials flow (client_id + client_secret).
    Tokens expire after 30 minutes, so we cache and refresh proactively.
    """

    def __init__(self):
        self._access_token: Optional[str] = None
        self._token_expiry: float = 0
        self._lock = Lock()
        # Refresh 5 minutes before expiry to avoid edge cases
        self._expiry_buffer = 300
        # Token lifetime is 30 minutes (1800 seconds) per CrowdStrike docs
        self._token_lifetime = 1800

    def _get_config(self) -> Dict[str, str]:
        """Get CrowdStrike configuration from environment."""
        client_id = os.getenv("CROWDSTRIKE_CLIENT_ID", "")
        client_secret = os.getenv("CROWDSTRIKE_CLIENT_SECRET", "")
        cloud = os.getenv("CROWDSTRIKE_CLOUD", "us-1")

        if cloud not in CLOUD_REGIONS:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Invalid CROWDSTRIKE_CLOUD '{cloud}'. Must be one of: {', '.join(CLOUD_REGIONS.keys())}",
            )

        base_url = CLOUD_REGIONS[cloud]

        return {
            "client_id": client_id,
            "client_secret": client_secret,
            "base_url": base_url,
            "cloud": cloud,
        }

    def _authenticate(self, config: Dict[str, str]) -> str:
        """
        Authenticate with CrowdStrike and get an OAuth 2.0 access token.

        Args:
            config: Configuration dict with client_id, client_secret, base_url.

        Returns:
            Access token string.

        Raises:
            HTTPException: If authentication fails.
        """
        auth_url = f"{config['base_url']}/oauth2/token"

        logger.info(f"Authenticating to CrowdStrike Falcon ({config['cloud']})")

        try:
            response = requests.post(
                auth_url,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                data={
                    "client_id": config["client_id"],
                    "client_secret": config["client_secret"],
                    "grant_type": "client_credentials",
                },
                timeout=30,
            )

            if response.status_code == 401:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="CrowdStrike authentication failed - invalid client credentials",
                )

            if response.status_code != 201 and response.status_code != 200:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"CrowdStrike authentication failed: {response.status_code} - {response.text[:500]}",
                )

            try:
                data = response.json()
            except (json.JSONDecodeError, ValueError) as e:
                logger.error(f"Failed to parse CrowdStrike auth response: {e}")
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Invalid JSON from CrowdStrike auth: {str(e)}",
                )

            access_token = data.get("access_token")
            if not access_token:
                logger.error(f"No access_token in auth response: {data}")
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="CrowdStrike authentication succeeded but no access token returned",
                )

            # Use actual expires_in from response, fallback to 30 minutes
            self._token_lifetime = data.get("expires_in", 1800)

            logger.info("CrowdStrike Falcon authentication successful")
            return access_token

        except requests.RequestException as e:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"CrowdStrike connection failed: {str(e)}",
            )

    def get_access_token(self) -> str:
        """
        Get a valid OAuth 2.0 access token, refreshing if needed.

        Returns:
            Valid access token.

        Raises:
            HTTPException: If token cannot be obtained.
        """
        with self._lock:
            current_time = time.time()

            # Check if token is still valid (with buffer)
            if self._access_token and current_time < (self._token_expiry - self._expiry_buffer):
                return self._access_token

            # Need to authenticate
            config = self._get_config()

            if not config["client_id"] or not config["client_secret"]:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="CROWDSTRIKE_CLIENT_ID and CROWDSTRIKE_CLIENT_SECRET must be configured",
                )

            self._access_token = self._authenticate(config)
            self._token_expiry = current_time + self._token_lifetime

            return self._access_token

    def get_headers(self) -> Dict[str, str]:
        """Get headers with valid OAuth 2.0 bearer token."""
        token = self.get_access_token()
        return {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def get_base_url(self) -> str:
        """Get the CrowdStrike Falcon base URL for the configured cloud."""
        config = self._get_config()
        return config["base_url"]

    def invalidate(self):
        """Invalidate the cached token (force re-authentication)."""
        with self._lock:
            self._access_token = None
            self._token_expiry = 0


# Global session manager
_session = CrowdStrikeSession()


# =============================================================================
# Request/Response Models
# =============================================================================

class DetectionSearchRequest(BaseModel):
    """Request model for detection search."""
    ioc: Optional[str] = Field(None, description="IOC to search for (IP, domain, hash)")
    hostname: Optional[str] = Field(None, description="Hostname to search detections for")
    limit: int = Field(default=100, ge=1, le=500, description="Maximum number of results")


class HostInfoRequest(BaseModel):
    """Request model for host info lookup."""
    hostname: str = Field(..., description="Hostname to look up")


class IOCSearchRequest(BaseModel):
    """Request model for IOC search."""
    ioc: str = Field(..., description="IOC to search for (IP, domain, hash, email)")
    ioc_type: Optional[str] = Field(None, description="IOC type: ipv4, domain, md5, sha256, email")


# =============================================================================
# API Endpoints - READ-ONLY operations
# =============================================================================

@router.post("/detections/search", dependencies=[Depends(require_internal_token)])
def search_detections(request: DetectionSearchRequest) -> Dict[str, Any]:
    """
    Search for detections by IOC or hostname.

    READ-ONLY: Queries detections without taking any remediation actions.

    The client provides search criteria; the proxy handles authentication.

    Returns:
    - List of detections matching criteria
    - Severity, status, and behavior details
    """
    try:
        headers = _session.get_headers()
        base_url = _session.get_base_url()

        # Build filter query
        filters = []
        if request.ioc:
            # Escape single quotes in IOC value to prevent FQL injection
            safe_ioc = request.ioc.replace("'", "\\'")
            ioc_filter = f"(behaviors.ioc_value:'{safe_ioc}' OR behaviors.sha256:'{safe_ioc}' OR behaviors.md5:'{safe_ioc}')"
            filters.append(ioc_filter)

        if request.hostname:
            safe_hostname = request.hostname.replace("'", "\\'")
            filters.append(f"device.hostname:'{safe_hostname}'")

        if not filters:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="At least one search criterion (ioc or hostname) must be provided",
            )

        filter_query = "+".join(filters)

        # Step 1: Query detection IDs (lightweight query)
        ids_url = f"{base_url}/detects/queries/detects/v1"
        params = {
            "filter": filter_query,
            "limit": request.limit,
            "sort": "first_behavior|desc",  # Most recent first
        }

        ids_resp = _make_request_with_retry("GET", ids_url, headers=headers, params=params)

        if ids_resp.status_code == 401:
            # Token expired, retry once
            logger.warning("CrowdStrike token expired, re-authenticating...")
            _session.invalidate()
            headers = _session.get_headers()
            ids_resp = _make_request_with_retry("GET", ids_url, headers=headers, params=params)

        if ids_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"CrowdStrike detection query failed: {ids_resp.status_code} - {ids_resp.text[:500]}",
            )

        try:
            ids_data = ids_resp.json()
        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Failed to parse CrowdStrike detection IDs response: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Invalid JSON from CrowdStrike API: {str(e)}",
            )
        detection_ids = ids_data.get("resources", [])

        if not detection_ids:
            return {
                "success": True,
                "detections": [],
                "total_count": 0,
                "message": "No detections found matching criteria",
            }

        # Step 2: Get full detection details
        details_url = f"{base_url}/detects/entities/summaries/GET/v1"
        details_resp = _make_request_with_retry(
            "POST",
            details_url,
            headers=headers,
            json={"ids": detection_ids},
        )

        if details_resp.status_code != 200:
            logger.warning(f"Failed to get detection details: {details_resp.status_code}")
            # Return IDs even if details fail
            return {
                "success": True,
                "detections": [{"detection_id": did} for did in detection_ids],
                "total_count": len(detection_ids),
                "message": "Detection IDs found but details unavailable",
            }

        try:
            details_data = details_resp.json()
        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Failed to parse CrowdStrike detection details response: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Invalid JSON from CrowdStrike API: {str(e)}",
            )
        detections = details_data.get("resources", [])

        # Normalize detection data for EVAA
        normalized = []
        for det in detections:
            normalized.append({
                "detection_id": det.get("detection_id"),
                "hostname": det.get("device", {}).get("hostname"),
                "device_id": det.get("device", {}).get("device_id"),
                "severity": det.get("max_severity_displayname"),
                "status": det.get("status"),
                "first_behavior": det.get("first_behavior"),
                "last_behavior": det.get("last_behavior"),
                "behaviors": [
                    {
                        "tactic": b.get("tactic"),
                        "technique": b.get("technique"),
                        "scenario": b.get("scenario"),
                        "ioc_value": b.get("ioc_value"),
                        "cmdline": b.get("cmdline"),
                        "filename": b.get("filename"),
                        "sha256": b.get("sha256"),
                        "md5": b.get("md5"),
                    }
                    for b in det.get("behaviors", [])[:5]  # Limit to first 5 behaviors
                ],
            })

        return {
            "success": True,
            "detections": normalized,
            "total_count": len(normalized),
            "message": f"Found {len(normalized)} detection(s)",
        }

    except HTTPException:
        raise
    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"CrowdStrike request failed: {str(e)}",
        )
    except Exception as e:
        logger.exception("Unexpected error in detection search")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Unexpected error: {str(e)}",
        )


@router.post("/hosts/lookup", dependencies=[Depends(require_internal_token)])
def get_host_info(request: HostInfoRequest) -> Dict[str, Any]:
    """
    Get host information by hostname.

    READ-ONLY: Retrieves device details without taking any actions.

    Returns:
    - Device ID and platform info
    - Agent version and status
    - Last seen timestamp
    - Network information
    """
    try:
        headers = _session.get_headers()
        base_url = _session.get_base_url()

        # Step 1: Query device IDs by hostname
        ids_url = f"{base_url}/devices/queries/devices/v1"
        params = {
            "filter": f"hostname:'{request.hostname}'",
            "limit": 10,
        }

        ids_resp = _make_request_with_retry("GET", ids_url, headers=headers, params=params)

        if ids_resp.status_code == 401:
            logger.warning("CrowdStrike token expired, re-authenticating...")
            _session.invalidate()
            headers = _session.get_headers()
            ids_resp = _make_request_with_retry("GET", ids_url, headers=headers, params=params)

        if ids_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"CrowdStrike host query failed: {ids_resp.status_code} - {ids_resp.text[:500]}",
            )

        try:
            ids_data = ids_resp.json()
        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Failed to parse CrowdStrike host IDs response: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Invalid JSON from CrowdStrike API: {str(e)}",
            )
        device_ids = ids_data.get("resources", [])

        if not device_ids:
            return {
                "success": True,
                "hostname": request.hostname,
                "device_id": None,
                "host_info": None,
                "message": f"Host '{request.hostname}' not found in CrowdStrike",
            }

        # Step 2: Get device details
        details_url = f"{base_url}/devices/entities/devices/v2"
        details_resp = _make_request_with_retry(
            "GET",
            details_url,
            headers=headers,
            params={"ids": device_ids},
        )

        if details_resp.status_code != 200:
            logger.warning(f"Failed to get host details: {details_resp.status_code}")
            return {
                "success": True,
                "hostname": request.hostname,
                "device_id": device_ids[0],
                "host_info": None,
                "message": "Device found but details unavailable",
            }

        try:
            details_data = details_resp.json()
        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Failed to parse CrowdStrike host details response: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Invalid JSON from CrowdStrike API: {str(e)}",
            )
        devices = details_data.get("resources", [])

        if not devices:
            return {
                "success": True,
                "hostname": request.hostname,
                "device_id": device_ids[0],
                "host_info": None,
                "message": "Device found but no details returned",
            }

        # Use first device (exact match should be first)
        device = devices[0]

        host_info = {
            "hostname": device.get("hostname"),
            "device_id": device.get("device_id"),
            "platform": device.get("platform_name"),
            "os_version": device.get("os_version"),
            "agent_version": device.get("agent_version"),
            "status": device.get("status"),
            "last_seen": device.get("last_seen"),
            "first_seen": device.get("first_seen"),
            "local_ip": device.get("local_ip"),
            "external_ip": device.get("external_ip"),
            "mac_address": device.get("mac_address"),
            "machine_domain": device.get("machine_domain"),
            "ou": device.get("ou"),
            "reduced_functionality_mode": device.get("reduced_functionality_mode"),
        }

        return {
            "success": True,
            "hostname": request.hostname,
            "device_id": device.get("device_id"),
            "host_info": host_info,
            "message": f"Host '{request.hostname}' found",
        }

    except HTTPException:
        raise
    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"CrowdStrike request failed: {str(e)}",
        )
    except Exception as e:
        logger.exception("Unexpected error in host lookup")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Unexpected error: {str(e)}",
        )


@router.post("/iocs/check", dependencies=[Depends(require_internal_token)])
def check_ioc(request: IOCSearchRequest) -> Dict[str, Any]:
    """
    Search for IOC across all endpoints.

    READ-ONLY: Searches for IOC presence without taking any actions.

    Returns:
    - List of devices where IOC was observed
    - Detection context and timestamps
    """
    try:
        headers = _session.get_headers()
        base_url = _session.get_base_url()

        # Auto-detect IOC type if not provided
        ioc_type = request.ioc_type
        if not ioc_type:
            ioc_type = _detect_ioc_type(request.ioc)

        # Build appropriate filter based on IOC type
        if ioc_type == "ipv4":
            filter_query = f"behaviors.ioc_value:'{request.ioc}' OR device.local_ip:'{request.ioc}' OR device.external_ip:'{request.ioc}'"
        elif ioc_type == "domain":
            filter_query = f"behaviors.domain:'{request.ioc}' OR behaviors.ioc_value:'{request.ioc}'"
        elif ioc_type in ["md5", "sha256"]:
            filter_query = f"behaviors.{ioc_type}:'{request.ioc}' OR behaviors.ioc_value:'{request.ioc}'"
        else:
            # Generic search
            filter_query = f"behaviors.ioc_value:'{request.ioc}'"

        # Search detections
        ids_url = f"{base_url}/detects/queries/detects/v1"
        params = {
            "filter": filter_query,
            "limit": 100,
            "sort": "first_behavior|desc",
        }

        ids_resp = _make_request_with_retry("GET", ids_url, headers=headers, params=params)

        if ids_resp.status_code == 401:
            logger.warning("CrowdStrike token expired, re-authenticating...")
            _session.invalidate()
            headers = _session.get_headers()
            ids_resp = _make_request_with_retry("GET", ids_url, headers=headers, params=params)

        if ids_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"CrowdStrike IOC search failed: {ids_resp.status_code} - {ids_resp.text[:500]}",
            )

        try:
            ids_data = ids_resp.json()
        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Failed to parse CrowdStrike IOC search response: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Invalid JSON from CrowdStrike API: {str(e)}",
            )
        detection_ids = ids_data.get("resources", [])

        if not detection_ids:
            return {
                "success": True,
                "ioc": request.ioc,
                "ioc_type": ioc_type,
                "found": False,
                "devices": [],
                "message": f"IOC '{request.ioc}' not found in CrowdStrike detections",
            }

        # Get detection details (up to 100)
        details_url = f"{base_url}/detects/entities/summaries/GET/v1"
        details_resp = _make_request_with_retry(
            "POST",
            details_url,
            headers=headers,
            json={"ids": detection_ids[:100]},
        )

        if details_resp.status_code != 200:
            logger.warning(f"Failed to get detection details: {details_resp.status_code}")
            return {
                "success": True,
                "ioc": request.ioc,
                "ioc_type": ioc_type,
                "found": True,
                "devices": [],
                "message": f"IOC found in {len(detection_ids)} detection(s) but details unavailable",
            }

        try:
            details_data = details_resp.json()
        except (json.JSONDecodeError, ValueError) as e:
            logger.error(f"Failed to parse CrowdStrike IOC details response: {e}")
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Invalid JSON from CrowdStrike API: {str(e)}",
            )
        detections = details_data.get("resources", [])

        # Extract unique devices where IOC was seen
        devices_map = {}
        for det in detections:
            device = det.get("device", {})
            hostname = device.get("hostname")
            if hostname and hostname not in devices_map:
                devices_map[hostname] = {
                    "hostname": hostname,
                    "device_id": device.get("device_id"),
                    "detection_count": 0,
                    "first_seen": det.get("first_behavior"),
                    "last_seen": det.get("last_behavior"),
                    "max_severity": det.get("max_severity_displayname"),
                }
            if hostname:
                devices_map[hostname]["detection_count"] += 1

        devices_list = list(devices_map.values())

        return {
            "success": True,
            "ioc": request.ioc,
            "ioc_type": ioc_type,
            "found": True,
            "devices": devices_list,
            "total_devices": len(devices_list),
            "total_detections": len(detections),
            "message": f"IOC '{request.ioc}' found on {len(devices_list)} device(s)",
        }

    except HTTPException:
        raise
    except requests.RequestException as e:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"CrowdStrike request failed: {str(e)}",
        )
    except Exception as e:
        logger.exception("Unexpected error in IOC search")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Unexpected error: {str(e)}",
        )


@router.get("/health", dependencies=[Depends(require_internal_token)])
def health_check() -> Dict[str, Any]:
    """Health check for CrowdStrike integration."""
    client_id = os.getenv("CROWDSTRIKE_CLIENT_ID")
    client_secret = os.getenv("CROWDSTRIKE_CLIENT_SECRET")
    cloud = os.getenv("CROWDSTRIKE_CLOUD", "us-1")

    return {
        "status": "configured" if (client_id and client_secret) else "unconfigured",
        "configured": bool(client_id and client_secret),
        "cloud": cloud,
    }


@router.post("/auth/test", dependencies=[Depends(require_internal_token)])
def test_authentication() -> Dict[str, Any]:
    """Test CrowdStrike Falcon authentication."""
    try:
        _session.invalidate()
        token = _session.get_access_token()
        cloud = os.getenv("CROWDSTRIKE_CLOUD", "us-1")

        return {
            "success": True,
            "message": "CrowdStrike authentication successful",
            "cloud": cloud,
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


# =============================================================================
# Helper Functions
# =============================================================================

def _make_request_with_retry(method: str, url: str, headers: Dict[str, str], **kwargs) -> requests.Response:
    """Make HTTP request with single retry on connection errors."""
    try:
        kwargs.setdefault("timeout", 30)
        return requests.request(method, url, headers=headers, **kwargs)
    except requests.RequestException as e:
        logger.warning(f"Request failed, retrying once: {e}")
        time.sleep(1)
        return requests.request(method, url, headers=headers, **kwargs)


def _detect_ioc_type(ioc: str) -> str:
    """Auto-detect IOC type from value."""
    import re

    # MD5
    if re.match(r"^[a-fA-F0-9]{32}$", ioc):
        return "md5"
    # SHA256
    if re.match(r"^[a-fA-F0-9]{64}$", ioc):
        return "sha256"
    # IPv4
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", ioc):
        return "ipv4"
    # Email
    if "@" in ioc:
        return "email"
    # Domain (basic check)
    if "." in ioc and not ioc.replace(".", "").replace("-", "").isalnum() is False:
        return "domain"

    return "unknown"
