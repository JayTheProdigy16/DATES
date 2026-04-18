"""
CrowdStrike Falcon integration tool for EVAA MDR System.

Provides READ-ONLY detection and host queries via the internal proxy API.
This tool queries CrowdStrike for threat context enrichment during ticket triage.

IMPORTANT: This is READ-ONLY integration. No remediation actions (isolate, contain)
are implemented. The system performs ANALYSIS ONLY per security requirements.
"""

import logging
import time
import requests
from typing import Dict, Any, List, Optional
from requests.exceptions import RequestException, Timeout, ConnectionError

from core.state_manager import StateManager, AgentState
from core import config


logger = logging.getLogger(__name__)


class CrowdStrikeTool:
    """CrowdStrike Falcon integration via the internal Proxy API (no CS keys in main app)."""

    MAX_RETRIES = 3
    RETRY_BACKOFF_BASE = 2  # Exponential backoff base in seconds

    def __init__(self):
        self.proxy_base_url = (config.PROXY_BASE_URL or "").rstrip("/")
        self.internal_token = config.PROXY_INTERNAL_TOKEN
        self.state_manager = StateManager()
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/json",
            "Content-Type": "application/json",
        })

    def _make_request_with_retry(self, method: str, url: str, **kwargs) -> requests.Response:
        """Make HTTP request with retry logic for transient failures."""
        last_exception = None
        kwargs.setdefault("timeout", 30)

        for attempt in range(self.MAX_RETRIES):
            try:
                response = self.session.request(method, url, **kwargs)
                if 400 <= response.status_code < 500:
                    return response
                if response.status_code >= 500:
                    raise RequestException(f"Server error: {response.status_code}")
                return response
            except (Timeout, ConnectionError, RequestException) as e:
                last_exception = e
                if attempt < self.MAX_RETRIES - 1:
                    wait_time = self.RETRY_BACKOFF_BASE ** attempt
                    logger.warning(
                        f"CrowdStrike request failed (attempt {attempt + 1}/{self.MAX_RETRIES}): {e}. "
                        f"Retrying in {wait_time}s..."
                    )
                    time.sleep(wait_time)

        raise last_exception

    def search_detections(
        self,
        ioc: Optional[str] = None,
        hostname: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        """
        Search for detections in CrowdStrike by IOC or hostname.

        READ-ONLY: Queries detections without taking any remediation actions.

        Args:
            ioc: IOC to search for (IP, domain, hash).
            hostname: Hostname to search detections for.
            limit: Maximum number of results (1-500).

        Returns:
            Dict with success, detections, total_count, message.
        """
        try:
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "searching_crowdstrike_detections",
                "ioc": ioc,
                "hostname": hostname,
            })

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "error": error_msg,
                    "message": error_msg,
                }

            proxy_url = f"{self.proxy_base_url}/v1/crowdstrike/detections/search"

            response = self._make_request_with_retry(
                "POST",
                proxy_url,
                headers={"X-Internal-Token": self.internal_token},
                json={
                    "ioc": ioc,
                    "hostname": hostname,
                    "limit": min(limit, 500),
                },
            )

            if response.status_code == 200:
                result = response.json()

                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "detection_search_completed",
                    "found": result.get("total_count", 0) > 0,
                })

                return result

            else:
                error_msg = f"CrowdStrike detection search failed: {response.status_code} - {response.text[:500]}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "error": error_msg,
                    "message": "CrowdStrike API request failed",
                }

        except Exception as e:
            error_msg = f"Unexpected error during detection search: {str(e)}"
            logger.error(error_msg)
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {
                "success": False,
                "error": error_msg,
                "message": "Detection search failed",
            }

    def get_host_info(self, hostname: str) -> Dict[str, Any]:
        """
        Get host information from CrowdStrike by hostname.

        READ-ONLY: Retrieves device details without taking any actions.

        Args:
            hostname: The hostname to look up.

        Returns:
            Dict with success, hostname, device_id, host_info, message.
        """
        try:
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "looking_up_crowdstrike_host",
                "hostname": hostname,
            })

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "hostname": hostname,
                    "error": error_msg,
                    "message": error_msg,
                }

            proxy_url = f"{self.proxy_base_url}/v1/crowdstrike/hosts/lookup"

            response = self._make_request_with_retry(
                "POST",
                proxy_url,
                headers={"X-Internal-Token": self.internal_token},
                json={"hostname": hostname},
            )

            if response.status_code == 200:
                result = response.json()

                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "host_lookup_completed",
                    "hostname": hostname,
                    "found": result.get("device_id") is not None,
                })

                return result

            else:
                error_msg = f"CrowdStrike host lookup failed: {response.status_code} - {response.text[:500]}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "hostname": hostname,
                    "error": error_msg,
                    "message": "CrowdStrike API request failed",
                }

        except Exception as e:
            error_msg = f"Unexpected error during host lookup: {str(e)}"
            logger.error(error_msg)
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {
                "success": False,
                "hostname": hostname,
                "error": error_msg,
                "message": "Host lookup failed",
            }

    def check_ioc(self, ioc: str, ioc_type: Optional[str] = None) -> Dict[str, Any]:
        """
        Search for IOC across all CrowdStrike endpoints.

        READ-ONLY: Searches for IOC presence without taking any actions.

        Args:
            ioc: IOC to search for (IP, domain, hash, email).
            ioc_type: Optional IOC type (ipv4, domain, md5, sha256, email).

        Returns:
            Dict with success, ioc, ioc_type, found, devices, message.
        """
        try:
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "checking_crowdstrike_ioc",
                "ioc": ioc,
            })

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "ioc": ioc,
                    "error": error_msg,
                    "message": error_msg,
                }

            proxy_url = f"{self.proxy_base_url}/v1/crowdstrike/iocs/check"

            response = self._make_request_with_retry(
                "POST",
                proxy_url,
                headers={"X-Internal-Token": self.internal_token},
                json={
                    "ioc": ioc,
                    "ioc_type": ioc_type,
                },
            )

            if response.status_code == 200:
                result = response.json()

                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "ioc_check_completed",
                    "ioc": ioc,
                    "found": result.get("found", False),
                })

                return result

            else:
                error_msg = f"CrowdStrike IOC check failed: {response.status_code} - {response.text[:500]}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "ioc": ioc,
                    "error": error_msg,
                    "message": "CrowdStrike API request failed",
                }

        except Exception as e:
            error_msg = f"Unexpected error during IOC check: {str(e)}"
            logger.error(error_msg)
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {
                "success": False,
                "ioc": ioc,
                "error": error_msg,
                "message": "IOC check failed",
            }

    def enrich_ticket_with_detections(self, ticket: Dict[str, Any]) -> Dict[str, Any]:
        """
        Enrich a ticket with CrowdStrike detection context.

        Searches for detections related to IOCs or hostname in the ticket.

        Args:
            ticket: The security ticket to enrich.

        Returns:
            Enrichment result with detection info and summary.
        """
        result = {
            "success": False,
            "detections_found": False,
            "detection_count": 0,
            "detections": [],
            "enrichment_summary": "",
        }

        # Extract hostname from ticket (if available)
        hostname = None
        details = ticket.get("details", "")
        # Simple extraction - could use LLM extraction for better accuracy
        import re
        hostname_match = re.search(r"hostname[:\s]+(\S+)", details, re.IGNORECASE)
        if hostname_match:
            hostname = hostname_match.group(1)

        # Search by hostname if found
        if hostname:
            detection_result = self.search_detections(hostname=hostname, limit=50)
            if detection_result.get("success") and detection_result.get("total_count", 0) > 0:
                result["success"] = True
                result["detections_found"] = True
                result["detection_count"] = detection_result["total_count"]
                result["detections"] = detection_result["detections"]
                result["enrichment_summary"] = (
                    f"Found {detection_result['total_count']} CrowdStrike detection(s) on {hostname}"
                )
                return result

        # If no hostname or no detections, could search by IOCs from ticket
        # (simplified for now - full implementation would extract and search all IOCs)

        result["enrichment_summary"] = "No CrowdStrike detections found for this ticket"
        return result

    def get_current_state(self) -> AgentState:
        """Get current state of the CrowdStrike tool."""
        return self.state_manager.get_current_state()

    def get_state_history(self) -> List[tuple]:
        """Get state transition history."""
        return self.state_manager.get_state_history()
