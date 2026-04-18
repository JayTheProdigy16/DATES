"""
ManageEngine Endpoint Central integration tool for EVAA MDR System.

Provides device lookup and context enrichment via the internal proxy API.
"""

import logging
import time
import asyncio
import requests
import httpx
from typing import Dict, Any, List, Optional
from datetime import datetime
from requests.exceptions import RequestException, Timeout, ConnectionError

from core.state_manager import StateManager, AgentState
from core import config
from utils.llm_extraction import get_extractor


logger = logging.getLogger(__name__)


class EndpointCentralTool:
    """Endpoint Central integration via the internal Proxy API (no EC keys in the main app)."""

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
        # Cache for device lookups (avoid repeated API calls)
        self._device_cache: Dict[str, Dict[str, Any]] = {}
        self._cache_ttl = 300  # 5 minutes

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
                        f"Endpoint Central request failed (attempt {attempt + 1}/{self.MAX_RETRIES}): {e}. "
                        f"Retrying in {wait_time}s..."
                    )
                    time.sleep(wait_time)

        raise last_exception

    def lookup_device(self, hostname: str, include_software: bool = False) -> Dict[str, Any]:
        """Look up a device by hostname in Endpoint Central.

        Args:
            hostname: The hostname or device name to look up.
            include_software: Whether to include installed software list.

        Returns:
            Dict with success, hostname, device_id, device_info, message.
        """
        try:
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "looking_up_device",
                "hostname": hostname,
            })

            # Check cache first
            cache_key = hostname.lower()
            if cache_key in self._device_cache:
                cached = self._device_cache[cache_key]
                if (datetime.now().timestamp() - cached.get("_cached_at", 0)) < self._cache_ttl:
                    logger.debug(f"Using cached device info for {hostname}")
                    return cached

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "hostname": hostname,
                    "error": error_msg,
                    "message": error_msg,
                }

            proxy_url = f"{self.proxy_base_url}/v1/endpoint-central/devices/lookup"

            response = self._make_request_with_retry(
                "POST",
                proxy_url,
                headers={"X-Internal-Token": self.internal_token},
                json={
                    "hostname": hostname,
                    "include_software": include_software,
                    "include_patches": True,
                },
            )

            if response.status_code == 200:
                result = response.json()

                # Cache the result
                result["_cached_at"] = datetime.now().timestamp()
                self._device_cache[cache_key] = result

                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "device_lookup_completed",
                    "hostname": hostname,
                    "found": result.get("device_id") is not None,
                })

                return result

            else:
                error_msg = f"Endpoint Central lookup failed: {response.status_code} - {response.text[:500]}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "hostname": hostname,
                    "error": error_msg,
                    "message": "Endpoint Central API request failed",
                }

        except Exception as e:
            error_msg = f"Unexpected error during device lookup: {str(e)}"
            logger.error(error_msg)
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {
                "success": False,
                "hostname": hostname,
                "error": error_msg,
                "message": "Device lookup failed",
            }

    def extract_hostname_from_ticket(self, ticket: Dict[str, Any]) -> Optional[str]:
        """Extract hostname from ticket details using LLM-based intelligent extraction.

        Uses LLM to understand context and distinguish between actual hostnames and
        false positives like service names, file paths, hash labels, etc.

        Args:
            ticket: The ticket dictionary with title, details, etc.

        Returns:
            Extracted hostname or None if not found.
        """
        try:
            extractor = get_extractor()
            hostname = extractor.extract_hostname(ticket)

            if hostname:
                logger.info(f"[LLM] Extracted hostname from ticket: {hostname}")
            else:
                logger.debug("[LLM] No hostname found in ticket")

            return hostname

        except Exception as e:
            logger.error(f"[LLM] Hostname extraction failed: {e}")
            return None

    def assess_security_posture(self, device_info: Dict[str, Any]) -> Dict[str, Any]:
        """Assess security posture based on device information.

        Args:
            device_info: Device info from lookup_device result.

        Returns:
            Security posture assessment with risk level and recommendations.
        """
        if not device_info:
            return {
                "risk_level": "UNKNOWN",
                "score": 0,
                "factors": [],
                "recommendations": ["Device information not available"],
            }

        risk_factors = []
        risk_score = 0
        recommendations = []

        # Check patch status
        patch_status = device_info.get("patch_status", {})
        missing_critical = patch_status.get("missing_critical", 0)
        missing_security = patch_status.get("missing_security", 0)

        if missing_critical > 0:
            risk_score += 30 * missing_critical
            risk_factors.append(f"{missing_critical} critical patches missing")
            recommendations.append(f"Apply {missing_critical} critical security patches immediately")

        if missing_security > 0:
            risk_score += 10 * min(missing_security, 5)  # Cap impact
            risk_factors.append(f"{missing_security} security patches missing")
            if missing_security > 3:
                recommendations.append("Schedule security patch deployment")

        # Check agent status
        agent_status = (device_info.get("agent_status") or "").lower()
        if agent_status in ["offline", "disconnected", "unknown"]:
            risk_score += 20
            risk_factors.append(f"Endpoint agent status: {agent_status}")
            recommendations.append("Verify endpoint management agent connectivity")

        # Check last contact time
        last_contact = device_info.get("last_contact")
        if last_contact:
            stale_days = self._days_since_contact(last_contact)
            if stale_days is not None and stale_days >= 7:
                risk_score += 15
                risk_factors.append(f"Last contact: {stale_days} days ago")
                recommendations.append("Investigate why device hasn't checked in recently")
            elif stale_days is not None and stale_days >= 3:
                risk_score += 5
                risk_factors.append(f"Last contact: {stale_days} days ago")

        # Check OS version (basic check)
        os_name = (device_info.get("os_name") or "").lower()
        if "windows 7" in os_name or "windows xp" in os_name:
            risk_score += 40
            risk_factors.append(f"End-of-life operating system: {os_name}")
            recommendations.append("Upgrade to supported operating system")
        elif "windows 10" in os_name:
            # Check if it's an older build (simplified)
            os_version = device_info.get("os_version") or ""
            if "1803" in os_version or "1809" in os_version or "1903" in os_version:
                risk_score += 15
                risk_factors.append(f"Older Windows 10 build: {os_version}")
                recommendations.append("Update Windows 10 to latest feature update")

        # Determine overall risk level
        if risk_score >= 50:
            risk_level = "HIGH"
        elif risk_score >= 25:
            risk_level = "MEDIUM"
        elif risk_score > 0:
            risk_level = "LOW"
        else:
            risk_level = "MINIMAL"

        # Add default recommendation if none
        if not recommendations:
            recommendations.append("No immediate security concerns identified")

        return {
            "risk_level": risk_level,
            "score": min(risk_score, 100),  # Cap at 100
            "factors": risk_factors,
            "recommendations": recommendations,
            "patch_compliance": patch_status.get("compliance_status", "unknown"),
        }

    def enrich_ticket_with_device_context(self, ticket: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich a ticket with device context from Endpoint Central.

        Args:
            ticket: The security ticket to enrich.

        Returns:
            Enrichment result with device info and security posture.
        """
        result = {
            "success": False,
            "hostname_extracted": None,
            "device_found": False,
            "device_info": None,
            "security_posture": None,
            "enrichment_summary": "",
        }

        # Extract hostname from ticket
        hostname = self.extract_hostname_from_ticket(ticket)

        if not hostname:
            result["enrichment_summary"] = "No hostname could be extracted from ticket"
            return result

        result["hostname_extracted"] = hostname

        # Look up device (include software for vulnerability correlation)
        lookup_result = self.lookup_device(hostname, include_software=True)

        if not lookup_result.get("success"):
            result["enrichment_summary"] = f"Failed to look up device: {lookup_result.get('message')}"
            return result

        if not lookup_result.get("device_id"):
            result["enrichment_summary"] = f"Device '{hostname}' not found in Endpoint Central"
            return result

        # Device found
        result["success"] = True
        result["device_found"] = True
        result["device_info"] = lookup_result.get("device_info", {})
        result["device_id"] = lookup_result.get("device_id")
        result["ec_console_url"] = lookup_result.get("ec_console_url")

        # Assess security posture
        posture = self.assess_security_posture(result["device_info"])
        result["security_posture"] = posture

        # Build summary
        device_info = result["device_info"]
        summary_parts = [
            f"Device: {hostname}",
            f"OS: {device_info.get('os_name', 'Unknown')}",
            f"User: {device_info.get('logged_in_user', 'Unknown')}",
            f"IP: {device_info.get('ip_address', 'Unknown')}",
            f"Location: {device_info.get('branch_office', 'Unknown')}",
            f"Security Risk: {posture['risk_level']}",
        ]

        if posture.get("factors"):
            summary_parts.append(f"Risk Factors: {', '.join(posture['factors'][:3])}")

        installed_software = device_info.get("installed_software")
        if installed_software:
            sw_count = len(installed_software)
            summary_parts.append(f"Software: {sw_count} applications tracked")

        result["enrichment_summary"] = " | ".join(summary_parts)

        return result

    @staticmethod
    def _days_since_contact(last_contact) -> Optional[int]:
        """Parse last_contact value and return days since contact, or None if unparseable."""
        if not last_contact:
            return None

        now = datetime.now()
        contact_str = str(last_contact).strip()

        # Try epoch timestamp (milliseconds — common in ManageEngine APIs)
        try:
            ts = float(contact_str)
            # If > 1e12, assume milliseconds
            if ts > 1e12:
                ts = ts / 1000
            contact_dt = datetime.fromtimestamp(ts)
            return (now - contact_dt).days
        except (ValueError, TypeError, OSError):
            pass

        # Try ISO 8601 formats
        for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S",
                     "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                contact_dt = datetime.strptime(contact_str, fmt)
                # Strip tzinfo for naive comparison
                contact_dt = contact_dt.replace(tzinfo=None)
                return (now - contact_dt).days
            except ValueError:
                continue

        # Fallback: check for human-readable strings like "3 days ago"
        import re as _re
        m = _re.search(r"(\d+)\s*(?:day|days)", contact_str, _re.IGNORECASE)
        if m:
            return int(m.group(1))
        m = _re.search(r"(\d+)\s*(?:week|weeks)", contact_str, _re.IGNORECASE)
        if m:
            return int(m.group(1)) * 7

        return None

    def clear_cache(self) -> None:
        """Clear the device lookup cache."""
        self._device_cache.clear()

    def get_current_state(self) -> AgentState:
        """Get current state of the Endpoint Central tool."""
        return self.state_manager.get_current_state()

    def get_state_history(self) -> List[tuple]:
        """Get state transition history."""
        return self.state_manager.get_state_history()

    # -------------------------------------------------------------------------
    # ASYNC METHODS (Phase 1: Analysis Engine Boost)
    # -------------------------------------------------------------------------

    async def _make_request_with_retry_async(self, method: str, url: str, **kwargs) -> httpx.Response:
        """Async version of HTTP request with retry logic for transient failures."""
        last_exception = None
        timeout = kwargs.pop("timeout", 30)

        async with httpx.AsyncClient(timeout=timeout) as client:
            for attempt in range(self.MAX_RETRIES):
                try:
                    response = await client.request(method, url, **kwargs)
                    if 400 <= response.status_code < 500:
                        return response
                    if response.status_code >= 500:
                        raise httpx.HTTPStatusError(
                            f"Server error: {response.status_code}",
                            request=response.request,
                            response=response
                        )
                    return response
                except (httpx.TimeoutException, httpx.ConnectError, httpx.HTTPStatusError) as e:
                    last_exception = e
                    if attempt < self.MAX_RETRIES - 1:
                        wait_time = self.RETRY_BACKOFF_BASE ** attempt
                        logger.warning(
                            f"Endpoint Central request failed (attempt {attempt + 1}/{self.MAX_RETRIES}): {e}. "
                            f"Retrying in {wait_time}s..."
                        )
                        await asyncio.sleep(wait_time)

            raise last_exception

    async def lookup_device_async(self, hostname: str, include_software: bool = False) -> Dict[str, Any]:
        """Async version of lookup_device - look up device by hostname in Endpoint Central.

        This is the async equivalent of lookup_device() for use in concurrent operations.
        Uses httpx for non-blocking HTTP requests.

        Args:
            hostname: The hostname or device name to look up.
            include_software: Whether to include installed software list.

        Returns:
            Dict with success, hostname, device_id, device_info, message.
        """
        try:
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "looking_up_device_async",
                "hostname": hostname,
            })

            # Check cache first (cache is thread-safe)
            cache_key = hostname.lower()
            if cache_key in self._device_cache:
                cached = self._device_cache[cache_key]
                if (datetime.now().timestamp() - cached.get("_cached_at", 0)) < self._cache_ttl:
                    logger.debug(f"Using cached device info for {hostname}")
                    return cached

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "hostname": hostname,
                    "error": error_msg,
                    "message": error_msg,
                }

            proxy_url = f"{self.proxy_base_url}/v1/endpoint-central/devices/lookup"

            response = await self._make_request_with_retry_async(
                "POST",
                proxy_url,
                headers={
                    "X-Internal-Token": self.internal_token,
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                json={
                    "hostname": hostname,
                    "include_software": include_software,
                    "include_patches": True,
                },
            )

            if response.status_code == 200:
                result = response.json()

                # Cache the result
                result["_cached_at"] = datetime.now().timestamp()
                self._device_cache[cache_key] = result

                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "device_lookup_completed_async",
                    "hostname": hostname,
                    "found": result.get("device_id") is not None,
                })

                return result

            else:
                error_msg = f"Endpoint Central lookup failed: {response.status_code} - {response.text[:500]}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "hostname": hostname,
                    "error": error_msg,
                    "message": "Endpoint Central API request failed",
                }

        except Exception as e:
            error_msg = f"Unexpected error during device lookup: {str(e)}"
            logger.error(error_msg)
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {
                "success": False,
                "hostname": hostname,
                "error": error_msg,
                "message": "Device lookup failed",
            }

    async def enrich_ticket_with_device_context_async(self, ticket: Dict[str, Any]) -> Dict[str, Any]:
        """Async version of enrich_ticket_with_device_context.

        This is the async equivalent for use in concurrent operations.

        Args:
            ticket: The security ticket to enrich.

        Returns:
            Enrichment result with device info and security posture.
        """
        result = {
            "success": False,
            "hostname_extracted": None,
            "device_found": False,
            "device_info": None,
            "security_posture": None,
            "enrichment_summary": "",
        }

        # Extract hostname from ticket (still sync - fast operation)
        hostname = self.extract_hostname_from_ticket(ticket)

        if not hostname:
            result["enrichment_summary"] = "No hostname could be extracted from ticket"
            return result

        result["hostname_extracted"] = hostname

        # Look up device asynchronously (include software for vulnerability correlation)
        lookup_result = await self.lookup_device_async(hostname, include_software=True)

        if not lookup_result.get("success"):
            result["enrichment_summary"] = f"Failed to look up device: {lookup_result.get('message')}"
            return result

        if not lookup_result.get("device_id"):
            result["enrichment_summary"] = f"Device '{hostname}' not found in Endpoint Central"
            return result

        # Device found
        result["success"] = True
        result["device_found"] = True
        result["device_info"] = lookup_result.get("device_info", {})
        result["device_id"] = lookup_result.get("device_id")
        result["ec_console_url"] = lookup_result.get("ec_console_url")

        # Assess security posture (still sync - fast operation)
        posture = self.assess_security_posture(result["device_info"])
        result["security_posture"] = posture

        # Build summary
        device_info = result["device_info"]
        summary_parts = [
            f"Device: {hostname}",
            f"OS: {device_info.get('os_name', 'Unknown')}",
            f"User: {device_info.get('logged_in_user', 'Unknown')}",
            f"IP: {device_info.get('ip_address', 'Unknown')}",
            f"Location: {device_info.get('branch_office', 'Unknown')}",
            f"Security Risk: {posture['risk_level']}",
        ]

        if posture.get("factors"):
            summary_parts.append(f"Risk Factors: {', '.join(posture['factors'][:3])}")

        installed_software = device_info.get("installed_software")
        if installed_software:
            sw_count = len(installed_software)
            summary_parts.append(f"Software: {sw_count} applications tracked")

        result["enrichment_summary"] = " | ".join(summary_parts)

        return result
