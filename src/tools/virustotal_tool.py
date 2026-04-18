import logging
import re
import time
import asyncio
from typing import Dict, Any, List

import requests
import httpx
from requests.exceptions import RequestException, Timeout, ConnectionError

from core.state_manager import StateManager, AgentState
from core import config

logger = logging.getLogger(__name__)


class VirusTotalTool:
    """VirusTotal integration via the internal Proxy API (no VT keys in the main app)."""

    # Retry configuration
    MAX_RETRIES = 3
    RETRY_BACKOFF_BASE = 2  # Exponential backoff base in seconds

    def __init__(self):
        self.proxy_base_url = (config.PROXY_BASE_URL or "").rstrip("/")
        self.internal_token = config.PROXY_INTERNAL_TOKEN
        self.state_manager = StateManager()
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/json",
        })
        self.rate_limit_delay = 15  # seconds between requests (kept for compatibility)

    def _make_request_with_retry(self, url: str, timeout: int = 30) -> requests.Response:
        """Make HTTP request with retry logic for transient failures."""
        last_exception = None

        for attempt in range(self.MAX_RETRIES):
            try:
                response = self.session.get(
                    url,
                    headers={"X-Internal-Token": self.internal_token},
                    timeout=timeout,
                )
                # Don't retry on 4xx errors (client errors)
                if 400 <= response.status_code < 500:
                    return response
                # Retry on 5xx errors (server errors)
                if response.status_code >= 500:
                    raise RequestException(f"Server error: {response.status_code}")
                return response

            except (Timeout, ConnectionError, RequestException) as e:
                last_exception = e
                if attempt < self.MAX_RETRIES - 1:
                    wait_time = self.RETRY_BACKOFF_BASE ** attempt
                    logger.warning(
                        f"VirusTotal request failed (attempt {attempt + 1}/{self.MAX_RETRIES}): {e}. "
                        f"Retrying in {wait_time}s..."
                    )
                    time.sleep(wait_time)

        raise last_exception
        
    _VALID_HASH_PATTERN = re.compile(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$')

    def check_file_hash(self, file_hash: str) -> Dict[str, Any]:
        """Check a file hash against VirusTotal database - optimized for Tier 1 Analyst decision making"""
        try:
            # Validate hash format before making API call
            if not file_hash or not self._VALID_HASH_PATTERN.match(file_hash):
                return {
                    "success": False,
                    "hash": file_hash,
                    "error": f"Invalid hash format: expected MD5 (32), SHA-1 (40), or SHA-256 (64) hex chars",
                    "message": "Invalid hash format",
                }

            # Reset state to IDLE before starting to prevent invalid transitions
            # (e.g., COMPLETED -> PROCESSING after a previous hash check completed)
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "checking_file_hash",
                "hash": file_hash
            })
            
            if not self.proxy_base_url or not self.internal_token:
                error_msg = (
                    "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                )
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "hash": file_hash,
                    "error": error_msg,
                    "message": error_msg,
                }

            proxy_url = f"{self.proxy_base_url}/v1/virustotal/files/{file_hash}"

            # Make API request via the internal Proxy API with retry logic
            response = self._make_request_with_retry(proxy_url, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                processed_result = self._process_file_analysis(result)
                
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "file_hash_check_completed",
                    "hash": file_hash,
                    "results": processed_result
                })
                
                return {
                    "success": True,
                    "hash": file_hash,
                    "analysis": processed_result,
                    "message": f"File hash {file_hash} checked successfully"
                }
                
            elif response.status_code == 404:
                # File not found in VirusTotal database
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "file_hash_not_found",
                    "hash": file_hash
                })
                return {
                    "success": True,
                    "hash": file_hash,
                    "analysis": None,
                    "message": f"File hash {file_hash} not found in VirusTotal database"
                }
            
            else:
                error_msg = f"VirusTotal API error: {response.status_code} - {response.text}"
                self.state_manager.transition_to(AgentState.ERROR, {
                    "error": error_msg
                })
                return {
                    "success": False,
                    "hash": file_hash,
                    "error": error_msg,
                    "message": "VirusTotal API request failed"
                }
                
        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            self.state_manager.transition_to(AgentState.ERROR, {
                "error": error_msg
            })
            return {
                "success": False,
                "hash": file_hash,
                "error": error_msg,
                "message": "VirusTotal API request failed"
            }
    
    def check_multiple_hashes(self, file_hashes: List[str]) -> Dict[str, Any]:
        """Check multiple file hashes with rate limiting"""
        results = {}
        for i, file_hash in enumerate(file_hashes):
            # Rate limiting for public API
            if i > 0:
                time.sleep(self.rate_limit_delay)
            
            results[file_hash] = self.check_file_hash(file_hash)
            
        return results
    
    def _process_file_analysis(self, raw_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process raw VirusTotal API response - optimized for Tier 1 Analyst decision making"""
        try:
            attributes = (raw_data.get("data") or {}).get("attributes", {})
            
            # Tier 1 Analyst critical information - focused on decision making
            analysis = {
                # File identification
                "file_hash": attributes.get("sha256", ""),
                "file_name": attributes.get("names", [])[0] if attributes.get("names") else "unknown",
                "file_size": attributes.get("size", 0),
                
                # Critical threat classification
                "threat_classification": {
                    "category": attributes.get("popular_threat_classification", {}).get("category", ""),
                    "family": attributes.get("popular_threat_classification", {}).get("family", []),
                    "risk_level": self._calculate_risk_level(attributes)
                },
                
                # Security verdict based on multiple factors
                "security_verdict": self._determine_security_verdict(attributes),
                
                # Key reputation metrics
                "reputation_score": attributes.get("reputation", 0),
                "threat_tags": attributes.get("tags", []),
                
                # Critical scan summary for rapid assessment
                "scan_summary": {
                    "total_detections": self._count_total_detections(attributes),
                    "positive_detections": self._count_positive_detections(attributes),
                    "scan_date": attributes.get("last_analysis_date", ""),
                    "scan_confidence": self._calculate_scan_confidence(attributes)
                }
            }
            
            return analysis
            
        except Exception as e:
            logging.error(f"Error processing VirusTotal data: {str(e)}")
            return {}
    
    def _calculate_risk_level(self, attributes: Dict[str, Any]) -> str:
        """Calculate risk level based on VirusTotal analysis"""
        reputation = attributes.get("reputation", 0)
        tags = attributes.get("tags", [])
        
        # Check for known malicious indicators
        malicious_indicators = [
            "malware", "trojan", "virus", "worm", "spyware",
            "backdoor", "rootkit", "adware", "scam", "fraud"
        ]
        
        # Check if any malicious tags exist
        has_malicious_tags = any(tag in tags for tag in malicious_indicators)
        
        if has_malicious_tags or reputation < -500:
            return "HIGH"
        elif reputation < -100 or any(tag in tags for tag in ["suspicious", "unknown"]):
            return "MEDIUM"
        elif reputation < 100:
            return "LOW"
        else:
            return "CLEAN"
    
    def _determine_security_verdict(self, attributes: Dict[str, Any]) -> Dict[str, Any]:
        """Determine security verdict with actionable recommendations"""
        reputation = attributes.get("reputation", 0)
        tags = attributes.get("tags", [])
        names = attributes.get("names", [])
        
        verdict = {
            "status": "unknown",
            "confidence": "unknown",
            "recommendation": "No recommendation available"
        }
        
        # Determine verdict based on reputation and tags
        if reputation < -1000:
            verdict.update({
                "status": "MALICIOUS",
                "confidence": "HIGH",
                "recommendation": "BLOCK IMMEDIATELY - High confidence malicious detection"
            })
        elif reputation < -500:
            verdict.update({
                "status": "SUSPICIOUS",
                "confidence": "MEDIUM",
                "recommendation": "INVESTIGATE - Potentially malicious behavior detected"
            })
        elif reputation < 100:
            verdict.update({
                "status": "CLEAN",
                "confidence": "LOW",
                "recommendation": "SAFE - No significant threat indicators"
            })
        else:
            verdict.update({
                "status": "TRUSTED",
                "confidence": "LOW",
                "recommendation": "TRUSTED - Known legitimate file"
            })
        
        # Check for specific threat patterns
        if any(tag in tags for tag in ["trojan", "malware", "virus"]):
            verdict["status"] = "MALICIOUS"
            verdict["confidence"] = "HIGH"
            verdict["recommendation"] = "BLOCK IMMEDIATELY - Detected as malware"
        
        return verdict
    
    def _count_total_detections(self, attributes: Dict[str, Any]) -> int:
        """Count total number of detections"""
        last_analysis = attributes.get("last_analysis_results") or {}
        if not last_analysis:
            return 0
        
        # Count positive detections across all engines
        positive_count = 0
        for engine_result in last_analysis.values():
            if engine_result.get("category") in ["malicious", "suspicious"]:
                positive_count += 1
        
        return positive_count
    
    def _count_positive_detections(self, attributes: Dict[str, Any]) -> int:
        """Count confirmed positive detections"""
        last_analysis = attributes.get("last_analysis_results") or {}
        if not last_analysis:
            return 0
        
        # Count confirmed malicious detections
        positive_count = 0
        for engine_result in last_analysis.values():
            if engine_result.get("category") == "malicious":
                positive_count += 1
        
        return positive_count
    
    def _calculate_scan_confidence(self, attributes: Dict[str, Any]) -> str:
        """Calculate scan confidence level"""
        reputation = attributes.get("reputation", 0)
        tags = attributes.get("tags", [])
        
        # High confidence indicators
        if reputation < -1000:
            return "HIGH"
        elif reputation < -500:
            return "MEDIUM"
        elif reputation < 100:
            return "LOW"
        else:
            return "MINIMAL"
    
    def get_current_state(self) -> AgentState:
        """Get current state of the VirusTotal tool"""
        return self.state_manager.get_current_state()
    
    def get_state_history(self) -> List[tuple]:
        """Get state transition history"""
        return self.state_manager.get_state_history()

    # -------------------------------------------------------------------------
    # IP REPUTATION
    # -------------------------------------------------------------------------

    _VALID_IP_PATTERN = re.compile(
        r'^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$'
    )

    def check_ip(self, ip: str) -> Dict[str, Any]:
        """Check an IP address against VirusTotal reputation database."""
        try:
            if not ip or not self._VALID_IP_PATTERN.match(ip):
                return {
                    "success": False,
                    "ip": ip,
                    "error": "Invalid IPv4 address format",
                    "message": "Invalid IP format",
                }

            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "checking_ip_reputation",
                "ip": ip
            })

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {"success": False, "ip": ip, "error": error_msg, "message": error_msg}

            proxy_url = f"{self.proxy_base_url}/v1/virustotal/ip_addresses/{ip}"
            response = self._make_request_with_retry(proxy_url, timeout=30)

            if response.status_code == 200:
                result = response.json()
                processed = self._process_ip_analysis(result)
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "ip_reputation_completed", "ip": ip
                })
                return {
                    "success": True,
                    "ip": ip,
                    "analysis": processed,
                    "message": f"IP {ip} checked successfully"
                }
            elif response.status_code == 404:
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "ip_not_found", "ip": ip
                })
                return {
                    "success": True,
                    "ip": ip,
                    "analysis": None,
                    "message": f"IP {ip} not found in VirusTotal database"
                }
            else:
                error_msg = f"VirusTotal API error: {response.status_code} - {response.text}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {"success": False, "ip": ip, "error": error_msg, "message": "VirusTotal IP lookup failed"}

        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {"success": False, "ip": ip, "error": error_msg, "message": "VirusTotal IP lookup failed"}

    def check_multiple_ips(self, ips: List[str]) -> Dict[str, Any]:
        """Check multiple IP addresses with rate limiting."""
        results = {}
        for i, ip in enumerate(ips):
            if i > 0:
                time.sleep(self.rate_limit_delay)
            results[ip] = self.check_ip(ip)
        return results

    def _process_ip_analysis(self, raw_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process raw VirusTotal IP response for Tier 1 Analyst decision making."""
        try:
            attributes = (raw_data.get("data") or {}).get("attributes", {})
            last_analysis = attributes.get("last_analysis_stats", {})
            malicious = last_analysis.get("malicious", 0)
            suspicious = last_analysis.get("suspicious", 0)
            harmless = last_analysis.get("harmless", 0)
            undetected = last_analysis.get("undetected", 0)
            total = malicious + suspicious + harmless + undetected

            return {
                "ip": raw_data.get("data", {}).get("id", ""),
                "reputation_score": attributes.get("reputation", 0),
                "country": attributes.get("country", "Unknown"),
                "as_owner": attributes.get("as_owner", "Unknown"),
                "asn": attributes.get("asn", 0),
                "network": attributes.get("network", ""),
                "threat_classification": {
                    "risk_level": self._calculate_risk_level(attributes),
                },
                "security_verdict": self._determine_security_verdict(attributes),
                "scan_summary": {
                    "total_engines": total,
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "scan_date": attributes.get("last_analysis_date", ""),
                },
            }
        except Exception as e:
            logging.error(f"Error processing VirusTotal IP data: {str(e)}")
            return {}

    # -------------------------------------------------------------------------
    # DOMAIN REPUTATION
    # -------------------------------------------------------------------------

    def check_domain(self, domain: str) -> Dict[str, Any]:
        """Check a domain against VirusTotal reputation database."""
        try:
            if not domain or len(domain) < 3 or len(domain) > 255:
                return {
                    "success": False,
                    "domain": domain,
                    "error": "Invalid domain format",
                    "message": "Invalid domain format",
                }

            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "checking_domain_reputation",
                "domain": domain
            })

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {"success": False, "domain": domain, "error": error_msg, "message": error_msg}

            proxy_url = f"{self.proxy_base_url}/v1/virustotal/domains/{domain}"
            response = self._make_request_with_retry(proxy_url, timeout=30)

            if response.status_code == 200:
                result = response.json()
                processed = self._process_domain_analysis(result)
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "domain_reputation_completed", "domain": domain
                })
                return {
                    "success": True,
                    "domain": domain,
                    "analysis": processed,
                    "message": f"Domain {domain} checked successfully"
                }
            elif response.status_code == 404:
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "domain_not_found", "domain": domain
                })
                return {
                    "success": True,
                    "domain": domain,
                    "analysis": None,
                    "message": f"Domain {domain} not found in VirusTotal database"
                }
            else:
                error_msg = f"VirusTotal API error: {response.status_code} - {response.text}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {"success": False, "domain": domain, "error": error_msg, "message": "VirusTotal domain lookup failed"}

        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {"success": False, "domain": domain, "error": error_msg, "message": "VirusTotal domain lookup failed"}

    def check_multiple_domains(self, domains: List[str]) -> Dict[str, Any]:
        """Check multiple domains with rate limiting."""
        results = {}
        for i, domain in enumerate(domains):
            if i > 0:
                time.sleep(self.rate_limit_delay)
            results[domain] = self.check_domain(domain)
        return results

    def _process_domain_analysis(self, raw_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process raw VirusTotal domain response for Tier 1 Analyst decision making."""
        try:
            attributes = (raw_data.get("data") or {}).get("attributes", {})
            last_analysis = (attributes.get("last_analysis_stats") or {})
            malicious = last_analysis.get("malicious", 0)
            suspicious = last_analysis.get("suspicious", 0)
            harmless = last_analysis.get("harmless", 0)
            undetected = last_analysis.get("undetected", 0)
            total = malicious + suspicious + harmless + undetected

            return {
                "domain": raw_data.get("data", {}).get("id", ""),
                "reputation_score": attributes.get("reputation", 0),
                "registrar": attributes.get("registrar", "Unknown"),
                "creation_date": attributes.get("creation_date", ""),
                "categories": attributes.get("categories", {}),
                "threat_classification": {
                    "risk_level": self._calculate_risk_level(attributes),
                },
                "security_verdict": self._determine_security_verdict(attributes),
                "scan_summary": {
                    "total_engines": total,
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "scan_date": attributes.get("last_analysis_date", ""),
                },
            }
        except Exception as e:
            logging.error(f"Error processing VirusTotal domain data: {str(e)}")
            return {}

    # -------------------------------------------------------------------------
    # ASYNC METHODS (Phase 1: Analysis Engine Boost)
    # -------------------------------------------------------------------------

    async def _make_request_with_retry_async(self, url: str, timeout: int = 30) -> httpx.Response:
        """Async version of HTTP request with retry logic for transient failures."""
        last_exception = None

        async with httpx.AsyncClient(timeout=timeout) as client:
            for attempt in range(self.MAX_RETRIES):
                try:
                    response = await client.get(
                        url,
                        headers={
                            "X-Internal-Token": self.internal_token,
                            "Accept": "application/json",
                        },
                    )
                    # Don't retry on 4xx errors (client errors)
                    if 400 <= response.status_code < 500:
                        return response
                    # Retry on 5xx errors (server errors)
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
                            f"VirusTotal request failed (attempt {attempt + 1}/{self.MAX_RETRIES}): {e}. "
                            f"Retrying in {wait_time}s..."
                        )
                        await asyncio.sleep(wait_time)

            raise last_exception

    async def check_file_hash_async(self, file_hash: str) -> Dict[str, Any]:
        """Async version of check_file_hash - optimized for Tier 1 Analyst decision making.

        This is the async equivalent of check_file_hash() for use in concurrent operations.
        Uses httpx for non-blocking HTTP requests.

        Args:
            file_hash: File hash (MD5, SHA-1, or SHA-256) to check

        Returns:
            Dict with success, hash, analysis, message keys
        """
        try:
            # Validate hash format before making API call
            if not file_hash or not self._VALID_HASH_PATTERN.match(file_hash):
                return {
                    "success": False,
                    "hash": file_hash,
                    "error": f"Invalid hash format: expected MD5 (32), SHA-1 (40), or SHA-256 (64) hex chars",
                    "message": "Invalid hash format",
                }

            # Reset state to IDLE before starting
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "checking_file_hash_async",
                "hash": file_hash
            })

            if not self.proxy_base_url or not self.internal_token:
                error_msg = (
                    "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                )
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "hash": file_hash,
                    "error": error_msg,
                    "message": error_msg,
                }

            proxy_url = f"{self.proxy_base_url}/v1/virustotal/files/{file_hash}"

            # Make API request via the internal Proxy API with retry logic
            response = await self._make_request_with_retry_async(proxy_url, timeout=30)

            if response.status_code == 200:
                result = response.json()
                processed_result = self._process_file_analysis(result)

                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "file_hash_check_completed_async",
                    "hash": file_hash,
                    "results": processed_result
                })

                return {
                    "success": True,
                    "hash": file_hash,
                    "analysis": processed_result,
                    "message": f"File hash {file_hash} checked successfully"
                }

            elif response.status_code == 404:
                # File not found in VirusTotal database
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "file_hash_not_found",
                    "hash": file_hash
                })
                return {
                    "success": True,
                    "hash": file_hash,
                    "analysis": None,
                    "message": f"File hash {file_hash} not found in VirusTotal database"
                }

            else:
                error_msg = f"VirusTotal API error: {response.status_code} - {response.text}"
                self.state_manager.transition_to(AgentState.ERROR, {
                    "error": error_msg
                })
                return {
                    "success": False,
                    "hash": file_hash,
                    "error": error_msg,
                    "message": "VirusTotal API request failed"
                }

        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            self.state_manager.transition_to(AgentState.ERROR, {
                "error": error_msg
            })
            return {
                "success": False,
                "hash": file_hash,
                "error": error_msg,
                "message": "VirusTotal API request failed"
            }

    async def check_multiple_hashes_async(self, file_hashes: List[str]) -> Dict[str, Any]:
        """Async version of check_multiple_hashes - runs in parallel without rate limiting.

        Args:
            file_hashes: List of file hashes to check

        Returns:
            Dict mapping hash to result
        """
        # Run all hash checks in parallel using asyncio.gather
        tasks = [self.check_file_hash_async(file_hash) for file_hash in file_hashes]
        results_list = await asyncio.gather(*tasks, return_exceptions=True)

        # Build result dict
        results = {}
        for file_hash, result in zip(file_hashes, results_list):
            if isinstance(result, Exception):
                results[file_hash] = {
                    "success": False,
                    "hash": file_hash,
                    "error": str(result),
                    "message": "Exception during hash check"
                }
            else:
                results[file_hash] = result

        return results

    # -------------------------------------------------------------------------
    # ASYNC IP / DOMAIN METHODS
    # -------------------------------------------------------------------------

    async def check_ip_async(self, ip: str) -> Dict[str, Any]:
        """Async version of check_ip for concurrent operations."""
        try:
            if not ip or not self._VALID_IP_PATTERN.match(ip):
                return {"success": False, "ip": ip, "error": "Invalid IPv4 address format", "message": "Invalid IP format"}

            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {"action": "checking_ip_reputation_async", "ip": ip})

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {"success": False, "ip": ip, "error": error_msg, "message": error_msg}

            proxy_url = f"{self.proxy_base_url}/v1/virustotal/ip_addresses/{ip}"
            response = await self._make_request_with_retry_async(proxy_url, timeout=30)

            if response.status_code == 200:
                processed = self._process_ip_analysis(response.json())
                self.state_manager.transition_to(AgentState.COMPLETED, {"action": "ip_reputation_completed_async", "ip": ip})
                return {"success": True, "ip": ip, "analysis": processed, "message": f"IP {ip} checked successfully"}
            elif response.status_code == 404:
                self.state_manager.transition_to(AgentState.COMPLETED, {"action": "ip_not_found", "ip": ip})
                return {"success": True, "ip": ip, "analysis": None, "message": f"IP {ip} not found in VirusTotal database"}
            else:
                error_msg = f"VirusTotal API error: {response.status_code} - {response.text}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {"success": False, "ip": ip, "error": error_msg, "message": "VirusTotal IP lookup failed"}

        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {"success": False, "ip": ip, "error": error_msg, "message": "VirusTotal IP lookup failed"}

    async def check_domain_async(self, domain: str) -> Dict[str, Any]:
        """Async version of check_domain for concurrent operations."""
        try:
            if not domain or len(domain) < 3 or len(domain) > 255:
                return {"success": False, "domain": domain, "error": "Invalid domain format", "message": "Invalid domain format"}

            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {"action": "checking_domain_reputation_async", "domain": domain})

            if not self.proxy_base_url or not self.internal_token:
                error_msg = "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {"success": False, "domain": domain, "error": error_msg, "message": error_msg}

            proxy_url = f"{self.proxy_base_url}/v1/virustotal/domains/{domain}"
            response = await self._make_request_with_retry_async(proxy_url, timeout=30)

            if response.status_code == 200:
                processed = self._process_domain_analysis(response.json())
                self.state_manager.transition_to(AgentState.COMPLETED, {"action": "domain_reputation_completed_async", "domain": domain})
                return {"success": True, "domain": domain, "analysis": processed, "message": f"Domain {domain} checked successfully"}
            elif response.status_code == 404:
                self.state_manager.transition_to(AgentState.COMPLETED, {"action": "domain_not_found", "domain": domain})
                return {"success": True, "domain": domain, "analysis": None, "message": f"Domain {domain} not found in VirusTotal database"}
            else:
                error_msg = f"VirusTotal API error: {response.status_code} - {response.text}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {"success": False, "domain": domain, "error": error_msg, "message": "VirusTotal domain lookup failed"}

        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {"success": False, "domain": domain, "error": error_msg, "message": "VirusTotal domain lookup failed"}

    async def check_multiple_ips_async(self, ips: List[str]) -> Dict[str, Any]:
        """Async version of check_multiple_ips - runs in parallel."""
        tasks = [self.check_ip_async(ip) for ip in ips]
        results_list = await asyncio.gather(*tasks, return_exceptions=True)
        results = {}
        for ip, result in zip(ips, results_list):
            if isinstance(result, Exception):
                results[ip] = {"success": False, "ip": ip, "error": str(result), "message": "Exception during IP check"}
            else:
                results[ip] = result
        return results

    async def check_multiple_domains_async(self, domains: List[str]) -> Dict[str, Any]:
        """Async version of check_multiple_domains - runs in parallel."""
        tasks = [self.check_domain_async(domain) for domain in domains]
        results_list = await asyncio.gather(*tasks, return_exceptions=True)
        results = {}
        for domain, result in zip(domains, results_list):
            if isinstance(result, Exception):
                results[domain] = {"success": False, "domain": domain, "error": str(result), "message": "Exception during domain check"}
            else:
                results[domain] = result
        return results