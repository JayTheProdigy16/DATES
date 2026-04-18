"""
Web search tool for threat intelligence research.

This module provides web search capabilities through the internal Proxy API,
with features including:
- Retry logic with exponential backoff
- Result caching with TTL
- LLM-augmented relevance scoring
- Bounded search history
"""

import logging
import os
import re
import sys
import json
import time
import hashlib
import asyncio
import requests
import httpx
from collections import deque, OrderedDict
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from core.state_manager import StateManager, AgentState
from core import config
from core.triage_config import get_web_search_config

# Add the project root to the Python path for logging_config
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import logging_config

logger = logging.getLogger(__name__)


@dataclass
class CacheEntry:
    """Represents a cached search result with TTL tracking."""
    results: Dict[str, Any]
    created_at: datetime
    ttl_seconds: int

    def is_expired(self) -> bool:
        """Check if the cache entry has expired."""
        return datetime.now() > self.created_at + timedelta(seconds=self.ttl_seconds)


class SearchCache:
    """LRU cache for search results with TTL support."""

    def __init__(self, max_entries: int = 100, ttl_seconds: int = 900):
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._cache: OrderedDict[str, CacheEntry] = OrderedDict()

    def _generate_key(self, query: str, search_type: str) -> str:
        """Generate a cache key from query and search type."""
        key_str = f"{query.lower().strip()}:{search_type}"
        return hashlib.sha256(key_str.encode()).hexdigest()[:16]

    def get(self, query: str, search_type: str) -> Optional[Dict[str, Any]]:
        """Get cached result if exists and not expired."""
        key = self._generate_key(query, search_type)

        if key not in self._cache:
            return None

        entry = self._cache[key]

        if entry.is_expired():
            del self._cache[key]
            return None

        # Move to end (most recently used)
        self._cache.move_to_end(key)
        return entry.results

    def set(self, query: str, search_type: str, results: Dict[str, Any]) -> None:
        """Store search results in cache."""
        key = self._generate_key(query, search_type)

        # Remove oldest if at capacity
        while len(self._cache) >= self.max_entries:
            self._cache.popitem(last=False)

        self._cache[key] = CacheEntry(
            results=results,
            created_at=datetime.now(),
            ttl_seconds=self.ttl_seconds
        )

    def clear(self) -> None:
        """Clear all cached entries."""
        self._cache.clear()

    def cleanup_expired(self) -> int:
        """Remove expired entries and return count removed."""
        expired_keys = [k for k, v in self._cache.items() if v.is_expired()]
        for key in expired_keys:
            del self._cache[key]
        return len(expired_keys)

    def stats(self) -> Dict[str, Any]:
        """Return cache statistics."""
        return {
            "entries": len(self._cache),
            "max_entries": self.max_entries,
            "ttl_seconds": self.ttl_seconds
        }


class WebSearchTool:
    """Web search tool using the internal Proxy API for threat intelligence research."""

    def __init__(self):
        self.proxy_base_url = (config.PROXY_BASE_URL or "").rstrip("/")
        self.internal_token = config.PROXY_INTERNAL_TOKEN
        self.state_manager = StateManager()

        # Load configuration
        ws_config = get_web_search_config()

        # Bounded search history using deque
        self.search_history: deque = deque(maxlen=ws_config.max_history_entries)
        self.current_search: Optional[Dict[str, Any]] = None

        # Initialize cache
        self._cache = SearchCache(
            max_entries=ws_config.cache_max_entries,
            ttl_seconds=ws_config.cache_ttl_seconds
        )

        # Retry configuration
        self._max_retries = ws_config.max_retries
        self._retry_base_delay = ws_config.retry_base_delay
        self._request_timeout = ws_config.request_timeout

        # LLM relevance scoring flag
        self._llm_relevance_enabled = ws_config.llm_relevance_scoring

    def _make_request_with_retry(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Dict[str, str]
    ) -> Tuple[Optional[requests.Response], Optional[str]]:
        """Make HTTP request with exponential backoff retry logic.

        Args:
            url: The URL to request
            payload: JSON payload for POST request
            headers: Request headers

        Returns:
            Tuple of (response, error_message). One will be None.
        """
        last_error = None

        for attempt in range(self._max_retries):
            try:
                response = requests.post(
                    url,
                    json=payload,
                    headers=headers,
                    timeout=self._request_timeout,
                )

                # Success - return immediately
                if response.status_code == 200:
                    return response, None

                # Client error (4xx) - don't retry
                if 400 <= response.status_code < 500:
                    error_msg = f"HTTP {response.status_code}: {response.text}"
                    logger.warning(f"Client error (not retrying): {error_msg}")
                    return response, None

                # Server error (5xx) - retry with backoff
                if response.status_code >= 500:
                    last_error = f"HTTP {response.status_code}: {response.text}"
                    logger.warning(
                        f"Server error (attempt {attempt + 1}/{self._max_retries}): {last_error}"
                    )

                    if attempt < self._max_retries - 1:
                        delay = self._retry_base_delay * (2 ** attempt)
                        logger.info(f"Retrying in {delay:.1f}s...")
                        time.sleep(delay)
                    continue

                # Other status - return as-is
                return response, None

            except requests.exceptions.Timeout as e:
                last_error = f"Request timeout: {str(e)}"
                logger.warning(
                    f"Timeout (attempt {attempt + 1}/{self._max_retries}): {last_error}"
                )

                if attempt < self._max_retries - 1:
                    delay = self._retry_base_delay * (2 ** attempt)
                    logger.info(f"Retrying in {delay:.1f}s...")
                    time.sleep(delay)

            except requests.exceptions.ConnectionError as e:
                last_error = f"Connection error: {str(e)}"
                logger.warning(
                    f"Connection error (attempt {attempt + 1}/{self._max_retries}): {last_error}"
                )

                if attempt < self._max_retries - 1:
                    delay = self._retry_base_delay * (2 ** attempt)
                    logger.info(f"Retrying in {delay:.1f}s...")
                    time.sleep(delay)

            except requests.exceptions.RequestException as e:
                # Other request exceptions - don't retry
                last_error = f"Request failed: {str(e)}"
                logger.error(f"Request exception (not retrying): {last_error}")
                return None, last_error

        # All retries exhausted
        return None, f"All {self._max_retries} retry attempts failed. Last error: {last_error}"

    def search_threat_intelligence(
        self,
        query: str,
        search_type: str = "general",
        max_results: int = 10
    ) -> Dict[str, Any]:
        """Search for threat intelligence using Tavily API with caching and retry."""
        try:
            # Reset state to IDLE before starting to prevent invalid transitions
            # (e.g., COMPLETED -> PROCESSING after a previous search completed)
            self.state_manager.reset_to_idle()
            # Update state to searching
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "starting_web_search",
                "query": query,
                "search_type": search_type
            })

            if not self.proxy_base_url or not self.internal_token:
                error_msg = (
                    "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                )
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "error": error_msg,
                    "message": error_msg,
                }

            # Check cache first
            cached_result = self._cache.get(query, search_type)
            if cached_result is not None:
                logging_config.log_web_search_debug(f"Cache hit for query: {query}")
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "web_search_completed_from_cache",
                    "results_count": cached_result.get("total_results", 0)
                })
                return cached_result

            proxy_url = f"{self.proxy_base_url}/v1/tavily/search"

            # Prepare Proxy API request payload (proxy injects the Tavily key)
            payload = {
                "query": query,
                "search_type": search_type,
                "max_results": max_results,
            }

            headers = {
                "Content-Type": "application/json",
                "X-Internal-Token": self.internal_token,
            }

            # Debug information - log to file instead of printing
            logging_config.log_web_search_debug("Web Search Debug:")
            logging_config.log_web_search_debug(f"   Proxy URL: {proxy_url}")
            logging_config.log_web_search_debug(f"   Query: {query}")
            logging_config.log_web_search_debug(f"   Search Type: {search_type}")

            # Perform the search with retry logic
            response, error = self._make_request_with_retry(proxy_url, payload, headers)

            if error:
                logger.error(f"Web search request error: {error}")
                self.state_manager.transition_to(AgentState.ERROR, {"error": error})
                return {
                    "success": False,
                    "error": error,
                    "message": "Web search request failed after retries"
                }

            if response is None:
                error_msg = "No response received from proxy"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "error": error_msg,
                    "message": error_msg
                }

            logging_config.log_web_search_debug(f"   Response Status: {response.status_code}")

            if response.status_code == 200:
                search_results = response.json()
                results_list = search_results.get('results', [])
                logging_config.log_web_search_debug(f"   Results found: {len(results_list)}")

                # Process and enhance results
                processed_results = self._process_search_results(search_results, search_type)

                # Store current search
                self.current_search = {
                    "query": query,
                    "search_type": search_type,
                    "results": processed_results,
                    "timestamp": str(self.state_manager.get_context().timestamp)
                }

                # Add to bounded search history
                self.search_history.append(self.current_search)

                # Build result
                result = {
                    "success": True,
                    "query": query,
                    "search_type": search_type,
                    "results": processed_results,
                    "total_results": len(processed_results),
                    "message": f"Found {len(processed_results)} results for '{query}'"
                }

                # Cache the result
                self._cache.set(query, search_type, result)

                # Update state to completed
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "web_search_completed",
                    "results_count": len(processed_results)
                })

                return result
            else:
                error_text = response.text
                logger.error(f"Web search error response: {error_text}")
                error_msg = f"HTTP {response.status_code}: {error_text}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "error": error_msg,
                    "message": f"Web search failed with HTTP {response.status_code}"
                }

        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            logger.error(f"Web search unexpected error: {error_msg}")
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {
                "success": False,
                "error": error_msg,
                "message": "Unexpected error during web search"
            }

    def _process_search_results(
        self,
        search_results: Dict[str, Any],
        search_type: str
    ) -> List[Dict[str, Any]]:
        """Process and enhance search results for threat intelligence"""
        raw_results = search_results.get("results", [])
        processed = []

        for result in raw_results:
            processed_result = {
                "title": result.get("title", ""),
                "url": result.get("url", ""),
                "content": result.get("content", ""),
                "score": result.get("score", 0),
                "source": "tavily",
                "published_date": result.get("published_date", ""),
                "relevance_score": self._calculate_relevance_score(result, search_type)
            }

            # Extract security-specific metadata
            processed_result.update(self._extract_security_metadata(result.get("content", "")))

            processed.append(processed_result)

        # Sort by relevance score
        processed.sort(key=lambda x: x["relevance_score"], reverse=True)

        return processed

    def _calculate_relevance_score(self, result: Dict[str, Any], search_type: str) -> float:
        """Calculate relevance score for security-focused results.

        When LLM relevance scoring is enabled, attempts an LLM-based score
        first and falls back to keyword matching on any failure.
        """
        if self._llm_relevance_enabled:
            try:
                return self._calculate_relevance_score_llm(result, search_type)
            except (RuntimeError, TimeoutError, ValueError, KeyError):
                logger.debug("LLM relevance scoring failed, falling back to keyword scoring")

        return self._calculate_relevance_score_keywords(result, search_type)

    def _calculate_relevance_score_keywords(self, result: Dict[str, Any], search_type: str) -> float:
        """Calculate relevance score using keyword matching (original algorithm)."""
        content = result.get("content", "").lower()
        title = result.get("title", "").lower()
        score = result.get("score", 0)

        # Security-specific keywords boost
        security_keywords = {
            "threat": ["threat", "malware", "vulnerability", "attack", "breach", "exploit"],
            "ioc": ["malware", "virus", "trojan", "ransomware", "phishing", "botnet"],
            "mitre": ["mitre", "attack", "tactic", "technique", "procedure", "kill chain"]
        }

        keywords = security_keywords.get(search_type, [])
        keyword_score = 0

        for keyword in keywords:
            keyword_count = content.count(keyword) + title.count(keyword)
            keyword_score += keyword_count * 10

        # Combine original score with keyword boost
        return score + keyword_score

    def _calculate_relevance_score_llm(self, result: Dict[str, Any], search_type: str) -> float:
        """Score result relevance using LLM evaluation.

        Sends a compact prompt to the configured LLM and parses a 0-100
        numeric score from the response. Falls back to the original
        Tavily score if parsing fails.

        Raises:
            Any exception from the LLM invocation (caught by the caller).
        """
        if not hasattr(self, '_relevance_llm') or self._relevance_llm is None:
            from langchain_openai import ChatOpenAI
            self._relevance_llm = ChatOpenAI(
                model=os.getenv("DEFAULT_MODEL", "gpt-4o-mini"),
                temperature=0.0,
                max_tokens=50,
                openai_api_base=os.getenv("OPENAI_API_BASE"),
            )

        llm = self._relevance_llm

        title = result.get("title", "")
        content_snippet = result.get("content", "")[:500]

        prompt = (
            "Rate the relevance of this search result for a security investigation.\n"
            f"Search type: {search_type}\n"
            f"Title: {title}\n"
            f"Content snippet: {content_snippet}\n\n"
            "Return ONLY a number from 0 to 100 representing relevance "
            "(100 = highly relevant to security threat investigation, "
            "0 = completely irrelevant)."
        )

        response = llm.invoke(prompt)
        score_text = response.content.strip()

        match = re.search(r"\d+", score_text)
        if match:
            return min(float(match.group()), 100.0)

        return result.get("score", 50.0)

    def _extract_security_metadata(self, content: str) -> Dict[str, Any]:
        """Extract security-specific metadata from content"""
        content_lower = content.lower()

        # Extract common security indicators
        security_indicators = {
            "malware_families": [],
            "attack_types": [],
            "threat_actors": [],
            "vulnerabilities": [],
            "mitre_techniques": []
        }

        # Simple pattern matching for common security terms
        malware_patterns = ["trojan", "virus", "worm", "ransomware", "spyware", "adware", "rootkit"]
        attack_patterns = ["phishing", "ddos", "mitm", "sql injection", "xss", "csrf", "brute force"]
        threat_patterns = ["apt", "lazarus", "fancy bear", "cozy bear", "iranian", "north korean", "chinese"]

        for pattern in malware_patterns:
            if pattern in content_lower:
                security_indicators["malware_families"].append(pattern)

        for pattern in attack_patterns:
            if pattern in content_lower:
                security_indicators["attack_types"].append(pattern)

        for pattern in threat_patterns:
            if pattern in content_lower:
                security_indicators["threat_actors"].append(pattern)

        # Extract CVE patterns (CVE-YYYY-NNNN)
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        cve_matches = re.findall(cve_pattern, content)
        security_indicators["vulnerabilities"] = cve_matches

        # Extract MITRE ATT&CK patterns (TXXXX or TXXXX.XXX)
        mitre_pattern = r'T\d{4}(?:\.\d{3})?'
        mitre_matches = re.findall(mitre_pattern, content)
        security_indicators["mitre_techniques"] = list(set(mitre_matches))

        return security_indicators

    def search_threat_feeds(self, query: str) -> Dict[str, Any]:
        """Search specifically for threat feeds and IOCs"""
        return self.search_threat_intelligence(
            query=query,
            search_type="ioc",
            max_results=15
        )

    def search_mitre_attck(self, query: str) -> Dict[str, Any]:
        """Search specifically for MITRE ATT&CK information"""
        return self.search_threat_intelligence(
            query=query,
            search_type="mitre",
            max_results=10
        )

    def search_general_threats(self, query: str) -> Dict[str, Any]:
        """Search for general threat information"""
        return self.search_threat_intelligence(
            query=query,
            search_type="threat",
            max_results=10
        )

    def get_search_history(self) -> List[Dict[str, Any]]:
        """Get search history (returns list from bounded deque)"""
        return list(self.search_history)

    def get_current_search(self) -> Optional[Dict[str, Any]]:
        """Get current search results"""
        return self.current_search

    def clear_search_history(self) -> None:
        """Clear search history and cache"""
        self.search_history.clear()
        self.current_search = None
        self._cache.clear()
        self.state_manager.reset()

    def get_current_state(self) -> AgentState:
        """Get current state of the web search tool"""
        return self.state_manager.get_current_state()

    def get_state_history(self) -> List[tuple]:
        """Get state transition history"""
        return self.state_manager.get_state_history()

    def get_cache_stats(self) -> Dict[str, Any]:
        """Get cache statistics for monitoring."""
        return self._cache.stats()

    def cleanup_cache(self) -> int:
        """Clean up expired cache entries. Returns count of entries removed."""
        return self._cache.cleanup_expired()

    # -------------------------------------------------------------------------
    # ASYNC METHODS (Phase 1: Analysis Engine Boost)
    # -------------------------------------------------------------------------

    async def _make_request_with_retry_async(
        self,
        url: str,
        payload: Dict[str, Any],
        headers: Dict[str, str]
    ) -> Tuple[Optional[httpx.Response], Optional[str]]:
        """Async version of HTTP request with exponential backoff retry logic.

        Args:
            url: The URL to request
            payload: JSON payload for POST request
            headers: Request headers

        Returns:
            Tuple of (response, error_message). One will be None.
        """
        last_error = None

        async with httpx.AsyncClient(timeout=self._request_timeout) as client:
            for attempt in range(self._max_retries):
                try:
                    response = await client.post(
                        url,
                        json=payload,
                        headers=headers,
                    )

                    # Success - return immediately
                    if response.status_code == 200:
                        return response, None

                    # Client error (4xx) - don't retry
                    if 400 <= response.status_code < 500:
                        error_msg = f"HTTP {response.status_code}: {response.text}"
                        logger.warning(f"Client error (not retrying): {error_msg}")
                        return response, None

                    # Server error (5xx) - retry with backoff
                    if response.status_code >= 500:
                        last_error = f"HTTP {response.status_code}: {response.text}"
                        logger.warning(
                            f"Server error (attempt {attempt + 1}/{self._max_retries}): {last_error}"
                        )

                        if attempt < self._max_retries - 1:
                            delay = self._retry_base_delay * (2 ** attempt)
                            logger.info(f"Retrying in {delay:.1f}s...")
                            await asyncio.sleep(delay)
                        continue

                    # Other status - return as-is
                    return response, None

                except httpx.TimeoutException as e:
                    last_error = f"Request timeout: {str(e)}"
                    logger.warning(
                        f"Timeout (attempt {attempt + 1}/{self._max_retries}): {last_error}"
                    )

                    if attempt < self._max_retries - 1:
                        delay = self._retry_base_delay * (2 ** attempt)
                        logger.info(f"Retrying in {delay:.1f}s...")
                        await asyncio.sleep(delay)

                except httpx.ConnectError as e:
                    last_error = f"Connection error: {str(e)}"
                    logger.warning(
                        f"Connection error (attempt {attempt + 1}/{self._max_retries}): {last_error}"
                    )

                    if attempt < self._max_retries - 1:
                        delay = self._retry_base_delay * (2 ** attempt)
                        logger.info(f"Retrying in {delay:.1f}s...")
                        await asyncio.sleep(delay)

                except httpx.HTTPError as e:
                    # Other HTTP exceptions - don't retry
                    last_error = f"Request failed: {str(e)}"
                    logger.error(f"HTTP exception (not retrying): {last_error}")
                    return None, last_error

        # All retries exhausted
        return None, f"All {self._max_retries} retry attempts failed. Last error: {last_error}"

    async def search_threat_intelligence_async(
        self,
        query: str,
        search_type: str = "general",
        max_results: int = 10
    ) -> Dict[str, Any]:
        """Async version of search_threat_intelligence with caching and retry.

        This is the async equivalent of search_threat_intelligence() for use in
        concurrent operations. Uses httpx for non-blocking HTTP requests.

        Args:
            query: Search query string
            search_type: Type of search (general, ioc, mitre, threat)
            max_results: Maximum number of results to return

        Returns:
            Dict with success, results, message keys
        """
        try:
            # Reset state to IDLE before starting
            self.state_manager.reset_to_idle()
            self.state_manager.transition_to(AgentState.PROCESSING, {
                "action": "starting_web_search_async",
                "query": query,
                "search_type": search_type
            })

            if not self.proxy_base_url or not self.internal_token:
                error_msg = (
                    "Proxy API is not configured. Set PROXY_BASE_URL and PROXY_INTERNAL_TOKEN."
                )
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "error": error_msg,
                    "message": error_msg,
                }

            # Check cache first (cache is thread-safe)
            cached_result = self._cache.get(query, search_type)
            if cached_result is not None:
                logging_config.log_web_search_debug(f"Cache hit for query: {query}")
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "web_search_completed_from_cache",
                    "results_count": cached_result.get("total_results", 0)
                })
                return cached_result

            proxy_url = f"{self.proxy_base_url}/v1/tavily/search"

            payload = {
                "query": query,
                "search_type": search_type,
                "max_results": max_results,
            }

            headers = {
                "Content-Type": "application/json",
                "X-Internal-Token": self.internal_token,
            }

            logging_config.log_web_search_debug("Web Search Debug (Async):")
            logging_config.log_web_search_debug(f"   Proxy URL: {proxy_url}")
            logging_config.log_web_search_debug(f"   Query: {query}")
            logging_config.log_web_search_debug(f"   Search Type: {search_type}")

            # Perform async search with retry logic
            response, error = await self._make_request_with_retry_async(proxy_url, payload, headers)

            if error:
                logger.error(f"Web search request error: {error}")
                self.state_manager.transition_to(AgentState.ERROR, {"error": error})
                return {
                    "success": False,
                    "error": error,
                    "message": "Web search request failed after retries"
                }

            if response is None:
                error_msg = "No response received from proxy"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "error": error_msg,
                    "message": error_msg
                }

            logging_config.log_web_search_debug(f"   Response Status: {response.status_code}")

            if response.status_code == 200:
                search_results = response.json()
                results_list = search_results.get('results', [])
                logging_config.log_web_search_debug(f"   Results found: {len(results_list)}")

                # Process and enhance results (still sync - fast operation)
                processed_results = self._process_search_results(search_results, search_type)

                # Store current search
                self.current_search = {
                    "query": query,
                    "search_type": search_type,
                    "results": processed_results,
                    "timestamp": str(self.state_manager.get_context().timestamp)
                }

                # Add to bounded search history
                self.search_history.append(self.current_search)

                # Build result
                result = {
                    "success": True,
                    "query": query,
                    "search_type": search_type,
                    "results": processed_results,
                    "total_results": len(processed_results),
                    "message": f"Found {len(processed_results)} results for '{query}'"
                }

                # Cache the result
                self._cache.set(query, search_type, result)

                # Update state to completed
                self.state_manager.transition_to(AgentState.COMPLETED, {
                    "action": "web_search_completed_async",
                    "results_count": len(processed_results)
                })

                return result
            else:
                error_text = response.text
                logger.error(f"Web search error response: {error_text}")
                error_msg = f"HTTP {response.status_code}: {error_text}"
                self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
                return {
                    "success": False,
                    "error": error_msg,
                    "message": f"Web search failed with HTTP {response.status_code}"
                }

        except Exception as e:
            error_msg = f"Unexpected error: {str(e)}"
            logger.error(f"Web search unexpected error: {error_msg}")
            self.state_manager.transition_to(AgentState.ERROR, {"error": error_msg})
            return {
                "success": False,
                "error": error_msg,
                "message": "Unexpected error during web search"
            }

    async def search_threat_feeds_async(self, query: str) -> Dict[str, Any]:
        """Async version of search_threat_feeds."""
        return await self.search_threat_intelligence_async(
            query=query,
            search_type="ioc",
            max_results=15
        )

    async def search_mitre_attck_async(self, query: str) -> Dict[str, Any]:
        """Async version of search_mitre_attck."""
        return await self.search_threat_intelligence_async(
            query=query,
            search_type="mitre",
            max_results=10
        )

    async def search_general_threats_async(self, query: str) -> Dict[str, Any]:
        """Async version of search_general_threats."""
        return await self.search_threat_intelligence_async(
            query=query,
            search_type="threat",
            max_results=10
        )
