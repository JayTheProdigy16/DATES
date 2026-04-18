"""
Unit tests for WebSearchTool improvements.

Tests cover:
- Retry logic with exponential backoff
- Result caching with TTL
- Bounded search history
- Cache statistics and cleanup
"""

import os
import sys
import pytest
import time
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch, Mock
from collections import deque

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


class TestSearchCache:
    """Tests for the SearchCache class."""

    def test_cache_set_and_get(self):
        """Test basic cache set and get operations."""
        from tools.web_search_tool import SearchCache

        cache = SearchCache(max_entries=10, ttl_seconds=300)

        # Set a value
        result = {"success": True, "results": [{"title": "Test"}]}
        cache.set("test query", "threat", result)

        # Get it back
        cached = cache.get("test query", "threat")
        assert cached is not None
        assert cached["success"] is True
        assert cached["results"][0]["title"] == "Test"

    def test_cache_miss_returns_none(self):
        """Test that cache miss returns None."""
        from tools.web_search_tool import SearchCache

        cache = SearchCache()
        assert cache.get("nonexistent", "threat") is None

    def test_cache_key_includes_search_type(self):
        """Test that different search types have different cache keys."""
        from tools.web_search_tool import SearchCache

        cache = SearchCache()

        cache.set("query", "threat", {"type": "threat"})
        cache.set("query", "mitre", {"type": "mitre"})

        assert cache.get("query", "threat")["type"] == "threat"
        assert cache.get("query", "mitre")["type"] == "mitre"

    def test_cache_expiration(self):
        """Test that expired entries are not returned."""
        from tools.web_search_tool import SearchCache, CacheEntry

        cache = SearchCache(ttl_seconds=1)
        cache.set("query", "threat", {"data": "test"})

        # Should be available immediately
        assert cache.get("query", "threat") is not None

        # Wait for expiration
        time.sleep(1.5)

        # Should be expired
        assert cache.get("query", "threat") is None

    def test_cache_lru_eviction(self):
        """Test that LRU eviction works when cache is full."""
        from tools.web_search_tool import SearchCache

        cache = SearchCache(max_entries=3, ttl_seconds=300)

        # Fill cache
        cache.set("query1", "threat", {"id": 1})
        cache.set("query2", "threat", {"id": 2})
        cache.set("query3", "threat", {"id": 3})

        # Access query1 to make it recently used
        cache.get("query1", "threat")

        # Add another entry, should evict query2 (LRU)
        cache.set("query4", "threat", {"id": 4})

        # query1 should still be there (accessed recently)
        assert cache.get("query1", "threat") is not None
        # query2 should be evicted
        assert cache.get("query2", "threat") is None
        # query3 and query4 should be there
        assert cache.get("query3", "threat") is not None
        assert cache.get("query4", "threat") is not None

    def test_cache_clear(self):
        """Test cache clear operation."""
        from tools.web_search_tool import SearchCache

        cache = SearchCache()
        cache.set("query1", "threat", {"data": 1})
        cache.set("query2", "threat", {"data": 2})

        cache.clear()

        assert cache.get("query1", "threat") is None
        assert cache.get("query2", "threat") is None

    def test_cache_stats(self):
        """Test cache statistics."""
        from tools.web_search_tool import SearchCache

        cache = SearchCache(max_entries=100, ttl_seconds=900)
        cache.set("query1", "threat", {"data": 1})
        cache.set("query2", "threat", {"data": 2})

        stats = cache.stats()

        assert stats["entries"] == 2
        assert stats["max_entries"] == 100
        assert stats["ttl_seconds"] == 900

    def test_cache_cleanup_expired(self):
        """Test cleanup of expired entries."""
        from tools.web_search_tool import SearchCache

        cache = SearchCache(ttl_seconds=1)
        cache.set("query1", "threat", {"data": 1})
        cache.set("query2", "threat", {"data": 2})

        # Wait for expiration
        time.sleep(1.5)

        # Add a fresh entry
        cache.set("query3", "threat", {"data": 3})

        # Cleanup should remove expired entries
        removed = cache.cleanup_expired()
        assert removed == 2

        # Fresh entry should remain
        assert cache.get("query3", "threat") is not None


class TestRetryLogic:
    """Tests for retry logic with exponential backoff."""

    @pytest.fixture
    def web_search_tool(self):
        """Create WebSearchTool with mocked config."""
        with patch('tools.web_search_tool.config') as mock_config:
            mock_config.PROXY_BASE_URL = "http://test:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"

            from tools.web_search_tool import WebSearchTool
            tool = WebSearchTool()
            return tool

    def test_successful_request_no_retry(self, web_search_tool):
        """Test that successful requests don't trigger retry."""
        tool = web_search_tool

        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"results": []}

        with patch('requests.post', return_value=mock_response) as mock_post:
            response, error = tool._make_request_with_retry(
                "http://test/api",
                {"query": "test"},
                {"Content-Type": "application/json"}
            )

            assert response is not None
            assert error is None
            assert mock_post.call_count == 1

    def test_client_error_no_retry(self, web_search_tool):
        """Test that 4xx errors don't trigger retry."""
        tool = web_search_tool

        mock_response = Mock()
        mock_response.status_code = 400
        mock_response.text = "Bad Request"

        with patch('requests.post', return_value=mock_response) as mock_post:
            response, error = tool._make_request_with_retry(
                "http://test/api",
                {"query": "test"},
                {"Content-Type": "application/json"}
            )

            # Should return the error response without retry
            assert response is not None
            assert response.status_code == 400
            assert mock_post.call_count == 1

    def test_server_error_triggers_retry(self, web_search_tool):
        """Test that 5xx errors trigger retry with backoff."""
        tool = web_search_tool
        tool._max_retries = 3
        tool._retry_base_delay = 0.1  # Fast for testing

        # First two calls fail, third succeeds
        mock_fail = Mock()
        mock_fail.status_code = 500
        mock_fail.text = "Internal Server Error"

        mock_success = Mock()
        mock_success.status_code = 200

        with patch('requests.post', side_effect=[mock_fail, mock_fail, mock_success]) as mock_post:
            response, error = tool._make_request_with_retry(
                "http://test/api",
                {"query": "test"},
                {"Content-Type": "application/json"}
            )

            assert response is not None
            assert response.status_code == 200
            assert mock_post.call_count == 3

    def test_all_retries_exhausted(self, web_search_tool):
        """Test behavior when all retries are exhausted."""
        tool = web_search_tool
        tool._max_retries = 3
        tool._retry_base_delay = 0.1

        mock_fail = Mock()
        mock_fail.status_code = 500
        mock_fail.text = "Internal Server Error"

        with patch('requests.post', return_value=mock_fail) as mock_post:
            response, error = tool._make_request_with_retry(
                "http://test/api",
                {"query": "test"},
                {"Content-Type": "application/json"}
            )

            assert response is None
            assert error is not None
            assert "All 3 retry attempts failed" in error
            assert mock_post.call_count == 3

    def test_timeout_triggers_retry(self, web_search_tool):
        """Test that timeouts trigger retry."""
        import requests

        tool = web_search_tool
        tool._max_retries = 2
        tool._retry_base_delay = 0.1

        mock_success = Mock()
        mock_success.status_code = 200

        with patch('requests.post', side_effect=[
            requests.exceptions.Timeout("Timeout"),
            mock_success
        ]) as mock_post:
            response, error = tool._make_request_with_retry(
                "http://test/api",
                {"query": "test"},
                {"Content-Type": "application/json"}
            )

            assert response is not None
            assert response.status_code == 200
            assert mock_post.call_count == 2


class TestBoundedSearchHistory:
    """Tests for bounded search history using deque."""

    def test_history_uses_deque(self):
        """Verify search history is a deque with maxlen."""
        with patch('tools.web_search_tool.config') as mock_config:
            mock_config.PROXY_BASE_URL = "http://test:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"

            from tools.web_search_tool import WebSearchTool
            tool = WebSearchTool()

            assert isinstance(tool.search_history, deque)
            assert tool.search_history.maxlen is not None

    def test_history_bounded_at_max(self):
        """Test that history doesn't grow beyond max size."""
        with patch('tools.web_search_tool.config') as mock_config:
            mock_config.PROXY_BASE_URL = "http://test:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"

            # Set small max for testing
            with patch.dict(os.environ, {"WEBSEARCH_MAX_HISTORY": "5"}):
                from core.triage_config import reload_config
                reload_config()

                from tools.web_search_tool import WebSearchTool
                tool = WebSearchTool()

                # Add more than max entries
                for i in range(10):
                    tool.search_history.append({"query": f"query{i}"})

                # Should be capped at maxlen
                assert len(tool.search_history) <= tool.search_history.maxlen

    def test_history_fifo_eviction(self):
        """Test that oldest entries are evicted first."""
        with patch('tools.web_search_tool.config') as mock_config:
            mock_config.PROXY_BASE_URL = "http://test:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"

            from tools.web_search_tool import WebSearchTool
            tool = WebSearchTool()

            # Set small maxlen for testing
            tool.search_history = deque(maxlen=3)

            tool.search_history.append({"query": "first"})
            tool.search_history.append({"query": "second"})
            tool.search_history.append({"query": "third"})
            tool.search_history.append({"query": "fourth"})

            # First entry should be evicted
            queries = [h["query"] for h in tool.search_history]
            assert "first" not in queries
            assert "fourth" in queries

    def test_get_search_history_returns_list(self):
        """Test that get_search_history returns a list."""
        with patch('tools.web_search_tool.config') as mock_config:
            mock_config.PROXY_BASE_URL = "http://test:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"

            from tools.web_search_tool import WebSearchTool
            tool = WebSearchTool()

            tool.search_history.append({"query": "test"})

            history = tool.get_search_history()
            assert isinstance(history, list)
            assert len(history) == 1


class TestCacheIntegration:
    """Integration tests for caching in search flow."""

    def test_cache_hit_skips_request(self):
        """Test that cache hit skips HTTP request."""
        with patch('tools.web_search_tool.config') as mock_config:
            mock_config.PROXY_BASE_URL = "http://test:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"

            from tools.web_search_tool import WebSearchTool
            tool = WebSearchTool()

            # Pre-populate cache
            cached_result = {
                "success": True,
                "query": "test query",
                "search_type": "threat",
                "results": [{"title": "Cached Result"}],
                "total_results": 1,
                "message": "From cache"
            }
            tool._cache.set("test query", "threat", cached_result)

            # Search should hit cache
            with patch('requests.post') as mock_post:
                result = tool.search_threat_intelligence("test query", "threat")

                # Should not make HTTP request
                mock_post.assert_not_called()

                # Should return cached result
                assert result["success"] is True
                assert result["results"][0]["title"] == "Cached Result"

    def test_cache_miss_makes_request(self):
        """Test that cache miss makes HTTP request and caches result."""
        with patch('tools.web_search_tool.config') as mock_config:
            mock_config.PROXY_BASE_URL = "http://test:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"

            from tools.web_search_tool import WebSearchTool
            tool = WebSearchTool()

            mock_response = Mock()
            mock_response.status_code = 200
            mock_response.json.return_value = {
                "results": [{"title": "Fresh Result", "content": "", "score": 0.9}]
            }

            with patch.object(tool, '_make_request_with_retry', return_value=(mock_response, None)):
                result = tool.search_threat_intelligence("new query", "threat")

                assert result["success"] is True

                # Should be cached now
                cached = tool._cache.get("new query", "threat")
                assert cached is not None
