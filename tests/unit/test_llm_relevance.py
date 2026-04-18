"""Tests for LLM-based search relevance scoring in WebSearchTool.

Validates:
- LLM relevance disabled uses keyword scoring (default path)
- LLM relevance enabled tries LLM scoring
- LLM relevance falls back to keyword scoring on LLM error
- Score extraction from various LLM response formats
"""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest

# Ensure src/ is on the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))


SAMPLE_RESULT = {
    "title": "New Ransomware Campaign Targets Financial Sector",
    "content": "A sophisticated ransomware group is exploiting a zero-day vulnerability in enterprise VPN appliances.",
    "score": 0.85,
    "url": "https://example.com/ransomware-2026",
}


def _make_tool(llm_relevance_enabled: bool):
    """Create a WebSearchTool with controlled LLM relevance config."""
    with patch("tools.web_search_tool.get_web_search_config") as mock_config:
        cfg = MagicMock()
        cfg.max_history_entries = 100
        cfg.cache_max_entries = 100
        cfg.cache_ttl_seconds = 900
        cfg.max_retries = 3
        cfg.retry_base_delay = 2.0
        cfg.request_timeout = 30
        cfg.llm_relevance_scoring = llm_relevance_enabled
        mock_config.return_value = cfg

        from tools.web_search_tool import WebSearchTool
        return WebSearchTool()


class TestLLMRelevanceDisabled:
    """When LLM relevance is disabled, keyword scoring is used."""

    def test_keyword_scoring_used(self):
        tool = _make_tool(llm_relevance_enabled=False)
        score = tool._calculate_relevance_score(SAMPLE_RESULT, "threat")
        assert isinstance(score, float)
        assert score >= SAMPLE_RESULT["score"]

    def test_keyword_scoring_unknown_search_type(self):
        tool = _make_tool(llm_relevance_enabled=False)
        score = tool._calculate_relevance_score(SAMPLE_RESULT, "unknown_type")
        assert score == SAMPLE_RESULT["score"]

    def test_keyword_scoring_ioc_type(self):
        tool = _make_tool(llm_relevance_enabled=False)
        result = {
            "title": "Malware Analysis Report",
            "content": "This trojan variant uses ransomware tactics and phishing emails",
            "score": 0.5,
        }
        score = tool._calculate_relevance_score(result, "ioc")
        assert score > result["score"]


class TestLLMRelevanceEnabled:
    """When LLM relevance is enabled, the LLM scorer is attempted."""

    @patch("langchain_openai.ChatOpenAI")
    def test_llm_scoring_used(self, mock_llm_cls):
        mock_response = MagicMock()
        mock_response.content = "85"
        mock_llm = MagicMock()
        mock_llm.invoke.return_value = mock_response
        mock_llm_cls.return_value = mock_llm

        tool = _make_tool(llm_relevance_enabled=True)
        score = tool._calculate_relevance_score_llm(SAMPLE_RESULT, "threat")
        assert score == 85.0

    @patch("langchain_openai.ChatOpenAI")
    def test_llm_scoring_fallback_on_error(self, mock_llm_cls):
        mock_llm_cls.side_effect = RuntimeError("LLM unavailable")

        tool = _make_tool(llm_relevance_enabled=True)
        # _calculate_relevance_score should catch the exception and fall back
        score = tool._calculate_relevance_score(SAMPLE_RESULT, "threat")
        assert isinstance(score, float)
        assert score >= SAMPLE_RESULT["score"]


class TestScoreExtraction:
    """Tests for parsing numeric scores from various LLM response formats."""

    def _invoke_llm_scoring(self, response_text: str) -> float:
        """Helper to test score extraction from LLM responses."""
        mock_response = MagicMock()
        mock_response.content = response_text

        mock_llm = MagicMock()
        mock_llm.invoke.return_value = mock_response

        with patch("langchain_openai.ChatOpenAI", return_value=mock_llm):
            tool = _make_tool(llm_relevance_enabled=True)
            return tool._calculate_relevance_score_llm(SAMPLE_RESULT, "threat")

    def test_plain_number(self):
        assert self._invoke_llm_scoring("75") == 75.0

    def test_number_with_text(self):
        assert self._invoke_llm_scoring("The relevance score is 92.") == 92.0

    def test_number_capped_at_100(self):
        assert self._invoke_llm_scoring("150") == 100.0

    def test_zero_score(self):
        assert self._invoke_llm_scoring("0") == 0.0

    def test_no_number_falls_back_to_base_score(self):
        score = self._invoke_llm_scoring("I cannot determine a score.")
        assert score == SAMPLE_RESULT["score"]

    def test_number_in_sentence(self):
        assert self._invoke_llm_scoring("I would rate this 88 out of 100") == 88.0
