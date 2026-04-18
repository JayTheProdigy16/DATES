"""
Tests for Jira adapter integration into the production pipeline.

Validates:
- Jira adapter initialization when JIRA_API_URL is configured
- Jira adapter skipped when JIRA_API_URL is not set
- Auto-create triggers for CRITICAL and HIGH severity
- Auto-create skips for MEDIUM and LOW severity
- Graceful error handling on Jira failure
- Severity label resolution from state
"""

import os
import sys

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from communication.base_adapter import (
    CommunicationChannel,
    CommunicationResult,
    Message,
    MessagePriority,
)
from core.state_manager import AgentState


def _make_state(**overrides):
    """Create a minimal SecurityAnalystState-like object for testing."""
    state = MagicMock()
    state.current_state = AgentState.PROCESSING
    state.current_ticket = overrides.get(
        "current_ticket",
        {"case_number": "CS-100", "title": "Test Incident", "severity": "medium"},
    )
    state.triage_results = overrides.get("triage_results", None)
    state.phase_results = overrides.get("phase_results", None)
    state.verdict_severity = overrides.get("verdict_severity", None)
    state.phase_start_time = None
    return state


def _make_recommendation():
    """Create a minimal Recommendation-like object for testing."""
    rec = MagicMock()
    rec.routing = {"channels": ["ticket"]}
    rec.reasoning = "Malware detected on endpoint"
    rec.action = MagicMock(value="isolate_endpoint")
    rec.tier = MagicMock(value="escalate")
    rec.confidence = 85.0
    rec.to_dict.return_value = {"action": "isolate_endpoint"}
    return rec


class TestJiraAdapterInitialization:
    """Tests for Jira adapter initialization in _init_communication."""

    @patch("communication.jira_adapter.JiraAdapter")
    def test_jira_initializes_when_url_set(self, mock_jira_cls):
        """Jira adapter should initialize when JIRA_API_URL is configured."""
        mock_instance = MagicMock()
        mock_instance.enabled = True
        mock_jira_cls.return_value = mock_instance

        env = {
            "JIRA_API_URL": "https://jira.example.com",
            "JIRA_API_TOKEN": "test-token",
            "USE_DYNAMODB": "false",
        }
        with patch.dict(os.environ, env, clear=False):
            with patch("main_production_enhanced.DatabaseManager"):
                with patch("main_production_enhanced.DatabaseTool"):
                    with patch("main_production_enhanced.ResearchTriageAgent"):
                        with patch("main_production_enhanced.WebSearchTool"):
                            with patch("main_production_enhanced.StateManager"):
                                with patch("main_production_enhanced.DecisionEngine"):
                                    from main_production_enhanced import (
                                        ProductionSecurityAnalyst,
                                    )

                                    analyst = ProductionSecurityAnalyst()

        assert analyst.jira_adapter is not None

    def test_jira_skips_when_url_not_set(self):
        """Jira adapter should remain None when JIRA_API_URL is not set."""
        env_without_jira = {
            "USE_DYNAMODB": "false",
        }
        with patch.dict(os.environ, env_without_jira, clear=False):
            # Remove JIRA_API_URL if present
            os.environ.pop("JIRA_API_URL", None)
            with patch("main_production_enhanced.DatabaseManager"):
                with patch("main_production_enhanced.DatabaseTool"):
                    with patch("main_production_enhanced.ResearchTriageAgent"):
                        with patch("main_production_enhanced.WebSearchTool"):
                            with patch("main_production_enhanced.StateManager"):
                                with patch("main_production_enhanced.DecisionEngine"):
                                    from main_production_enhanced import (
                                        ProductionSecurityAnalyst,
                                    )

                                    analyst = ProductionSecurityAnalyst()

        assert analyst.jira_adapter is None

    @patch("communication.jira_adapter.JiraAdapter")
    def test_jira_skips_when_not_enabled(self, mock_jira_cls):
        """Jira adapter should remain None when adapter reports not enabled."""
        mock_instance = MagicMock()
        mock_instance.enabled = False
        mock_jira_cls.return_value = mock_instance

        env = {
            "JIRA_API_URL": "https://jira.example.com",
            "USE_DYNAMODB": "false",
        }
        with patch.dict(os.environ, env, clear=False):
            with patch("main_production_enhanced.DatabaseManager"):
                with patch("main_production_enhanced.DatabaseTool"):
                    with patch("main_production_enhanced.ResearchTriageAgent"):
                        with patch("main_production_enhanced.WebSearchTool"):
                            with patch("main_production_enhanced.StateManager"):
                                with patch("main_production_enhanced.DecisionEngine"):
                                    from main_production_enhanced import (
                                        ProductionSecurityAnalyst,
                                    )

                                    analyst = ProductionSecurityAnalyst()

        assert analyst.jira_adapter is None


class TestJiraAutoCreate:
    """Tests for CRITICAL/HIGH auto-create logic in _phase_communication."""

    @pytest.mark.asyncio
    async def test_auto_create_for_critical_severity(self):
        """Jira ticket should be created for CRITICAL severity."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst.communication_manager = None  # No other adapters

        mock_jira = AsyncMock()
        mock_jira.send.return_value = CommunicationResult(
            success=True,
            channel=CommunicationChannel.TICKET,
            message_id="SEC-42",
            metadata={"issue_key": "SEC-42"},
        )
        analyst.jira_adapter = mock_jira

        state = _make_state(triage_results={"severity_score": 9})
        recommendation = _make_recommendation()

        # Call the real method on the mock
        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)
        analyst._phase_communication = ProductionSecurityAnalyst._phase_communication.__get__(analyst)

        results = await analyst._phase_communication(state, recommendation)

        mock_jira.send.assert_called_once()
        sent_msg = mock_jira.send.call_args[0][0]
        assert "[EVAA] CRITICAL:" in sent_msg.subject
        assert sent_msg.priority == MessagePriority.CRITICAL
        assert len(results) == 1
        assert results[0].metadata["issue_key"] == "SEC-42"

    @pytest.mark.asyncio
    async def test_auto_create_for_high_severity(self):
        """Jira ticket should be created for HIGH severity."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst.communication_manager = None

        mock_jira = AsyncMock()
        mock_jira.send.return_value = CommunicationResult(
            success=True,
            channel=CommunicationChannel.TICKET,
            message_id="SEC-43",
            metadata={"issue_key": "SEC-43"},
        )
        analyst.jira_adapter = mock_jira

        state = _make_state(triage_results={"severity_score": 7})
        recommendation = _make_recommendation()

        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)
        analyst._phase_communication = ProductionSecurityAnalyst._phase_communication.__get__(analyst)

        results = await analyst._phase_communication(state, recommendation)

        mock_jira.send.assert_called_once()
        sent_msg = mock_jira.send.call_args[0][0]
        assert "[EVAA] HIGH:" in sent_msg.subject
        assert sent_msg.priority == MessagePriority.HIGH
        assert len(results) == 1

    @pytest.mark.asyncio
    async def test_auto_create_skips_medium_severity(self):
        """Jira ticket should NOT be created for MEDIUM severity."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst.communication_manager = None

        mock_jira = AsyncMock()
        analyst.jira_adapter = mock_jira

        state = _make_state(triage_results={"severity_score": 5})
        recommendation = _make_recommendation()

        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)
        analyst._phase_communication = ProductionSecurityAnalyst._phase_communication.__get__(analyst)

        results = await analyst._phase_communication(state, recommendation)

        mock_jira.send.assert_not_called()
        assert len(results) == 0

    @pytest.mark.asyncio
    async def test_auto_create_skips_low_severity(self):
        """Jira ticket should NOT be created for LOW severity."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst.communication_manager = None

        mock_jira = AsyncMock()
        analyst.jira_adapter = mock_jira

        state = _make_state(triage_results={"severity_score": 2})
        recommendation = _make_recommendation()

        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)
        analyst._phase_communication = ProductionSecurityAnalyst._phase_communication.__get__(analyst)

        results = await analyst._phase_communication(state, recommendation)

        mock_jira.send.assert_not_called()
        assert len(results) == 0

    @pytest.mark.asyncio
    async def test_auto_create_handles_jira_failure(self):
        """Jira failure should be logged but not raise an exception."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst.communication_manager = None

        mock_jira = AsyncMock()
        mock_jira.send.return_value = CommunicationResult(
            success=False,
            channel=CommunicationChannel.TICKET,
            error="Jira API returned 500",
        )
        analyst.jira_adapter = mock_jira

        state = _make_state(triage_results={"severity_score": 9})
        recommendation = _make_recommendation()

        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)
        analyst._phase_communication = ProductionSecurityAnalyst._phase_communication.__get__(analyst)

        # Should not raise
        results = await analyst._phase_communication(state, recommendation)

        mock_jira.send.assert_called_once()
        # Failed result should not be appended
        assert len(results) == 0

    @pytest.mark.asyncio
    async def test_auto_create_handles_jira_exception(self):
        """Jira exception should be caught and logged gracefully."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst.communication_manager = None

        mock_jira = AsyncMock()
        mock_jira.send.side_effect = ConnectionError("Network unreachable")
        analyst.jira_adapter = mock_jira

        state = _make_state(triage_results={"severity_score": 8})
        recommendation = _make_recommendation()

        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)
        analyst._phase_communication = ProductionSecurityAnalyst._phase_communication.__get__(analyst)

        # Should not raise
        results = await analyst._phase_communication(state, recommendation)
        assert len(results) == 0

    @pytest.mark.asyncio
    async def test_no_jira_adapter_skips_silently(self):
        """When jira_adapter is None, communication should proceed without error."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst.communication_manager = None
        analyst.jira_adapter = None

        state = _make_state(triage_results={"severity_score": 9})
        recommendation = _make_recommendation()

        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)
        analyst._phase_communication = ProductionSecurityAnalyst._phase_communication.__get__(analyst)

        results = await analyst._phase_communication(state, recommendation)
        assert len(results) == 0


class TestSeverityResolution:
    """Tests for _resolve_severity_label helper."""

    def test_verdict_severity_takes_priority(self):
        """Verdict system severity should be used when available."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)

        state = _make_state(triage_results={"severity_score": 3})
        state.verdict_severity = "CRITICAL"
        assert analyst._resolve_severity_label(state) == "CRITICAL"

    def test_triage_score_critical(self):
        """severity_score >= 8 should resolve to CRITICAL."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)

        state = _make_state(triage_results={"severity_score": 10})
        assert analyst._resolve_severity_label(state) == "CRITICAL"

    def test_triage_score_high(self):
        """severity_score 6-7 should resolve to HIGH."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)

        state = _make_state(triage_results={"severity_score": 6})
        assert analyst._resolve_severity_label(state) == "HIGH"

    def test_triage_score_medium(self):
        """severity_score 4-5 should resolve to MEDIUM."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)

        state = _make_state(triage_results={"severity_score": 5})
        assert analyst._resolve_severity_label(state) == "MEDIUM"

    def test_triage_score_low(self):
        """severity_score < 4 should resolve to LOW."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)

        state = _make_state(triage_results={"severity_score": 2})
        assert analyst._resolve_severity_label(state) == "LOW"

    def test_fallback_to_ticket_severity(self):
        """When no triage or verdict, should use ticket severity."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)

        state = _make_state(
            current_ticket={"case_number": "CS-200", "title": "Test", "severity": "high"},
        )
        assert analyst._resolve_severity_label(state) == "HIGH"

    def test_fallback_default_medium(self):
        """When no data available, should default to MEDIUM."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = MagicMock(spec=ProductionSecurityAnalyst)
        analyst._resolve_severity_label = ProductionSecurityAnalyst._resolve_severity_label.__get__(analyst)

        state = _make_state()
        state.current_ticket = None
        state.triage_results = None
        state.phase_results = None
        assert analyst._resolve_severity_label(state) == "MEDIUM"
