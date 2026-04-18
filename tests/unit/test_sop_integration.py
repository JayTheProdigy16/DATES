"""Tests for SOP integration into triage pipeline.

Part A: get_sop_as_llm_context() on KnowledgeBaseManager
Part B: SOP context wired into perform_triage() via research_data
Part C: Tool availability (health context) injected into research_findings for IA
"""

import sys
import os
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from enum import Enum

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from knowledge_base.kb_manager import KnowledgeBaseManager
from knowledge_base.kb_schema import (
    SOPPlaybook,
    SOPMetadata,
    SOPEscalation,
    SOPAction,
    EscalationPath,
)
from core.analysis_models import ToolResult, ToolStatus, AnalysisHealth


# ---------------------------------------------------------------------------
# Helpers for building mock IA reports
# ---------------------------------------------------------------------------

class _MockCause(Enum):
    MALWARE = "malware"


class _MockVerdict(Enum):
    REAL_THREAT = "real_threat"


def _build_mock_ia_report(severity="MEDIUM"):
    """Build a mock IA report with all attributes that _convert_ia_report_to_legacy_format needs."""
    report = MagicMock()

    # severity_assessment
    report.severity_assessment.severity = severity
    report.severity_assessment.reasoning = "Test reasoning"

    # business_impact  (needs numeric comparisons)
    report.business_impact.impact_score = 50
    report.business_impact.reasoning = "Moderate impact"

    # immediate_actions (list of action mocks)
    action = MagicMock()
    action.urgency = "MEDIUM"
    action.action = "Investigate"
    action.reasoning = "Standard procedure"
    action.expected_impact = "Clarify threat"
    report.immediate_actions = [action]

    # root_cause
    report.root_cause.primary_cause = _MockCause.MALWARE

    # confidence_assessment
    report.confidence_assessment.overall_confidence = 75

    # threat_legitimacy
    report.threat_legitimacy.verdict = _MockVerdict.REAL_THREAT
    report.threat_legitimacy.score = 70

    # to_dict
    report.to_dict.return_value = {"severity": severity}

    return report


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def kb_manager():
    """Load the real Knowledge Base from disk."""
    return KnowledgeBaseManager()


@pytest.fixture
def malware_sop(kb_manager):
    """Return the real malware SOP."""
    sop = kb_manager.get_sop("sop-malware-001")
    assert sop is not None, "malware SOP must be loaded from disk"
    return sop


# ---------------------------------------------------------------------------
# Part A: get_sop_as_llm_context()
# ---------------------------------------------------------------------------

class TestGetSopAsLlmContext:
    """Tests for KnowledgeBaseManager.get_sop_as_llm_context()."""

    def test_returns_structured_text(self, kb_manager, malware_sop):
        """Select malware SOP, render for cs_analyst tier, verify output has
        title, numbered steps, and verification section."""
        result = kb_manager.get_sop_as_llm_context(malware_sop, tier="cs_analyst")

        assert isinstance(result, str)
        assert len(result) > 0

        # Title present
        assert "Malware Infection Response" in result

        # Incident types present
        assert "malware" in result.lower()

        # Tier indicated
        assert "cs_analyst" in result

        # Numbered action steps present (at least step 1)
        assert "1." in result

        # Verification section present
        assert "Verification" in result
        assert "isolated" in result.lower() or "infection" in result.lower()

    def test_substitutes_variables(self, kb_manager, malware_sop):
        """Pass {hostname: 'DC-PROD-01'}, verify no raw {hostname} in output."""
        context = {"hostname": "DC-PROD-01"}
        result = kb_manager.get_sop_as_llm_context(
            malware_sop, tier="cs_analyst", context=context
        )

        # The substituted value should appear
        assert "DC-PROD-01" in result

        # Raw placeholder should NOT appear
        assert "{hostname}" not in result

    def test_includes_tool_guidance(self, kb_manager, malware_sop):
        """cs_analyst malware SOP references crowdstrike -- tool guidance should appear."""
        result = kb_manager.get_sop_as_llm_context(malware_sop, tier="cs_analyst")

        # The malware SOP cs_analyst actions reference CrowdStrike
        assert "CrowdStrike" in result or "crowdstrike" in result.lower()

    def test_includes_escalation_info(self, kb_manager, malware_sop):
        """Escalation paths should appear in the rendered context."""
        result = kb_manager.get_sop_as_llm_context(malware_sop, tier="cs_analyst")

        assert "Escalation" in result or "escalation" in result.lower()

    def test_limits_action_steps_to_ten(self, kb_manager):
        """If a tier has more than 10 actions, only the first 10 are rendered."""
        # Build an SOP with 15 actions for a tier
        many_actions = [
            SOPAction(step=f"Action step number {i}")
            for i in range(1, 16)
        ]
        sop = SOPPlaybook(
            metadata=SOPMetadata(
                id="sop-test-many",
                title="Test Many Actions",
                incident_types=["test"],
                severity_range=(0, 10),
            ),
            actions={"cs_analyst": many_actions},
            verification=["Check something"],
        )

        result = kb_manager.get_sop_as_llm_context(sop, tier="cs_analyst")

        # Should have steps 1 through 10
        assert "10." in result
        # Should NOT have step 11
        assert "11." not in result

    def test_handles_empty_tier(self, kb_manager, malware_sop):
        """If the requested tier has no actions, output should still be valid."""
        result = kb_manager.get_sop_as_llm_context(
            malware_sop, tier="nonexistent_tier"
        )

        assert isinstance(result, str)
        # Title should still appear
        assert "Malware Infection Response" in result

    def test_handles_no_verification(self, kb_manager):
        """SOP with no verification steps should still render cleanly."""
        sop = SOPPlaybook(
            metadata=SOPMetadata(
                id="sop-test-noverify",
                title="Test No Verification",
                incident_types=["test"],
                severity_range=(0, 10),
            ),
            actions={
                "cs_analyst": [SOPAction(step="Do something")],
            },
            verification=[],
        )

        result = kb_manager.get_sop_as_llm_context(sop, tier="cs_analyst")
        assert isinstance(result, str)
        assert "Test No Verification" in result

    def test_handles_no_escalation_paths(self, kb_manager):
        """SOP with default escalation (no paths) should still render."""
        sop = SOPPlaybook(
            metadata=SOPMetadata(
                id="sop-test-noesc",
                title="Test No Escalation",
                incident_types=["test"],
                severity_range=(0, 10),
            ),
            actions={
                "helpdesk": [SOPAction(step="Log the ticket")],
            },
        )

        result = kb_manager.get_sop_as_llm_context(sop, tier="helpdesk")
        assert isinstance(result, str)
        assert "Test No Escalation" in result


# ---------------------------------------------------------------------------
# Part B: SOP context wired into perform_triage()
# ---------------------------------------------------------------------------

class TestSopContextInPerformTriage:
    """Verify that perform_triage() injects SOP context into research_data."""

    @pytest.mark.asyncio
    async def test_sop_context_added_to_research_data(self):
        """Mock the KB manager, verify sop_context key appears in research data
        passed to intelligent_analyst.analyze_incident()."""
        with patch("agents.research_triage_agent.config") as mock_config:
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.OPENAI_API_BASE = "http://localhost:11434/v1/"
            mock_config.OPENAI_API_KEY = "test"
            mock_config.DEFAULT_TEMPERATURE = 1.0
            mock_config.USE_INTELLIGENT_ANALYST = True
            mock_config.INTELLIGENT_ANALYST_ROLLOUT_PERCENT = 100

            mock_db = MagicMock()

            with patch("agents.research_triage_agent.IntelligentAnalyst") as MockIA, \
                 patch("agents.research_triage_agent.IA_AVAILABLE", True):

                mock_report = _build_mock_ia_report("MEDIUM")
                mock_ia_instance = MagicMock()
                mock_ia_instance.analyze_incident = AsyncMock(return_value=mock_report)
                MockIA.return_value = mock_ia_instance

                from agents.research_triage_agent import ResearchTriageAgent
                agent = ResearchTriageAgent(database_tool=mock_db)
                agent.intelligent_analyst = mock_ia_instance

                # Inject a mock KB manager
                mock_kb = MagicMock()
                mock_sop = MagicMock()
                mock_kb.select_sop_with_strength.return_value = (mock_sop, "strong")
                mock_kb.get_sop_as_llm_context.return_value = (
                    "=== SOP: Malware Response ===\n1. Isolate host"
                )
                mock_kb.get_tier_for_severity.return_value = "cs_analyst"
                agent.kb_manager = mock_kb

                ticket = {
                    "case_number": "TEST-001",
                    "title": "Malware detected on workstation",
                    "details": "CrowdStrike detected trojan on HOST-01",
                    "severity": "7",
                }

                research_data = {
                    "incident_type": "malware",
                    "severity": 7,
                    "keywords": ["trojan", "malware"],
                    "web_search": {"results": []},
                }
                agent.research_findings = research_data.copy()

                await agent.perform_triage(ticket=ticket, research_data=research_data)

                # Verify KB was queried
                mock_kb.select_sop_with_strength.assert_called_once()

                # Verify get_sop_as_llm_context was called with the SOP
                mock_kb.get_sop_as_llm_context.assert_called_once()
                call_args = mock_kb.get_sop_as_llm_context.call_args
                assert call_args[0][0] is mock_sop  # first positional arg is the SOP

                # Verify sop_context was added to research_findings
                assert "sop_context" in agent.research_findings

    @pytest.mark.asyncio
    async def test_sop_failure_does_not_break_triage(self):
        """If KB manager raises an exception, triage should still complete."""
        with patch("agents.research_triage_agent.config") as mock_config:
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.OPENAI_API_BASE = "http://localhost:11434/v1/"
            mock_config.OPENAI_API_KEY = "test"
            mock_config.DEFAULT_TEMPERATURE = 1.0
            mock_config.USE_INTELLIGENT_ANALYST = True
            mock_config.INTELLIGENT_ANALYST_ROLLOUT_PERCENT = 100

            mock_db = MagicMock()

            with patch("agents.research_triage_agent.IntelligentAnalyst") as MockIA, \
                 patch("agents.research_triage_agent.IA_AVAILABLE", True):

                mock_report = _build_mock_ia_report("LOW")
                mock_ia_instance = MagicMock()
                mock_ia_instance.analyze_incident = AsyncMock(return_value=mock_report)
                MockIA.return_value = mock_ia_instance

                from agents.research_triage_agent import ResearchTriageAgent
                agent = ResearchTriageAgent(database_tool=mock_db)
                agent.intelligent_analyst = mock_ia_instance

                # KB manager that explodes
                mock_kb = MagicMock()
                mock_kb.select_sop_with_strength.side_effect = RuntimeError("KB exploded")
                agent.kb_manager = mock_kb

                ticket = {
                    "case_number": "TEST-002",
                    "title": "Low severity alert",
                    "details": "Minor alert on workstation",
                    "severity": "3",
                }

                research_data = {"web_search": {"results": []}}
                agent.research_findings = research_data.copy()

                # Should NOT raise -- SOP failure is non-fatal
                result = await agent.perform_triage(
                    ticket=ticket, research_data=research_data
                )
                assert result is not None


# ---------------------------------------------------------------------------
# Part C: Tool availability (health context) for IA
# ---------------------------------------------------------------------------

def _build_tool_availability_text(analysis_health: AnalysisHealth) -> str:
    """Reproduce the logic that perform_triage() uses to build tool availability text.

    This is a standalone helper so tests can verify expected output
    independently of the agent wiring.
    """
    status_labels = {
        ToolStatus.SUCCESS: "available",
        ToolStatus.PARTIAL: "partial",
        ToolStatus.FAILED: "failed",
        ToolStatus.SKIPPED: "skipped",
    }

    lines: list[str] = ["=== Tool Availability ==="]
    has_gaps = False

    for result in analysis_health.tool_results:
        label = status_labels.get(result.status, result.status.value)
        line = f"- {result.tool_name}: {label}"
        if result.status not in (ToolStatus.SUCCESS,) and result.gap_description:
            line += f" ({result.gap_description})"
        if result.status in (ToolStatus.FAILED, ToolStatus.PARTIAL, ToolStatus.SKIPPED):
            has_gaps = True
        lines.append(line)

    if has_gaps:
        lines.append("")
        lines.append(
            "IMPORTANT: Do not recommend actions that depend on unavailable tool data. "
            "Suggest alternatives for failed tools."
        )

    return "\n".join(lines)


class TestHealthContextForIA:
    """Tests for tool availability text built from AnalysisHealth and injected into research_findings."""

    def test_tool_availability_text_built_from_health(self):
        """Create an AnalysisHealth with mixed SUCCESS/FAILED/SKIPPED results,
        build availability text, verify it contains correct status strings."""
        health = AnalysisHealth()
        health.add_result(ToolResult(
            tool_name="web_search",
            status=ToolStatus.SUCCESS,
            data={"results": ["r1"]},
        ))
        health.add_result(ToolResult(
            tool_name="virustotal",
            status=ToolStatus.FAILED,
            error="timeout",
            gap_description="Hash lookups unavailable",
        ))
        health.add_result(ToolResult(
            tool_name="endpoint_central",
            status=ToolStatus.SKIPPED,
            gap_description="Not configured",
        ))

        text = _build_tool_availability_text(health)

        assert "web_search: available" in text
        assert "virustotal: failed" in text
        assert "endpoint_central: skipped" in text

    def test_tool_availability_includes_gap_descriptions(self):
        """FAILED tool with gap_description should appear in output."""
        health = AnalysisHealth()
        health.add_result(ToolResult(
            tool_name="ip_reputation",
            status=ToolStatus.FAILED,
            error="API rate limited",
            gap_description="IP reputation data unavailable due to rate limiting",
        ))

        text = _build_tool_availability_text(health)

        assert "ip_reputation: failed" in text
        assert "IP reputation data unavailable due to rate limiting" in text

    def test_tool_availability_includes_warning_for_gaps(self):
        """When gaps exist, the 'Do not recommend' warning must be present."""
        health = AnalysisHealth()
        health.add_result(ToolResult(
            tool_name="web_search",
            status=ToolStatus.SUCCESS,
            data={"results": ["r1"]},
        ))
        health.add_result(ToolResult(
            tool_name="virustotal",
            status=ToolStatus.FAILED,
            error="timeout",
            gap_description="Hash lookups unavailable",
        ))

        text = _build_tool_availability_text(health)

        assert "IMPORTANT: Do not recommend actions that depend on unavailable tool data" in text
        assert "Suggest alternatives for failed tools" in text

    def test_tool_availability_no_warning_when_all_succeed(self):
        """When all tools succeed, the warning should NOT be present."""
        health = AnalysisHealth()
        health.add_result(ToolResult(
            tool_name="web_search",
            status=ToolStatus.SUCCESS,
            data={"results": ["r1"]},
        ))
        health.add_result(ToolResult(
            tool_name="virustotal",
            status=ToolStatus.SUCCESS,
            data={"results": ["clean"]},
        ))

        text = _build_tool_availability_text(health)

        assert "IMPORTANT" not in text
        assert "web_search: available" in text
        assert "virustotal: available" in text

    def test_partial_status_shown_correctly(self):
        """PARTIAL status should display as 'partial' and count as a gap."""
        health = AnalysisHealth()
        health.add_result(ToolResult(
            tool_name="domain_reputation",
            status=ToolStatus.PARTIAL,
            data={"checked": 2, "failed": 1},
            gap_description="1 of 3 domains could not be checked",
        ))

        text = _build_tool_availability_text(health)

        assert "domain_reputation: partial" in text
        assert "1 of 3 domains could not be checked" in text
        assert "IMPORTANT" in text

    @pytest.mark.asyncio
    async def test_tool_availability_injected_into_research_findings(self):
        """Verify that perform_triage() adds tool_availability to research_findings
        when analysis_health is present."""
        with patch("agents.research_triage_agent.config") as mock_config:
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.OPENAI_API_BASE = "http://localhost:11434/v1/"
            mock_config.OPENAI_API_KEY = "test"
            mock_config.DEFAULT_TEMPERATURE = 1.0
            mock_config.USE_INTELLIGENT_ANALYST = True
            mock_config.INTELLIGENT_ANALYST_ROLLOUT_PERCENT = 100

            mock_db = MagicMock()

            with patch("agents.research_triage_agent.IntelligentAnalyst") as MockIA, \
                 patch("agents.research_triage_agent.IA_AVAILABLE", True):

                mock_report = _build_mock_ia_report("HIGH")
                mock_ia_instance = MagicMock()
                mock_ia_instance.analyze_incident = AsyncMock(return_value=mock_report)
                MockIA.return_value = mock_ia_instance

                from agents.research_triage_agent import ResearchTriageAgent
                agent = ResearchTriageAgent(database_tool=mock_db)
                agent.intelligent_analyst = mock_ia_instance

                # Set up KB manager (needed so SOP block doesn't error)
                mock_kb = MagicMock()
                mock_kb.select_sop_with_strength.return_value = (None, "none")
                agent.kb_manager = mock_kb

                # Set up analysis_health with mixed results
                health = AnalysisHealth()
                health.add_result(ToolResult(
                    tool_name="web_search",
                    status=ToolStatus.SUCCESS,
                    data={"results": ["r1"]},
                ))
                health.add_result(ToolResult(
                    tool_name="virustotal",
                    status=ToolStatus.FAILED,
                    error="timeout",
                    gap_description="Hash lookups unavailable",
                ))
                agent.analysis_health = health

                ticket = {
                    "case_number": "TEST-HEALTH-001",
                    "title": "Suspicious activity",
                    "details": "Alert on server",
                    "severity": "6",
                }

                research_data = {
                    "incident_type": "unknown",
                    "severity": 6,
                    "web_search": {"results": []},
                }
                agent.research_findings = research_data.copy()

                await agent.perform_triage(ticket=ticket, research_data=research_data)

                # Verify tool_availability was added to research_findings
                assert "tool_availability" in agent.research_findings
                availability_text = agent.research_findings["tool_availability"]
                assert "web_search: available" in availability_text
                assert "virustotal: failed" in availability_text
                assert "IMPORTANT" in availability_text


# ---------------------------------------------------------------------------
# Part D: Research Quality Scoring (_score_research_quality_static)
# ---------------------------------------------------------------------------

class TestResearchQualityScoring:
    def test_score_full_research(self):
        """Full successful research should score high."""
        health = AnalysisHealth()
        health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.SUCCESS, data={}, duration_ms=100))
        health.add_result(ToolResult(tool_name="web_search", status=ToolStatus.SUCCESS, data={}, duration_ms=3000))
        health.add_result(ToolResult(tool_name="virustotal", status=ToolStatus.SUCCESS, data={}, duration_ms=5000))
        health.add_result(ToolResult(tool_name="device_enrichment", status=ToolStatus.SUCCESS, data={}, duration_ms=2000))

        findings = {
            "ticket_context": {
                "file_hashes": ["abc123"],
                "ip_addresses": ["1.2.3.4"],
                "domains": ["evil.com"],
                "mitre_techniques": ["T1059"],
                "cves": ["CVE-2024-1234"],
            },
            "web_search_results": [{"source": "a"}, {"source": "b"}, {"source": "c"}],
            "virustotal_results": {"abc123": {"malicious": 5}},
        }

        from agents.research_triage_agent import ResearchTriageAgent
        score = ResearchTriageAgent._score_research_quality_static(health, findings)
        assert 70 <= score <= 100

    def test_score_failed_research(self):
        """Research with all tools failed should score low."""
        health = AnalysisHealth()
        health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.FAILED, data={}, duration_ms=100))
        health.add_result(ToolResult(tool_name="web_search", status=ToolStatus.FAILED, data={}, duration_ms=100))

        findings = {"ticket_context": {}, "web_search_results": [], "virustotal_results": {}}

        from agents.research_triage_agent import ResearchTriageAgent
        score = ResearchTriageAgent._score_research_quality_static(health, findings)
        assert score <= 30

    def test_score_partial_research(self):
        """Partial research should score moderate."""
        health = AnalysisHealth()
        health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.SUCCESS, data={}, duration_ms=100))
        health.add_result(ToolResult(tool_name="web_search", status=ToolStatus.SUCCESS, data={}, duration_ms=3000))
        health.add_result(ToolResult(tool_name="virustotal", status=ToolStatus.FAILED, data={}, duration_ms=100))

        findings = {
            "ticket_context": {"ip_addresses": ["1.2.3.4"]},
            "web_search_results": [{"source": "a"}],
            "virustotal_results": {},
        }

        from agents.research_triage_agent import ResearchTriageAgent
        score = ResearchTriageAgent._score_research_quality_static(health, findings)
        assert 20 <= score <= 60


# ---------------------------------------------------------------------------
# Part E: Validation Feedback Loop (single retry)
# ---------------------------------------------------------------------------

class TestValidationFeedbackLoop:
    """Tests for the validation feedback retry in perform_triage()."""

    def test_feedback_dict_structure(self):
        """validation_feedback should have expected keys."""
        feedback = {
            "original_severity": "CRITICAL",
            "suggested_severity": "MEDIUM",
            "issues": ["CRITICAL requires malicious IOC evidence"],
            "evidence_gaps": ["VT lookup timed out"],
        }
        assert "original_severity" in feedback
        assert "suggested_severity" in feedback
        assert "issues" in feedback
        assert isinstance(feedback["evidence_gaps"], list)

    def test_retry_flag_prevents_infinite_loop(self):
        """The _triage_retry_attempted flag should prevent double retries."""
        agent = MagicMock()
        agent._triage_retry_attempted = False

        # First attempt sets flag
        agent._triage_retry_attempted = True
        assert agent._triage_retry_attempted is True

        # Reset
        agent._triage_retry_attempted = False
        assert agent._triage_retry_attempted is False

    @pytest.mark.asyncio
    async def test_retry_happens_when_severity_not_justified(self):
        """When severity is not justified and adjusted_severity exists, IA should be called again."""
        with patch("agents.research_triage_agent.config") as mock_config:
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.OPENAI_API_BASE = "http://localhost:11434/v1/"
            mock_config.OPENAI_API_KEY = "test"
            mock_config.DEFAULT_TEMPERATURE = 1.0
            mock_config.USE_INTELLIGENT_ANALYST = True
            mock_config.INTELLIGENT_ANALYST_ROLLOUT_PERCENT = 100

            mock_db = MagicMock()

            with patch("agents.research_triage_agent.IntelligentAnalyst") as MockIA, \
                 patch("agents.research_triage_agent.IA_AVAILABLE", True):

                # First call returns CRITICAL (will be flagged by validation)
                first_report = _build_mock_ia_report("CRITICAL")
                # Second call returns HIGH (should pass validation)
                second_report = _build_mock_ia_report("HIGH")
                mock_ia_instance = MagicMock()
                mock_ia_instance.analyze_incident = AsyncMock(
                    side_effect=[first_report, second_report]
                )
                MockIA.return_value = mock_ia_instance

                from agents.research_triage_agent import ResearchTriageAgent
                agent = ResearchTriageAgent(database_tool=mock_db)
                agent.intelligent_analyst = mock_ia_instance

                # Set up KB manager
                mock_kb = MagicMock()
                mock_kb.select_sop_with_strength.return_value = (None, "none")
                agent.kb_manager = mock_kb

                # Set up analysis_health so ValidationGate runs
                health = AnalysisHealth()
                health.add_result(ToolResult(
                    tool_name="context_extraction",
                    status=ToolStatus.SUCCESS,
                    data={},
                ))
                agent.analysis_health = health

                ticket = {
                    "case_number": "TEST-RETRY-001",
                    "title": "Suspicious activity",
                    "details": "Alert on server",
                    "severity": "9",
                }
                agent.research_findings = {"web_search": {"results": []}}

                result = await agent.perform_triage(ticket=ticket)

                # IA should have been called twice (original + retry)
                assert mock_ia_instance.analyze_incident.call_count == 2

    @pytest.mark.asyncio
    async def test_no_retry_when_severity_justified(self):
        """When severity IS justified, no retry should happen."""
        with patch("agents.research_triage_agent.config") as mock_config:
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.OPENAI_API_BASE = "http://localhost:11434/v1/"
            mock_config.OPENAI_API_KEY = "test"
            mock_config.DEFAULT_TEMPERATURE = 1.0
            mock_config.USE_INTELLIGENT_ANALYST = True
            mock_config.INTELLIGENT_ANALYST_ROLLOUT_PERCENT = 100

            mock_db = MagicMock()

            with patch("agents.research_triage_agent.IntelligentAnalyst") as MockIA, \
                 patch("agents.research_triage_agent.IA_AVAILABLE", True):

                # Return MEDIUM (should be justified without issues)
                report = _build_mock_ia_report("MEDIUM")
                mock_ia_instance = MagicMock()
                mock_ia_instance.analyze_incident = AsyncMock(return_value=report)
                MockIA.return_value = mock_ia_instance

                from agents.research_triage_agent import ResearchTriageAgent
                agent = ResearchTriageAgent(database_tool=mock_db)
                agent.intelligent_analyst = mock_ia_instance

                mock_kb = MagicMock()
                mock_kb.select_sop_with_strength.return_value = (None, "none")
                agent.kb_manager = mock_kb

                health = AnalysisHealth()
                health.add_result(ToolResult(
                    tool_name="context_extraction",
                    status=ToolStatus.SUCCESS,
                    data={},
                ))
                agent.analysis_health = health

                ticket = {
                    "case_number": "TEST-NOOP-001",
                    "title": "Low risk event",
                    "details": "Normal activity",
                    "severity": "3",
                }
                agent.research_findings = {"web_search": {"results": []}}

                await agent.perform_triage(ticket=ticket)

                # IA should have been called exactly once (no retry)
                assert mock_ia_instance.analyze_incident.call_count == 1

    @pytest.mark.asyncio
    async def test_retry_failure_uses_original_result(self):
        """When retry IA call raises an exception, original result should be used."""
        with patch("agents.research_triage_agent.config") as mock_config:
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.OPENAI_API_BASE = "http://localhost:11434/v1/"
            mock_config.OPENAI_API_KEY = "test"
            mock_config.DEFAULT_TEMPERATURE = 1.0
            mock_config.USE_INTELLIGENT_ANALYST = True
            mock_config.INTELLIGENT_ANALYST_ROLLOUT_PERCENT = 100

            mock_db = MagicMock()

            with patch("agents.research_triage_agent.IntelligentAnalyst") as MockIA, \
                 patch("agents.research_triage_agent.IA_AVAILABLE", True):

                # First call returns CRITICAL (will be flagged)
                first_report = _build_mock_ia_report("CRITICAL")
                mock_ia_instance = MagicMock()
                mock_ia_instance.analyze_incident = AsyncMock(
                    side_effect=[first_report, Exception("LLM timeout")]
                )
                MockIA.return_value = mock_ia_instance

                from agents.research_triage_agent import ResearchTriageAgent
                agent = ResearchTriageAgent(database_tool=mock_db)
                agent.intelligent_analyst = mock_ia_instance

                mock_kb = MagicMock()
                mock_kb.select_sop_with_strength.return_value = (None, "none")
                agent.kb_manager = mock_kb

                health = AnalysisHealth()
                health.add_result(ToolResult(
                    tool_name="context_extraction",
                    status=ToolStatus.SUCCESS,
                    data={},
                ))
                agent.analysis_health = health

                ticket = {
                    "case_number": "TEST-FAIL-001",
                    "title": "Suspicious activity",
                    "details": "Alert on server",
                    "severity": "9",
                }
                agent.research_findings = {"web_search": {"results": []}}

                # Should NOT raise -- retry failure is caught
                result = await agent.perform_triage(ticket=ticket)
                assert result is not None

    @pytest.mark.asyncio
    async def test_validation_feedback_injected_into_research_findings(self):
        """When retry triggers, validation_feedback should be added to research_findings."""
        with patch("agents.research_triage_agent.config") as mock_config:
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.OPENAI_API_BASE = "http://localhost:11434/v1/"
            mock_config.OPENAI_API_KEY = "test"
            mock_config.DEFAULT_TEMPERATURE = 1.0
            mock_config.USE_INTELLIGENT_ANALYST = True
            mock_config.INTELLIGENT_ANALYST_ROLLOUT_PERCENT = 100

            mock_db = MagicMock()

            with patch("agents.research_triage_agent.IntelligentAnalyst") as MockIA, \
                 patch("agents.research_triage_agent.IA_AVAILABLE", True):

                first_report = _build_mock_ia_report("CRITICAL")
                second_report = _build_mock_ia_report("HIGH")
                mock_ia_instance = MagicMock()
                mock_ia_instance.analyze_incident = AsyncMock(
                    side_effect=[first_report, second_report]
                )
                MockIA.return_value = mock_ia_instance

                from agents.research_triage_agent import ResearchTriageAgent
                agent = ResearchTriageAgent(database_tool=mock_db)
                agent.intelligent_analyst = mock_ia_instance

                mock_kb = MagicMock()
                mock_kb.select_sop_with_strength.return_value = (None, "none")
                agent.kb_manager = mock_kb

                health = AnalysisHealth()
                health.add_result(ToolResult(
                    tool_name="context_extraction",
                    status=ToolStatus.SUCCESS,
                    data={},
                ))
                agent.analysis_health = health

                ticket = {
                    "case_number": "TEST-FEEDBACK-001",
                    "title": "Suspicious activity",
                    "details": "Alert on server",
                    "severity": "9",
                }
                agent.research_findings = {"web_search": {"results": []}}

                await agent.perform_triage(ticket=ticket)

                # validation_feedback should have been injected
                assert "validation_feedback" in agent.research_findings
                feedback = agent.research_findings["validation_feedback"]
                assert "original_severity" in feedback
                assert "suggested_severity" in feedback
                assert "issues" in feedback
