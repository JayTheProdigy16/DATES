"""Tests for the VerdictEngine - verdict parsing, fallback, and data structures."""

import json
import os
import sys
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from verdict.verdict_engine import (
    ConfidenceBreakdown,
    TicketVerdict,
    VerdictEngine,
    VerdictType,
)


# ---------------------------------------------------------------------------
# Data-class / enum tests
# ---------------------------------------------------------------------------

class TestVerdictType:
    def test_all_values(self):
        assert VerdictType.TRUE_POSITIVE.value == "true_positive"
        assert VerdictType.FALSE_POSITIVE.value == "false_positive"
        assert VerdictType.BENIGN_ACTIVITY.value == "benign_activity"
        assert VerdictType.NEEDS_INVESTIGATION.value == "needs_investigation"

    def test_invalid_raises(self):
        with pytest.raises(ValueError):
            VerdictType("not_a_type")


class TestConfidenceBreakdown:
    def test_round_trip(self):
        cb = ConfidenceBreakdown(
            total=80,
            ioc_corroboration=25,
            source_agreement=20,
            context_completeness=15,
            historical_pattern=10,
            intel_freshness=10,
            explanations={"ioc_corroboration": "Strong match"},
        )
        d = cb.to_dict()
        rebuilt = ConfidenceBreakdown.from_dict(d)
        assert rebuilt.total == 80
        assert rebuilt.explanations["ioc_corroboration"] == "Strong match"

    def test_from_dict_defaults(self):
        cb = ConfidenceBreakdown.from_dict({})
        assert cb.total == 0
        assert cb.explanations == {}


class TestTicketVerdict:
    def _make_verdict(self, **overrides):
        defaults = dict(
            verdict=VerdictType.TRUE_POSITIVE,
            confidence=ConfidenceBreakdown(
                total=70, ioc_corroboration=20, source_agreement=20,
                context_completeness=10, historical_pattern=10, intel_freshness=10,
            ),
            severity="HIGH",
            threat_class="credential_dumping",
            reasoning="Test reasoning",
            recommended_actions=[{"action": "Isolate host", "urgency": "IMMEDIATE", "tool": "CrowdStrike", "detail": "..."}],
            evidence_summary={"key_iocs": ["1.2.3.4"]},
            investigation_id="VERD-TEST123",
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        defaults.update(overrides)
        return TicketVerdict(**defaults)

    def test_to_dict_serialises_enums(self):
        v = self._make_verdict()
        d = v.to_dict()
        assert d["verdict"] == "true_positive"
        assert isinstance(d["confidence"]["total"], int)

    def test_from_dict_round_trip(self):
        v = self._make_verdict()
        d = v.to_dict()
        rebuilt = TicketVerdict.from_dict(d)
        assert rebuilt.verdict == VerdictType.TRUE_POSITIVE
        assert rebuilt.severity == "HIGH"


# ---------------------------------------------------------------------------
# VerdictEngine logic tests
# ---------------------------------------------------------------------------

class TestVerdictEngineParsingAndFallback:
    def setup_method(self):
        self.engine = VerdictEngine()

    def test_extract_json_plain(self):
        raw = '{"verdict": "true_positive", "severity": "HIGH"}'
        result = self.engine._extract_json(raw)
        assert result["verdict"] == "true_positive"

    def test_extract_json_markdown_block(self):
        raw = 'Some text\n```json\n{"verdict": "false_positive"}\n```\nmore text'
        result = self.engine._extract_json(raw)
        assert result["verdict"] == "false_positive"

    def test_extract_json_bad_input(self):
        result = self.engine._extract_json("this is not json at all")
        assert result == {}

    def test_parse_verdict_response_valid(self):
        llm_json = json.dumps({
            "verdict": "true_positive",
            "confidence": {
                "total": 75, "ioc_corroboration": 25, "source_agreement": 20,
                "context_completeness": 10, "historical_pattern": 10, "intel_freshness": 10,
            },
            "severity": "HIGH",
            "threat_class": "ransomware_precursor",
            "reasoning": "Strong evidence.",
            "recommended_actions": [{"action": "Isolate", "urgency": "IMMEDIATE", "tool": "CrowdStrike", "detail": "..."}],
            "evidence_summary": {"key_iocs": ["1.2.3.4"]},
        })
        verdict = self.engine._parse_verdict_response(llm_json, None, "VERD-TEST")
        assert verdict.verdict == VerdictType.TRUE_POSITIVE
        assert verdict.severity == "HIGH"
        assert verdict.confidence.total == 75

    def test_parse_verdict_unknown_verdict_type(self):
        llm_json = json.dumps({"verdict": "something_weird", "severity": "LOW"})
        verdict = self.engine._parse_verdict_response(llm_json, None, "VERD-TEST")
        assert verdict.verdict == VerdictType.NEEDS_INVESTIGATION

    def test_parse_verdict_invalid_severity_defaults(self):
        llm_json = json.dumps({"verdict": "true_positive", "severity": "MEGA"})
        verdict = self.engine._parse_verdict_response(llm_json, None, "VERD-TEST")
        assert verdict.severity == "MEDIUM"

    def test_parse_verdict_uses_provided_confidence(self):
        external_cb = ConfidenceBreakdown(
            total=99, ioc_corroboration=30, source_agreement=25,
            context_completeness=14, historical_pattern=15, intel_freshness=15,
        )
        llm_json = json.dumps({"verdict": "true_positive", "severity": "CRITICAL"})
        verdict = self.engine._parse_verdict_response(llm_json, external_cb, "VERD-TEST")
        assert verdict.confidence.total == 99

    def test_fallback_verdict(self):
        v = self.engine._fallback_verdict("VERD-FAIL", "timeout", triage_severity="CRITICAL")
        assert v.verdict == VerdictType.NEEDS_INVESTIGATION
        assert v.confidence.total == 0
        assert v.severity == "CRITICAL"
        assert len(v.recommended_actions) == 1
        assert "IMMEDIATE" in v.recommended_actions[0]["urgency"]

    def test_fallback_verdict_default_severity(self):
        v = self.engine._fallback_verdict("VERD-FAIL", "error")
        assert v.severity == "MEDIUM"

    def test_build_verdict_prompt_includes_sections(self):
        ticket = {"case_number": "INC-001", "title": "Test", "severity": "HIGH", "created": "2024-01-01", "details": "Details here"}
        research = {"web_search_results": [{"title": "Article", "url": "https://x.com", "content": "info"}], "virustotal_summary": "clean", "ticket_context": {"iocs": {"ips": ["1.2.3.4"]}, "mitre_techniques": ["T1059"]}}
        triage = {"severity": "HIGH", "priority_score": 80, "escalation_tier": "CS Analyst", "reasoning": "Matches known pattern"}
        prompt = self.engine._build_verdict_prompt(ticket, research, triage, None)
        assert "INC-001" in prompt
        assert "RESEARCH FINDINGS" in prompt
        assert "TRIAGE RESULTS" in prompt

    def test_build_verdict_prompt_with_device_context(self):
        ticket = {"case_number": "INC-002", "title": "T", "severity": "HIGH", "created": "2024-01-01", "details": "d"}
        research = {"web_search_results": [], "virustotal_summary": "", "ticket_context": {"iocs": {}, "mitre_techniques": []}}
        triage = {"severity": "HIGH", "priority_score": 50, "escalation_tier": "Helpdesk", "reasoning": ""}
        device = {
            "device_found": True,
            "device_info": {"hostname": "DC01", "os_name": "Win Server", "logged_in_user": "admin"},
            "security_posture": {"risk_level": "HIGH", "factors": ["Missing patches"]},
            "asset_criticality": "Tier 0",
            "installed_software": [{"name": "Python"}],
        }
        prompt = self.engine._build_verdict_prompt(ticket, research, triage, device)
        assert "DC01" in prompt
        assert "DEVICE CONTEXT" in prompt


# ---------------------------------------------------------------------------
# Async render_verdict test (mocked LLM)
# ---------------------------------------------------------------------------

class TestRenderVerdict:
    @pytest.mark.asyncio
    async def test_render_verdict_success(self):
        engine = VerdictEngine()
        mock_response = MagicMock()
        mock_response.content = json.dumps({
            "verdict": "false_positive",
            "confidence": {
                "total": 60, "ioc_corroboration": 10, "source_agreement": 15,
                "context_completeness": 10, "historical_pattern": 10, "intel_freshness": 15,
            },
            "severity": "LOW",
            "threat_class": "benign_powershell",
            "reasoning": "Normal admin activity.",
            "recommended_actions": [],
            "evidence_summary": {},
        })

        mock_llm = AsyncMock()
        mock_llm.ainvoke.return_value = mock_response

        with patch.object(engine, '_get_llm', return_value=mock_llm):
            ticket = {"case_number": "INC-FP", "title": "PS", "severity": "low", "created": "2024-01-01", "details": "ps"}
            research = {"web_search_results": [], "virustotal_summary": "", "ticket_context": {"iocs": {}, "mitre_techniques": []}}
            triage = {"severity": "LOW", "priority_score": 20, "escalation_tier": "Helpdesk", "reasoning": ""}
            v = await engine.render_verdict(ticket, research, triage)

        assert v.verdict == VerdictType.FALSE_POSITIVE
        assert v.severity == "LOW"

    @pytest.mark.asyncio
    async def test_render_verdict_llm_failure_returns_fallback(self):
        engine = VerdictEngine()
        mock_llm = AsyncMock()
        mock_llm.ainvoke.side_effect = Exception("API timeout")

        with patch.object(engine, '_get_llm', return_value=mock_llm):
            ticket = {"case_number": "INC-ERR", "title": "T", "severity": "high", "created": "2024-01-01", "details": "d"}
            research = {"web_search_results": [], "virustotal_summary": "", "ticket_context": {"iocs": {}, "mitre_techniques": []}}
            triage = {"severity": "HIGH", "priority_score": 50, "escalation_tier": "CS Analyst", "reasoning": ""}
            v = await engine.render_verdict(ticket, research, triage)

        assert v.verdict == VerdictType.NEEDS_INVESTIGATION
        assert v.confidence.total == 0
        assert v.severity == "HIGH"
