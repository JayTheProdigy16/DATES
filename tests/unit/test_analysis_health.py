"""Tests for analysis health tracking and validation gate."""

import json
import sys
import os
import pytest

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from core.analysis_models import (
    ToolResult, ToolStatus, AnalysisHealth, HealthStatus, ValidationResult, PhaseResult
)
from core.validation_gate import ValidationGate


class TestToolResult:
    def test_success_result(self):
        tr = ToolResult(tool_name="web_search", status=ToolStatus.SUCCESS, data={"count": 5})
        assert tr.succeeded
        assert not tr.failed
        assert tr.to_dict()["status"] == "success"
        assert tr.to_dict()["has_data"] is True

    def test_failed_result(self):
        tr = ToolResult(
            tool_name="virustotal",
            status=ToolStatus.FAILED,
            error="Connection timeout",
            gap_description="Hash not checked — maliciousness unknown",
        )
        assert tr.failed
        assert not tr.succeeded
        assert tr.gap_description is not None

    def test_skipped_result(self):
        tr = ToolResult(tool_name="virustotal", status=ToolStatus.SKIPPED)
        assert not tr.succeeded
        assert not tr.failed

    def test_partial_result(self):
        tr = ToolResult(tool_name="web_search", status=ToolStatus.PARTIAL)
        assert tr.succeeded  # Partial counts as succeeded
        assert not tr.failed


class TestAnalysisHealth:
    def test_complete_health(self):
        health = AnalysisHealth()
        health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.SUCCESS))
        health.add_result(ToolResult(tool_name="web_search", status=ToolStatus.SUCCESS))
        health.add_result(ToolResult(tool_name="virustotal", status=ToolStatus.SKIPPED))

        assert health.overall_status == HealthStatus.COMPLETE
        assert health.tools_succeeded == 2
        assert health.tools_total == 2  # Skipped excluded from total
        assert health.gaps == []

    def test_partial_health(self):
        health = AnalysisHealth()
        health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.SUCCESS))
        health.add_result(ToolResult(
            tool_name="web_search", status=ToolStatus.FAILED,
            gap_description="Web search failed"
        ))
        health.add_result(ToolResult(tool_name="virustotal", status=ToolStatus.SUCCESS))

        assert health.overall_status == HealthStatus.PARTIAL
        assert health.tools_succeeded == 2
        assert health.tools_total == 3
        assert len(health.gaps) == 1

    def test_failed_health_on_critical_tool(self):
        health = AnalysisHealth()
        health.add_result(ToolResult(
            tool_name="context_extraction", status=ToolStatus.FAILED,
            error="LLM down",
        ))

        assert health.overall_status == HealthStatus.FAILED

    def test_failed_health_on_llm_triage(self):
        health = AnalysisHealth()
        health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.SUCCESS))
        health.add_result(ToolResult(
            tool_name="llm_triage", status=ToolStatus.FAILED,
        ))

        assert health.overall_status == HealthStatus.FAILED

    def test_serialization_roundtrip(self):
        health = AnalysisHealth()
        health.add_result(ToolResult(
            tool_name="web_search", status=ToolStatus.SUCCESS,
            duration_ms=1500, retries=1,
        ))
        health.add_result(ToolResult(
            tool_name="virustotal", status=ToolStatus.FAILED,
            error="timeout", gap_description="Hash not checked",
        ))

        # Serialize
        data = health.to_dict()
        json_str = json.dumps(data)

        # Deserialize
        health2 = AnalysisHealth.from_dict(json.loads(json_str))
        assert health2.overall_status == health.overall_status
        assert len(health2.tool_results) == 2
        assert health2.gaps == health.gaps

    def test_confidence_impact_no_gaps(self):
        health = AnalysisHealth()
        health.add_result(ToolResult(tool_name="web_search", status=ToolStatus.SUCCESS))
        assert "no gaps" in health.confidence_impact.lower()

    def test_confidence_impact_with_gaps(self):
        health = AnalysisHealth()
        health.add_result(ToolResult(
            tool_name="web_search", status=ToolStatus.FAILED,
            gap_description="Web research failed",
        ))
        assert "Web research failed" in health.confidence_impact


class TestValidationResult:
    def test_valid_result(self):
        vr = ValidationResult(valid=True, confidence_score=0.95)
        d = vr.to_dict()
        assert d["valid"] is True
        assert d["confidence_score"] == 0.95

    def test_roundtrip(self):
        vr = ValidationResult(
            valid=False,
            severity_justified=False,
            issues=["overstated"],
            adjusted_severity="HIGH",
            confidence_score=0.6,
        )
        vr2 = ValidationResult.from_dict(vr.to_dict())
        assert vr2.valid == vr.valid
        assert vr2.adjusted_severity == "HIGH"


class TestValidationGateContextExtraction:
    def setup_method(self):
        self.gate = ValidationGate()

    def test_valid_context(self):
        ctx = {
            "ip_addresses": ["192.168.1.1", "10.0.0.1"],
            "file_hashes": ["a" * 64],
            "domains": ["evil.com"],
            "cves": ["CVE-2024-1234"],
            "mitre_techniques": ["T1059"],
            "keywords": ["ransomware"],
        }
        result = self.gate.validate_context_extraction(ctx)
        assert result.valid

    def test_empty_context_is_valid(self):
        # Empty dict with expected keys but no values is valid (nothing to extract)
        ctx = {"ip_addresses": [], "file_hashes": [], "domains": [], "keywords": []}
        result = self.gate.validate_context_extraction(ctx)
        assert result.valid

    def test_completely_empty_context_still_valid(self):
        # Empty dict is valid (just means ticket had nothing to extract)
        result = self.gate.validate_context_extraction({})
        assert result.valid

    def test_none_context(self):
        result = self.gate.validate_context_extraction(None)
        assert not result.valid

    def test_bad_ip_format(self):
        ctx = {"ip_addresses": ["not-an-ip"], "file_hashes": []}
        result = self.gate.validate_context_extraction(ctx)
        assert not result.valid
        assert any("Implausible IP" in i for i in result.issues)

    def test_bad_hash_format(self):
        ctx = {"ip_addresses": [], "file_hashes": ["tooshort"]}
        result = self.gate.validate_context_extraction(ctx)
        assert not result.valid
        assert any("Implausible hash" in i for i in result.issues)

    def test_bad_cve_format(self):
        ctx = {"ip_addresses": [], "file_hashes": [], "cves": ["NOT-A-CVE"]}
        result = self.gate.validate_context_extraction(ctx)
        assert not result.valid

    def test_bad_mitre_format(self):
        ctx = {"ip_addresses": [], "file_hashes": [], "mitre_techniques": ["TXXXX"]}
        result = self.gate.validate_context_extraction(ctx)
        assert not result.valid


class TestValidationGateTriageJudgment:
    def setup_method(self):
        self.gate = ValidationGate()
        self.full_health = AnalysisHealth()
        self.full_health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.SUCCESS))
        self.full_health.add_result(ToolResult(tool_name="web_search", status=ToolStatus.SUCCESS))
        self.full_health.add_result(ToolResult(tool_name="virustotal", status=ToolStatus.SUCCESS))
        self.full_health.add_result(ToolResult(tool_name="device_enrichment", status=ToolStatus.SUCCESS))

    def test_justified_critical_with_malicious_ioc(self):
        evidence = {
            "virustotal_results": {
                "abc123": {
                    "success": True,
                    "analysis": {
                        "security_verdict": {"status": "MALICIOUS"},
                        "threat_classification": {"risk_level": "HIGH"},
                    }
                }
            },
            "ticket_context": {},
        }
        result = self.gate.validate_triage_judgment(
            severity="CRITICAL",
            priority="high",
            escalation="tier_2",
            reasoning="Confirmed trojan with active C2 communication detected on domain controller",
            analysis_health=self.full_health,
            evidence=evidence,
        )
        assert result.severity_justified
        assert result.confidence_score == 1.0

    def test_unjustified_critical_no_evidence(self):
        result = self.gate.validate_triage_judgment(
            severity="CRITICAL",
            priority="high",
            escalation="tier_2",
            reasoning="Something suspicious happened that needs immediate attention and review",
            analysis_health=self.full_health,
            evidence={"virustotal_results": {}, "ticket_context": {}},
        )
        assert not result.severity_justified
        assert result.adjusted_severity == "HIGH"

    def test_understated_low_with_malicious_hash(self):
        evidence = {
            "virustotal_results": {
                "abc123": {
                    "success": True,
                    "analysis": {
                        "security_verdict": {"status": "MALICIOUS"},
                        "threat_classification": {"risk_level": "HIGH"},
                    }
                }
            },
            "ticket_context": {},
        }
        result = self.gate.validate_triage_judgment(
            severity="LOW",
            priority="low",
            escalation="tier_1",
            reasoning="A file was found but seems harmless based on the ticket description alone",
            analysis_health=self.full_health,
            evidence=evidence,
        )
        assert not result.severity_justified
        assert result.adjusted_severity == "HIGH"

    def test_confidence_drops_on_tool_failure(self):
        degraded_health = AnalysisHealth()
        degraded_health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.SUCCESS))
        degraded_health.add_result(ToolResult(tool_name="web_search", status=ToolStatus.FAILED))
        degraded_health.add_result(ToolResult(tool_name="virustotal", status=ToolStatus.FAILED))
        degraded_health.add_result(ToolResult(tool_name="device_enrichment", status=ToolStatus.FAILED))

        result = self.gate.validate_triage_judgment(
            severity="MEDIUM",
            priority="medium",
            escalation="tier_1",
            reasoning="Suspicious network activity detected from internal host to external IP address",
            analysis_health=degraded_health,
            evidence={},
        )
        # 3 failed out of 4 non-skipped tools → confidence = 1 - 3/4 = 0.25
        assert result.confidence_score == pytest.approx(0.25, abs=0.01)

    def test_generic_reasoning_flagged(self):
        result = self.gate.validate_triage_judgment(
            severity="MEDIUM",
            priority="medium",
            escalation="tier_1",
            reasoning="Security alert detected",
            analysis_health=self.full_health,
            evidence={},
        )
        assert any("generic" in i.lower() for i in result.issues)

    def test_missing_reasoning_flagged(self):
        result = self.gate.validate_triage_judgment(
            severity="MEDIUM",
            priority="medium",
            escalation="tier_1",
            reasoning=None,
            analysis_health=self.full_health,
            evidence={},
        )
        assert any("Missing reasoning" in i for i in result.issues)

    def test_low_confidence_triggers_manual_review(self):
        """When confidence drops below 0.5, issue a manual review recommendation."""
        bad_health = AnalysisHealth()
        bad_health.add_result(ToolResult(tool_name="context_extraction", status=ToolStatus.FAILED))
        bad_health.add_result(ToolResult(tool_name="web_search", status=ToolStatus.FAILED))
        bad_health.add_result(ToolResult(tool_name="virustotal", status=ToolStatus.FAILED))
        bad_health.add_result(ToolResult(tool_name="device_enrichment", status=ToolStatus.FAILED))

        result = self.gate.validate_triage_judgment(
            severity="MEDIUM",
            priority="medium",
            escalation="tier_1",
            reasoning="Based on analysis of the ticket details, this appears to be a medium severity issue",
            analysis_health=bad_health,
            evidence={},
        )
        assert result.confidence_score < 0.5
        assert any("manual review" in i.lower() for i in result.issues)


class TestPhaseResult:
    def test_phase_result_creation(self):
        pr = PhaseResult(
            phase_name="research",
            success=True,
            quality_score=75.0,
            validation=None,
            gaps=["VT lookup failed"],
            duration_ms=5000,
        )
        assert pr.phase_name == "research"
        assert pr.quality_score == 75.0
        assert pr.duration_ms == 5000

    def test_phase_result_to_dict(self):
        pr = PhaseResult(
            phase_name="triage",
            success=True,
            quality_score=60.0,
            validation=None,
            gaps=[],
            duration_ms=3000,
        )
        d = pr.to_dict()
        assert d["phase_name"] == "triage"
        assert d["quality_score"] == 60.0
        assert d["gaps"] == []

    def test_phase_result_with_validation(self):
        vr = ValidationResult(valid=True, severity_justified=True, issues=[], confidence_score=0.9)
        pr = PhaseResult(
            phase_name="verdict",
            success=True,
            quality_score=85.0,
            validation=vr,
            gaps=[],
            duration_ms=1000,
        )
        d = pr.to_dict()
        assert d["validation"]["valid"] is True
        assert d["validation"]["confidence_score"] == 0.9


class TestToolValidation:
    def test_validate_web_search_results_passes_with_good_data(self):
        from core.validation_gate import ValidationGate
        vg = ValidationGate()
        results = [
            {"source": "cisa.gov", "content": "Threat advisory about CVE-2024-1234..."},
            {"source": "mitre.org", "content": "ATT&CK technique T1059..."},
            {"source": "bleepingcomputer.com", "content": "New ransomware variant..."},
        ]
        vr = vg.validate_web_search_results(results, "ransomware CVE-2024-1234")
        assert vr.valid is True
        assert vr.confidence_score >= 0.8

    def test_validate_web_search_results_flags_empty_results(self):
        from core.validation_gate import ValidationGate
        vg = ValidationGate()
        vr = vg.validate_web_search_results([], "ransomware query")
        assert vr.valid is False
        assert any("0 results" in issue or "no results" in issue.lower() for issue in vr.issues)

    def test_validate_web_search_results_flags_low_diversity(self):
        from core.validation_gate import ValidationGate
        vg = ValidationGate()
        results = [
            {"source": "same-site.com", "content": "Result 1"},
            {"source": "same-site.com", "content": "Result 2"},
            {"source": "same-site.com", "content": "Result 3"},
        ]
        vr = vg.validate_web_search_results(results, "query")
        assert any("diversity" in issue.lower() for issue in vr.issues)

    def test_validate_vt_output_passes_with_valid_data(self):
        from core.validation_gate import ValidationGate
        vg = ValidationGate()
        vt_results = {
            "scan_results": {"malicious": 5, "undetected": 60},
            "reputation": -10,
        }
        vr = vg.validate_vt_output(vt_results)
        assert vr.valid is True

    def test_validate_vt_output_flags_empty_data(self):
        from core.validation_gate import ValidationGate
        vg = ValidationGate()
        vr = vg.validate_vt_output({})
        assert vr.valid is False

    def test_validate_device_enrichment_passes_with_data(self):
        from core.validation_gate import ValidationGate
        vg = ValidationGate()
        data = {"hostname": "WS-001", "os_name": "Windows 11", "agent_status": "online"}
        vr = vg.validate_device_enrichment(data, "WS-001")
        assert vr.valid is True

    def test_validate_device_enrichment_flags_hostname_mismatch(self):
        from core.validation_gate import ValidationGate
        vg = ValidationGate()
        data = {"hostname": "DIFFERENT-HOST", "os_name": "Windows 11"}
        vr = vg.validate_device_enrichment(data, "WS-001")
        assert any("mismatch" in issue.lower() for issue in vr.issues)
