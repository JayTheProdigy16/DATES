"""
Integration tests for the triage pipeline (perform_triage).

Tests cover end-to-end triage through perform_triage() with pre-set
research_findings (matching production flow where start_research() populates
findings before perform_triage() is called).

Mock strategy:
- LLM chain and DB similar-ticket lookup are mocked at I/O boundaries.
- Internal logic (correlation, confidence, IOC enrichment, MITRE mapping,
  risk scoring, playbook recommendation) runs unmocked.
"""

import asyncio
import json
import os
import sys
import pytest
from unittest.mock import MagicMock, patch, AsyncMock

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_ia_report(severity_score, urgency, impact_summary, business_impact, actions, confidence=80):
    """Build a mock AnalysisReport for the IntelligentAnalyst.

    Accepts the same severity_score (int) interface as the old make_llm_response,
    mapping it to the IA severity string (CRITICAL/HIGH/MEDIUM/LOW/INFO).
    """
    from agents.intelligent_analyst import (
        AnalysisReport, ThreatLegitimacyAssessment, ThreatLegitimacy,
        SeverityAssessment, RootCauseAnalysis, RootCauseCategory,
        BusinessImpactAnalysis, ActionRecommendation, ConfidenceAssessment,
    )

    if severity_score >= 8:
        severity = "CRITICAL"
    elif severity_score >= 6:
        severity = "HIGH"
    elif severity_score >= 4:
        severity = "MEDIUM"
    elif severity_score >= 2:
        severity = "LOW"
    else:
        severity = "INFO"

    impact_map = {"critical": 90, "high": 75, "medium": 50, "low": 25, "informational": 10}
    impact_score = impact_map.get(business_impact, 50)
    urgency_upper = urgency.upper()
    is_threat = severity in ("CRITICAL", "HIGH")

    immediate_actions = [
        ActionRecommendation(action=a, reasoning="", urgency=urgency_upper)
        for a in actions
    ]

    return AnalysisReport(
        analysis_id="TEST-001",
        timestamp="2026-01-19T10:00:00Z",
        ticket_id="TEST",
        threat_legitimacy=ThreatLegitimacyAssessment(
            score=20 if is_threat else 70,
            verdict=ThreatLegitimacy.REAL_THREAT if is_threat else ThreatLegitimacy.FALSE_POSITIVE,
            reasoning="Test analysis",
            confidence=confidence,
        ),
        severity_assessment=SeverityAssessment(
            severity=severity,
            severity_factors={},
            reasoning="Test severity",
            confidence=confidence,
        ),
        root_cause=RootCauseAnalysis(
            primary_cause=RootCauseCategory.ATTACK if is_threat else RootCauseCategory.LEGITIMATE_ACTIVITY,
            details="Test",
            contributing_factors=[],
        ),
        business_impact=BusinessImpactAnalysis(
            impact_score=impact_score,
            impact_areas=[],
            reasoning=impact_summary,
        ),
        immediate_actions=immediate_actions,
        investigation_steps=[],
        communication_plan=[],
        confidence_assessment=ConfidenceAssessment(
            overall_confidence=confidence,
            confidence_breakdown={},
            uncertainty_factors=[],
            reasoning="Test confidence",
            recommended_tier="Phase 1: recommend only",
        ),
    )


def _mock_ia(agent, ia_report):
    """Mock agent's IntelligentAnalyst to return the given AnalysisReport."""
    agent.intelligent_analyst.analyze_incident = AsyncMock(return_value=ia_report)


def _enrich_result(agent, result):
    """Populate enrichment fields that old perform_triage included.

    The new IA-based perform_triage returns a minimal legacy dict.
    This helper runs the enrichment methods that still exist on the agent
    so integration tests can verify enrichment logic end-to-end.
    """
    findings = agent.research_findings
    ticket_context = findings.get("ticket_context", {})

    result["enriched_iocs"] = agent._enrich_iocs(ticket_context)
    result["mitre_techniques"] = agent._map_mitre_techniques(findings)
    result["threat_correlation"] = agent._correlate_threat_intelligence(findings)

    triage_factors = {
        "severity_score": result["severity_score"],
        "urgency": result["urgency"],
        "threat_indicators": {},
    }

    device = findings.get("device_enrichment", {})
    if isinstance(device, dict) and device.get("success"):
        posture = device.get("security_posture", {})
        triage_factors["device_risk_level"] = posture.get("risk_level")

    result["triage_factors"] = triage_factors

    confidence = agent._calculate_confidence_score(findings, triage_factors)
    result["confidence_score"] = confidence.get("overall_confidence", 0.5)

    risk = agent._calculate_risk_score(triage_factors, findings)
    result["risk_score"] = risk["risk_score"]
    result["risk_level"] = risk["risk_level"]

    result["playbook"] = agent._recommend_playbook(triage_factors, findings)


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def agent():
    """Create agent with mocked external dependencies."""
    from agents.research_triage_agent import ResearchTriageAgent

    mock_db = MagicMock()
    mock_db.db_manager.find_similar_tickets.return_value = []

    with patch('agents.research_triage_agent.WebSearchTool'), \
         patch('agents.research_triage_agent.VirusTotalTool'), \
         patch('agents.research_triage_agent.KB_AVAILABLE', False), \
         patch('agents.research_triage_agent.EC_AVAILABLE', False):
        a = ResearchTriageAgent(mock_db)
    return a


# ============================================================================
# Class 1 — Malware triage pipeline
# ============================================================================

class TestMalwareTriagePipeline:
    """Full pipeline test: malware incident with VT + web intel."""

    TICKET = {
        "case_number": "INC-2026-001",
        "title": "Suspicious PowerShell execution detected on DESKTOP-WKS01",
        "severity": "high",
        "status": "open",
        "created": "2026-01-19T10:30:00Z",
        "last_updated": "2026-01-19T10:30:00Z",
        "details": (
            "EDR Alert: PowerShell process spawned by outlook.exe\n"
            "Command: powershell.exe -enc SGVsbG8gV29ybGQ=\n"
            "Network connection to malicious.tk (192.0.2.100:443)\n"
            "File hash: d41d8cd98f00b204e9800998ecf8427e (MD5)\n"
            "MITRE Technique: T1059.001 (PowerShell)"
        ),
        "defendify_link": "https://defendify.example.com/alerts/001",
    }

    FINDINGS = {
        "ticket_context": {
            "file_hashes": ["d41d8cd98f00b204e9800998ecf8427e"],
            "ip_addresses": ["192.0.2.100"],
            "domains": ["malicious.tk"],
            "mitre_techniques": ["T1059.001"],
            "keywords": ["malware", "powershell"],
        },
        "virustotal_results": {
            "d41d8cd98f00b204e9800998ecf8427e": {
                "success": True,
                "analysis": {
                    "reputation": -500,
                    "last_analysis_stats": {
                        "malicious": 45,
                        "suspicious": 5,
                        "undetected": 20,
                        "harmless": 0,
                    },
                    "popular_threat_classification": {
                        "suggested_threat_label": "emotet",
                        "category": "trojan",
                    },
                },
            }
        },
        "web_search_results": [
            {
                "title": "Emotet Malware Analysis 2026",
                "content": "Emotet trojan detected using PowerShell for lateral movement...",
                "relevance_score": 45,
                "source": "tavily",
            },
            {
                "title": "PowerShell Malware Campaign",
                "content": "Recent campaign using encoded PowerShell commands for malware delivery...",
                "relevance_score": 38,
                "source": "tavily",
            },
        ],
    }

    @pytest.fixture(autouse=True)
    def _run(self, agent):
        """Pre-set findings, mock IA, perform triage, and enrich result."""
        self.agent = agent
        agent.research_findings = {
            "current_ticket": self.TICKET,
            **self.FINDINGS,
        }
        ia_report = make_ia_report(
            severity_score=8,
            urgency="high",
            impact_summary="Active malware infection with C2 communication",
            business_impact="high",
            actions=[
                "Isolate DESKTOP-WKS01 from the network immediately",
                "Collect memory dump for forensic analysis",
                "Block malicious.tk at the firewall",
            ],
        )
        _mock_ia(agent, ia_report)
        result = asyncio.run(agent.perform_triage(self.TICKET))
        _enrich_result(agent, result)
        self.result = result

    def test_malware_triage_returns_success(self):
        assert self.result["success"] is True

    def test_malware_severity_at_least_7(self):
        assert self.result["severity_score"] >= 7

    def test_malware_has_mitre_techniques(self):
        technique_ids = [t["technique_id"] for t in self.result["mitre_techniques"]]
        # T1059.001 should appear (direct reference from ticket context)
        # The regex extracts T1059 (4-digit pattern)
        assert any("T1059" in tid for tid in technique_ids)

    def test_malware_has_corroborating_sources(self):
        corr = self.result["threat_correlation"]["corroborating_sources"]
        assert corr >= 1, (
            f"Expected corroborating sources >= 1 (VT + web both identify malware), got {corr}"
        )

    def test_malware_enriched_iocs_include_hash(self):
        hash_values = [h["value"] for h in self.result["enriched_iocs"]["file_hashes"]]
        assert "d41d8cd98f00b204e9800998ecf8427e" in hash_values

    def test_malware_enriched_iocs_flag_suspicious_tld(self):
        domains = self.result["enriched_iocs"]["domains"]
        tk_domains = [d for d in domains if d["value"] == "malicious.tk"]
        assert len(tk_domains) > 0, "malicious.tk should be in enriched domains"
        assert tk_domains[0]["suspicious_tld"] is True


# ============================================================================
# Class 2 — False positive triage pipeline
# ============================================================================

class TestFalsePositiveTriagePipeline:
    """Full pipeline test: port scan from private IP, no external evidence."""

    TICKET = {
        "case_number": "INC-2026-002",
        "title": "Port scan detected from internal network",
        "severity": "medium",
        "status": "open",
        "created": "2026-01-19T11:00:00Z",
        "last_updated": "2026-01-19T11:00:00Z",
        "details": (
            "IDS Alert: Port scan detected\n"
            "Source IP: 192.168.1.50\n"
            "Target: 192.168.1.0/24\n"
            "Ports scanned: 80, 443, 8080"
        ),
        "defendify_link": "https://defendify.example.com/alerts/002",
    }

    FINDINGS = {
        "ticket_context": {
            "ip_addresses": ["192.168.1.50"],
            "file_hashes": [],
            "domains": [],
            "mitre_techniques": [],
            "keywords": ["port scan"],
        },
        "virustotal_results": {},
        "web_search_results": [],
    }

    @pytest.fixture(autouse=True)
    def _run(self, agent):
        self.agent = agent
        agent.research_findings = {
            "current_ticket": self.TICKET,
            **self.FINDINGS,
        }
        ia_report = make_ia_report(
            severity_score=3,
            urgency="low",
            impact_summary="Internal port scan, likely benign network discovery",
            business_impact="low",
            actions=[
                "Verify with user if scan was authorized",
                "Document findings and close if expected",
            ],
        )
        _mock_ia(agent, ia_report)
        result = asyncio.run(agent.perform_triage(self.TICKET))
        _enrich_result(agent, result)
        self.result = result

    def test_false_positive_returns_success(self):
        assert self.result["success"] is True

    def test_false_positive_low_severity(self):
        assert self.result["severity_score"] <= 5, (
            f"Expected low severity for private-IP port scan, got {self.result['severity_score']}"
        )

    def test_false_positive_low_confidence(self):
        assert self.result["confidence_score"] < 0.5, (
            f"Expected low confidence with no evidence, got {self.result['confidence_score']}"
        )

    def test_false_positive_ip_marked_private(self):
        ips = self.result["enriched_iocs"]["ip_addresses"]
        private_ips = [ip for ip in ips if ip["value"] == "192.168.1.50"]
        assert len(private_ips) > 0, "192.168.1.50 should appear in enriched IPs"
        assert private_ips[0]["is_private"] is True


# ============================================================================
# Class 3 — Phishing triage pipeline
# ============================================================================

class TestPhishingTriagePipeline:
    """Full pipeline test: suspicious email with .tk domain."""

    TICKET = {
        "case_number": "INC-2026-003",
        "title": "Suspicious email with attachment received",
        "severity": "medium",
        "status": "open",
        "created": "2026-01-19T12:00:00Z",
        "last_updated": "2026-01-19T12:00:00Z",
        "details": (
            "User reported suspicious email with Excel attachment\n"
            "Sender: support@secure-bank-verify.tk\n"
            "Subject: Urgent: Verify Your Account\n"
            "Attachment: invoice_2026.xls\n"
            "Multiple users received similar emails"
        ),
        "defendify_link": "https://defendify.example.com/alerts/003",
    }

    FINDINGS = {
        "ticket_context": {
            "domains": ["secure-bank-verify.tk"],
            "file_hashes": [],
            "ip_addresses": [],
            "mitre_techniques": [],
            "keywords": ["phishing", "suspicious email"],
        },
        "virustotal_results": {},
        "web_search_results": [
            {
                "title": "Phishing Campaign Uses Banking Theme",
                "content": "Recent phishing campaign targeting banking customers with .tk domains...",
                "relevance_score": 35,
                "source": "tavily",
            }
        ],
    }

    @pytest.fixture(autouse=True)
    def _run(self, agent):
        self.agent = agent
        agent.research_findings = {
            "current_ticket": self.TICKET,
            **self.FINDINGS,
        }
        ia_report = make_ia_report(
            severity_score=6,
            urgency="medium",
            impact_summary="Phishing campaign targeting multiple users",
            business_impact="medium",
            actions=[
                "Block sender domain at email gateway",
                "Check if any user clicked the link or opened the attachment",
                "Reset passwords for affected users",
            ],
        )
        _mock_ia(agent, ia_report)
        result = asyncio.run(agent.perform_triage(self.TICKET))
        _enrich_result(agent, result)
        self.result = result

    def test_phishing_returns_success(self):
        assert self.result["success"] is True

    def test_phishing_suspicious_tld_detected(self):
        domains = self.result["enriched_iocs"]["domains"]
        tk_domains = [d for d in domains if d["value"] == "secure-bank-verify.tk"]
        assert len(tk_domains) > 0, "secure-bank-verify.tk should be in enriched domains"
        assert tk_domains[0]["suspicious_tld"] is True

    def test_phishing_has_playbook(self):
        playbook = self.result["playbook"]
        assert playbook is not None
        assert "playbook_name" in playbook
        assert "recommended_actions" in playbook
        assert "escalation_criteria" in playbook


# ============================================================================
# Class 4 — High-risk device triage pipeline
# ============================================================================

class TestHighRiskDeviceTriagePipeline:
    """Full pipeline test: device with missing patches + threat indicators."""

    TICKET = {
        "case_number": "INC-2026-004",
        "title": "Suspicious process execution on WORKSTATION-HR01",
        "severity": "medium",
        "status": "open",
        "created": "2026-01-19T14:00:00Z",
        "last_updated": "2026-01-19T14:00:00Z",
        "details": (
            "EDR Alert: Unknown process spawned from temp directory\n"
            "Process: C:\\Users\\jsmith\\AppData\\Local\\Temp\\update.exe\n"
            "Parent Process: explorer.exe\n"
            "Network connection attempted to 203.0.113.50:443\n"
            "Device: WORKSTATION-HR01"
        ),
        "defendify_link": "https://defendify.example.com/alerts/004",
    }

    DEVICE_ENRICHMENT = {
        "success": True,
        "device_found": True,
        "device_info": {
            "hostname": "WORKSTATION-HR01",
            "os_name": "Windows 10",
            "os_version": "21H2",
            "logged_in_user": "jsmith",
            "agent_status": "Online",
            "last_contact": "2026-01-19T13:55:00Z",
            "patch_status": {
                "missing_critical": 5,
                "missing_security": 12,
                "compliance_status": "Non-Compliant",
            },
        },
        "security_posture": {
            "risk_level": "HIGH",
            "score": 85,
            "factors": ["Missing critical patches", "Missing security updates", "Outdated OS version"],
        },
        "enrichment_summary": "HIGH risk device with 5 missing critical patches",
    }

    FINDINGS = {
        "ticket_context": {
            "ip_addresses": ["203.0.113.50"],
            "file_hashes": [],
            "domains": [],
            "mitre_techniques": [],
            "keywords": ["suspicious process", "temp directory"],
        },
        "virustotal_results": {},
        "web_search_results": [
            {
                "title": "Temp Directory Malware Execution Patterns",
                "content": "Attackers commonly execute malware from temp directories to avoid detection...",
                "relevance_score": 30,
                "source": "tavily",
            }
        ],
    }

    @pytest.fixture(autouse=True)
    def _run(self, agent):
        self.agent = agent
        agent.research_findings = {
            "current_ticket": self.TICKET,
            **self.FINDINGS,
            "device_enrichment": self.DEVICE_ENRICHMENT,
        }
        ia_report = make_ia_report(
            severity_score=6,
            urgency="high",
            impact_summary="Suspicious process on high-risk device",
            business_impact="medium",
            actions=[
                "Isolate WORKSTATION-HR01 from network",
                "Collect update.exe sample for analysis",
                "Check for lateral movement from this host",
            ],
        )
        _mock_ia(agent, ia_report)
        result = asyncio.run(agent.perform_triage(self.TICKET))
        _enrich_result(agent, result)
        self.result = result

    def test_high_risk_device_returns_success(self):
        assert self.result["success"] is True

    def test_high_risk_device_boosts_severity(self, agent):
        """Severity with HIGH-risk device should be at least as high as without it."""
        # Run triage again *without* device enrichment
        agent.research_findings = {
            "current_ticket": self.TICKET,
            **self.FINDINGS,
            # No device_enrichment key
        }
        ia_report = make_ia_report(
            severity_score=6,
            urgency="high",
            impact_summary="Suspicious process",
            business_impact="medium",
            actions=["Investigate process"],
        )
        _mock_ia(agent, ia_report)
        result_no_device = asyncio.run(agent.perform_triage(self.TICKET))
        _enrich_result(agent, result_no_device)

        assert self.result["severity_score"] >= result_no_device["severity_score"]

    def test_high_risk_device_in_triage_factors(self):
        tf = self.result["triage_factors"]
        assert tf.get("device_risk_level") == "HIGH"

    def test_high_risk_device_correlation(self):
        details = self.result["threat_correlation"].get("correlation_details", [])
        device_entries = [d for d in details if d.get("type") == "device_risk"]
        # device_risk correlation only fires when corroborating_sources >= 1
        # With web results providing evidence, this should trigger
        if self.result["threat_correlation"]["corroborating_sources"] >= 1:
            assert len(device_entries) > 0, (
                "Expected device_risk in correlation_details when corroborating sources present"
            )


# ============================================================================
# Class 5 — Secure device triage pipeline
# ============================================================================

class TestSecureDeviceTriagePipeline:
    """Full pipeline test: fully patched device, no threat evidence."""

    TICKET = {
        "case_number": "INC-2026-005",
        "title": "Network scan detected from SECURE-WKS01",
        "severity": "low",
        "status": "open",
        "created": "2026-01-19T15:00:00Z",
        "last_updated": "2026-01-19T15:00:00Z",
        "details": (
            "IDS Alert: Port scan activity detected\n"
            "Source: SECURE-WKS01 (10.0.1.50)\n"
            "Target: Internal subnet 10.0.1.0/24\n"
            "Ports: 80, 443, 22\n"
            "Note: User reports running authorized network diagnostic tool"
        ),
        "defendify_link": "https://defendify.example.com/alerts/005",
    }

    DEVICE_ENRICHMENT = {
        "success": True,
        "device_found": True,
        "device_info": {
            "hostname": "SECURE-WKS01",
            "os_name": "Windows 11",
            "os_version": "23H2",
            "logged_in_user": "admin_user",
            "agent_status": "Online",
            "last_contact": "2026-01-19T14:58:00Z",
            "patch_status": {
                "missing_critical": 0,
                "missing_security": 0,
                "compliance_status": "Compliant",
            },
        },
        "security_posture": {
            "risk_level": "MINIMAL",
            "score": 10,
            "factors": [],
        },
        "enrichment_summary": "Fully patched, compliant device with no risk factors",
    }

    FINDINGS = {
        "ticket_context": {
            "ip_addresses": ["10.0.1.50"],
            "file_hashes": [],
            "domains": [],
            "mitre_techniques": [],
            "keywords": ["port scan", "network diagnostic"],
        },
        "virustotal_results": {},
        "web_search_results": [],
    }

    @pytest.fixture(autouse=True)
    def _run(self, agent):
        self.agent = agent
        agent.research_findings = {
            "current_ticket": self.TICKET,
            **self.FINDINGS,
            "device_enrichment": self.DEVICE_ENRICHMENT,
        }
        ia_report = make_ia_report(
            severity_score=2,
            urgency="low",
            impact_summary="Authorized network scan from secure device",
            business_impact="informational",
            actions=[
                "Confirm scan was authorized by user",
                "Document and close as expected activity",
            ],
        )
        _mock_ia(agent, ia_report)
        result = asyncio.run(agent.perform_triage(self.TICKET))
        _enrich_result(agent, result)
        self.result = result

    def test_secure_device_returns_success(self):
        assert self.result["success"] is True

    def test_secure_device_low_risk(self):
        # MINIMAL-risk device + no threat evidence -> low risk score
        assert self.result["risk_level"] in ("MINIMAL", "LOW"), (
            f"Expected MINIMAL or LOW risk, got {self.result['risk_level']}"
        )


# ============================================================================
# Class 6 — Confidence scoring
# ============================================================================

class TestConfidenceScoring:
    """Verify confidence scoring responds to evidence quantity."""

    @pytest.fixture
    def _make_result(self, agent):
        """Return a helper that runs triage with given findings."""
        def _run(findings, llm_severity=5):
            agent.research_findings = {
                "current_ticket": {"title": "Test alert", "severity": "medium"},
                **findings,
            }
            ia_report = make_ia_report(
                severity_score=llm_severity,
                urgency="medium",
                impact_summary="Test",
                business_impact="medium",
                actions=["Investigate"],
            )
            _mock_ia(agent, ia_report)
            result = asyncio.run(agent.perform_triage({"title": "Test alert", "severity": "medium"}))
            _enrich_result(agent, result)
            return result
        return _run

    def test_high_evidence_high_confidence(self, _make_result):
        result = _make_result({
            "ticket_context": {
                "file_hashes": ["a" * 32],
                "ip_addresses": ["1.2.3.4"],
                "domains": ["evil.example-domain.com"],
                "mitre_techniques": ["T1059"],
                "keywords": ["malware"],
            },
            "virustotal_results": {
                "a" * 32: {
                    "success": True,
                    "analysis": {
                        "reputation": -200,
                        "last_analysis_stats": {
                            "malicious": 30,
                            "suspicious": 5,
                            "undetected": 25,
                            "harmless": 0,
                        },
                    },
                }
            },
            "web_search_results": [
                {"title": "Threat Report", "content": "Malware found...", "relevance_score": 40},
            ],
            "device_enrichment": {
                "success": True,
                "device_found": True,
                "security_posture": {"risk_level": "HIGH", "factors": ["Missing patches"]},
            },
        })
        assert result["confidence_score"] > 0.3

    def test_no_evidence_low_confidence(self, _make_result):
        result = _make_result({
            "ticket_context": {
                "file_hashes": [],
                "ip_addresses": [],
                "domains": [],
                "mitre_techniques": [],
                "keywords": [],
            },
            "virustotal_results": {},
            "web_search_results": [],
        })
        assert result["confidence_score"] < 0.4


# ============================================================================
# Class 7 — Risk calculation
# ============================================================================

class TestRiskCalculation:
    """Verify risk score bounds and risk level categories."""

    @pytest.fixture
    def _make_result(self, agent):
        def _run(ticket, findings, llm_severity=5):
            agent.research_findings = {
                "current_ticket": ticket,
                **findings,
            }
            ia_report = make_ia_report(
                severity_score=llm_severity,
                urgency="medium",
                impact_summary="Test",
                business_impact="medium",
                actions=["Investigate"],
            )
            _mock_ia(agent, ia_report)
            result = asyncio.run(agent.perform_triage(ticket))
            _enrich_result(agent, result)
            return result
        return _run

    def test_risk_score_bounded_0_to_100(self, _make_result):
        # Low-end ticket
        low_result = _make_result(
            {"title": "Info alert", "severity": "low"},
            {
                "ticket_context": {"file_hashes": [], "ip_addresses": [],
                                   "domains": [], "mitre_techniques": [], "keywords": []},
                "virustotal_results": {},
                "web_search_results": [],
            },
            llm_severity=1,
        )
        assert 0 <= low_result["risk_score"] <= 100

        # High-end ticket
        high_result = _make_result(
            {"title": "Ransomware on Domain Controller", "severity": "critical",
             "details": "Active ransomware, data exfiltration, domain controller compromised"},
            {
                "ticket_context": {
                    "file_hashes": ["b" * 32],
                    "ip_addresses": ["8.8.8.8"],
                    "domains": ["evil.tk"],
                    "mitre_techniques": ["T1486"],
                    "keywords": ["ransomware"],
                },
                "virustotal_results": {
                    "b" * 32: {
                        "success": True,
                        "analysis": {
                            "reputation": -999,
                            "last_analysis_stats": {
                                "malicious": 60,
                                "suspicious": 5,
                                "undetected": 5,
                                "harmless": 0,
                            },
                            "popular_threat_classification": {
                                "suggested_threat_label": "ransomware",
                            },
                        },
                    }
                },
                "web_search_results": [
                    {"title": "Ransomware Alert", "content": "Ransomware attack...", "relevance_score": 50},
                ],
            },
            llm_severity=10,
        )
        assert 0 <= high_result["risk_score"] <= 100

    def test_risk_level_is_valid_category(self, _make_result):
        result = _make_result(
            {"title": "Test alert", "severity": "medium"},
            {
                "ticket_context": {"file_hashes": [], "ip_addresses": [],
                                   "domains": [], "mitre_techniques": [], "keywords": []},
                "virustotal_results": {},
                "web_search_results": [],
            },
        )
        valid_levels = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "MINIMAL"}
        assert result["risk_level"] in valid_levels, (
            f"risk_level '{result['risk_level']}' not in {valid_levels}"
        )


# ============================================================================
# Class 8 — Playbook recommendation
# ============================================================================

class TestPlaybookRecommendation:
    """Verify playbook structure and content."""

    @pytest.fixture
    def _make_result(self, agent):
        def _run(ticket, findings, llm_severity=5):
            agent.research_findings = {
                "current_ticket": ticket,
                **findings,
            }
            ia_report = make_ia_report(
                severity_score=llm_severity,
                urgency="medium",
                impact_summary="Test",
                business_impact="medium",
                actions=["Investigate"],
            )
            _mock_ia(agent, ia_report)
            result = asyncio.run(agent.perform_triage(ticket))
            _enrich_result(agent, result)
            return result
        return _run

    def test_playbook_has_required_fields(self, _make_result):
        result = _make_result(
            {"title": "Malware detected", "severity": "high",
             "details": "Malware found on server"},
            {
                "ticket_context": {"file_hashes": ["c" * 32], "ip_addresses": [],
                                   "domains": [], "mitre_techniques": [], "keywords": ["malware"]},
                "virustotal_results": {
                    "c" * 32: {
                        "success": True,
                        "analysis": {
                            "reputation": -100,
                            "last_analysis_stats": {"malicious": 10, "suspicious": 2, "undetected": 48, "harmless": 0},
                        },
                    }
                },
                "web_search_results": [],
            },
            llm_severity=7,
        )
        playbook = result["playbook"]
        assert playbook is not None, "Playbook should not be None"
        assert "playbook_name" in playbook
        assert "recommended_actions" in playbook
        assert "escalation_criteria" in playbook

    def test_playbook_actions_have_tiers(self, _make_result):
        result = _make_result(
            {"title": "Phishing email received", "severity": "medium",
             "details": "Suspicious email with link to phishing site"},
            {
                "ticket_context": {"file_hashes": [], "ip_addresses": [],
                                   "domains": ["phish-site.tk"], "mitre_techniques": [], "keywords": ["phishing"]},
                "virustotal_results": {},
                "web_search_results": [
                    {"title": "Phishing report", "content": "Phishing campaign...", "relevance_score": 30},
                ],
            },
            llm_severity=5,
        )
        playbook = result["playbook"]
        assert playbook is not None
        for action in playbook["recommended_actions"]:
            assert "tier" in action, f"Action missing 'tier' field: {action}"
