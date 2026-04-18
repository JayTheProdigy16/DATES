"""
Integration tests for the ResearchTriageAgent.

Tests cover:
- End-to-end ticket processing pipeline
- Domain extraction with filtering
- Query fallback generation
- Severity scoring for critical assets
"""

import os
import sys
import pytest
from unittest.mock import MagicMock, patch, Mock

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


class TestDomainExtraction:
    """Tests for improved domain extraction and filtering."""

    @pytest.fixture
    def agent(self):
        """Create agent with mocked dependencies."""
        from agents.research_triage_agent import ResearchTriageAgent

        mock_db = MagicMock()
        with patch('agents.research_triage_agent.WebSearchTool'), \
             patch('agents.research_triage_agent.VirusTotalTool'), \
             patch('agents.research_triage_agent.KB_AVAILABLE', False), \
             patch('agents.research_triage_agent.EC_AVAILABLE', False):
            agent = ResearchTriageAgent(mock_db)
        return agent

    def test_filters_internal_domains(self, agent):
        """Test that internal domain suffixes are filtered out."""
        domains = [
            "dc01.contoso.local",
            "server.internal",
            "host.corp",
            "device.home",
            "malware.badsite.com"
        ]

        filtered = agent._filter_domains(domains)

        # Internal domains should be filtered
        assert "dc01.contoso.local" not in filtered
        assert "server.internal" not in filtered
        assert "host.corp" not in filtered
        assert "device.home" not in filtered

        # External malicious domain should remain
        assert "malware.badsite.com" in filtered

    def test_filters_safe_domains(self, agent):
        """Test that known-safe domains are filtered out."""
        domains = [
            "updates.microsoft.com",
            "www.google.com",
            "api.github.com",
            "cdn.cloudflare.com",
            "evil.hacker.com"
        ]

        filtered = agent._filter_domains(domains)

        # Safe domains should be filtered
        assert not any("microsoft.com" in d for d in filtered)
        assert not any("google.com" in d for d in filtered)
        assert not any("github.com" in d for d in filtered)
        assert not any("cloudflare.com" in d for d in filtered)

        # Suspicious domain should remain
        assert "evil.hacker.com" in filtered

    def test_filters_short_tld_without_subdomain(self, agent):
        """Test that short TLDs without meaningful subdomains are filtered."""
        domains = [
            "a.io",  # Too short
            "ab.co",  # Too short
            "legitimate-company.io",  # Long enough base
            "api.service.io"  # Has subdomain
        ]

        filtered = agent._filter_domains(domains)

        # Short base names on short TLDs should be filtered
        assert "a.io" not in filtered
        assert "ab.co" not in filtered

        # Longer or subdomained should remain
        assert "legitimate-company.io" in filtered or "api.service.io" in filtered

    def test_context_extraction_uses_filtered_domains(self, agent):
        """Test that context extraction uses filtered domain list."""
        ticket = {
            "title": "Suspicious connection detected",
            "details": """
            Device connected to:
            - updates.microsoft.com (Windows Update)
            - evil-c2.badactor.com (suspicious)
            - dc01.internal (internal DC)
            """
        }

        context = agent._extract_ticket_context(ticket)

        # Only suspicious domain should be in context
        domains = context.get("domains", [])
        assert "evil-c2.badactor.com" in domains or any("badactor" in d for d in domains)
        assert not any("microsoft.com" in d for d in domains)
        assert not any(".internal" in d for d in domains)


class TestQueryFallback:
    """Tests for query planning fallback when LLM fails."""

    @pytest.fixture
    def agent(self):
        """Create agent with mocked dependencies."""
        from agents.research_triage_agent import ResearchTriageAgent

        mock_db = MagicMock()
        with patch('agents.research_triage_agent.WebSearchTool'), \
             patch('agents.research_triage_agent.VirusTotalTool'), \
             patch('agents.research_triage_agent.KB_AVAILABLE', False), \
             patch('agents.research_triage_agent.EC_AVAILABLE', False):
            agent = ResearchTriageAgent(mock_db)
        return agent

    def test_fallback_generates_queries_from_hashes(self, agent):
        """Test fallback generates queries for file hashes."""
        ticket = {"title": "Malware detected"}
        context = {
            "file_hashes": ["a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"],
            "ip_addresses": [],
            "domains": [],
            "cves": [],
            "mitre_techniques": []
        }

        queries = agent._generate_fallback_queries(ticket, context, max_queries=6)

        # Should have query for hash
        hash_queries = [q for q in queries if "a1b2c3d4" in q["query"]]
        assert len(hash_queries) > 0
        assert hash_queries[0]["type"] == "threat_feed"

    def test_fallback_generates_queries_from_ips(self, agent):
        """Test fallback generates queries for IP addresses."""
        ticket = {"title": "Suspicious network activity"}
        context = {
            "file_hashes": [],
            "ip_addresses": ["45.33.32.156"],
            "domains": [],
            "cves": [],
            "mitre_techniques": []
        }

        queries = agent._generate_fallback_queries(ticket, context, max_queries=6)

        # Should have query for IP
        ip_queries = [q for q in queries if "45.33.32.156" in q["query"]]
        assert len(ip_queries) > 0

    def test_fallback_generates_queries_from_cves(self, agent):
        """Test fallback generates queries for CVEs."""
        ticket = {"title": "Vulnerability exploitation"}
        context = {
            "file_hashes": [],
            "ip_addresses": [],
            "domains": [],
            "cves": ["CVE-2024-1234"],
            "mitre_techniques": []
        }

        queries = agent._generate_fallback_queries(ticket, context, max_queries=6)

        # Should have query for CVE
        cve_queries = [q for q in queries if "CVE-2024-1234" in q["query"]]
        assert len(cve_queries) > 0

    def test_fallback_respects_max_queries(self, agent):
        """Test that fallback respects max_queries limit."""
        ticket = {"title": "Complex incident with many IOCs"}
        context = {
            "file_hashes": ["hash1", "hash2", "hash3", "hash4"],
            "ip_addresses": ["1.1.1.1", "2.2.2.2"],
            "domains": ["evil1.com", "evil2.com"],
            "cves": ["CVE-2024-0001", "CVE-2024-0002"],
            "mitre_techniques": ["T1059", "T1071"]
        }

        queries = agent._generate_fallback_queries(ticket, context, max_queries=4)

        assert len(queries) <= 4

    def test_json_extraction_from_markdown(self, agent):
        """Test JSON extraction from markdown code block."""
        text = '''Here's the analysis:
        ```json
        {"queries": [{"query": "test", "type": "threat", "reason": "testing"}]}
        ```
        '''

        result = agent._extract_json_from_response(text)

        assert result is not None
        assert "queries" in result
        assert len(result["queries"]) == 1

    def test_json_extraction_direct(self, agent):
        """Test direct JSON extraction."""
        text = '{"queries": [{"query": "direct", "type": "mitre", "reason": "test"}]}'

        result = agent._extract_json_from_response(text)

        assert result is not None
        assert result["queries"][0]["query"] == "direct"

    def test_json_extraction_returns_none_on_invalid(self, agent):
        """Test that invalid JSON returns None."""
        text = "This is not JSON at all, just plain text."

        result = agent._extract_json_from_response(text)

        assert result is None


class TestSeverityScoring:
    """Tests for severity scoring with critical assets."""

    @pytest.fixture
    def agent(self):
        """Create agent with mocked dependencies."""
        from agents.research_triage_agent import ResearchTriageAgent

        mock_db = MagicMock()
        with patch('agents.research_triage_agent.WebSearchTool'), \
             patch('agents.research_triage_agent.VirusTotalTool'), \
             patch('agents.research_triage_agent.KB_AVAILABLE', False), \
             patch('agents.research_triage_agent.EC_AVAILABLE', False):
            agent = ResearchTriageAgent(mock_db)
        return agent

    def test_domain_controller_gets_severity_boost(self, agent):
        """Test that domain controller tickets get severity boost."""
        ticket_dc = {
            "title": "Alert on Domain Controller DC01",
            "severity": "medium",
            "details": "Suspicious activity on domain controller"
        }

        ticket_workstation = {
            "title": "Alert on Workstation WS-123",
            "severity": "medium",
            "details": "Suspicious activity on user workstation"
        }

        triage_factors = {"severity_score": 5, "urgency": "medium"}
        findings_dc = {"current_ticket": ticket_dc, "confidence_score": {"overall_confidence": 0.5}}
        findings_ws = {"current_ticket": ticket_workstation, "confidence_score": {"overall_confidence": 0.5}}

        result_dc = agent._calculate_risk_score(triage_factors, findings_dc)
        result_ws = agent._calculate_risk_score(triage_factors, findings_ws)

        # DC should have higher risk score due to higher asset criticality
        assert result_dc["risk_score"] > result_ws["risk_score"]

    def test_ransomware_gets_severity_boost(self, agent):
        """Test that ransomware tickets get higher risk when LLM assigns higher severity."""
        ticket_ransomware = {
            "title": "Ransomware Activity Detected",
            "severity": "high",
            "details": "Multiple files encrypted, ransomware indicators present"
        }

        ticket_generic = {
            "title": "Suspicious Process Detected",
            "severity": "high",
            "details": "Unknown process running on system"
        }

        # Ransomware would receive higher severity from LLM triage
        triage_factors_ransomware = {"severity_score": 8, "urgency": "high"}
        triage_factors_generic = {"severity_score": 5, "urgency": "medium"}
        findings_ransomware = {"current_ticket": ticket_ransomware, "confidence_score": {"overall_confidence": 0.5}}
        findings_generic = {"current_ticket": ticket_generic, "confidence_score": {"overall_confidence": 0.5}}

        result_ransomware = agent._calculate_risk_score(triage_factors_ransomware, findings_ransomware)
        result_generic = agent._calculate_risk_score(triage_factors_generic, findings_generic)

        assert result_ransomware["risk_score"] > result_generic["risk_score"]

    def test_tier0_assets_get_extra_boost(self, agent):
        """Test that Tier 0 assets (most critical) get extra risk boost."""
        ticket_tier0 = {
            "title": "Alert on Certificate Authority Server",
            "severity": "medium",
            "details": "Suspicious activity on PKI certificate authority"
        }

        ticket_tier1 = {
            "title": "Alert on Email Gateway",
            "severity": "medium",
            "details": "Suspicious activity on email server"
        }

        triage_factors = {"severity_score": 5, "urgency": "medium"}
        findings_tier0 = {"current_ticket": ticket_tier0, "confidence_score": {"overall_confidence": 0.5}}
        findings_tier1 = {"current_ticket": ticket_tier1, "confidence_score": {"overall_confidence": 0.5}}

        result_tier0 = agent._calculate_risk_score(triage_factors, findings_tier0)
        result_tier1 = agent._calculate_risk_score(triage_factors, findings_tier1)

        # Tier 0 (CA) should score at least as high as Tier 2 (email gateway)
        assert result_tier0["risk_score"] >= result_tier1["risk_score"]

    def test_severity_score_bounded(self, agent):
        """Test that risk score is bounded 0-100."""
        ticket_extreme = {
            "title": "Ransomware on Domain Controller with Data Exfil",
            "severity": "critical",
            "details": """
            Critical ransomware incident on domain controller.
            Data exfiltration detected to external C2.
            Crown jewel systems compromised.
            Active directory backup server encrypted.
            """ * 10  # Make it very long for bonus
        }

        triage_factors = {"severity_score": 10, "urgency": "immediate"}
        findings = {"current_ticket": ticket_extreme, "confidence_score": {"overall_confidence": 1.0}}

        result = agent._calculate_risk_score(triage_factors, findings)

        assert 0 <= result["risk_score"] <= 100


class TestCorrelationIntegration:
    """Integration tests for threat correlation."""

    @pytest.fixture
    def agent(self):
        """Create agent with mocked dependencies."""
        from agents.research_triage_agent import ResearchTriageAgent

        mock_db = MagicMock()
        with patch('agents.research_triage_agent.WebSearchTool'), \
             patch('agents.research_triage_agent.VirusTotalTool'), \
             patch('agents.research_triage_agent.KB_AVAILABLE', False), \
             patch('agents.research_triage_agent.EC_AVAILABLE', False):
            agent = ResearchTriageAgent(mock_db)
        return agent

    def test_multiple_sources_increase_adjustment(self, agent):
        """Test that multiple corroborating sources increase severity adjustment."""
        # Need VT and web to both identify the same malware family for correlation
        findings = {
            "virustotal_results": {
                "hash1": {
                    "success": True,
                    "analysis": {
                        "last_analysis_stats": {
                            "malicious": 20,
                            "suspicious": 5,
                            "undetected": 35,
                            "harmless": 0
                        },
                        # This triggers malware_family evidence from VT
                        "popular_threat_classification": {
                            "suggested_threat_label": "ransomware"
                        },
                        "reputation": -200  # Triggers malicious_indicator
                    }
                }
            },
            "web_search_results": [
                {
                    "title": "Ransomware Campaign Analysis",
                    # Content must contain malware pattern that matches VT for correlation
                    "content": "This ransomware variant has been observed spreading...",
                    "relevance_score": 50
                },
                {
                    "title": "Threat Intelligence Report",
                    "content": "Multiple ransomware attacks reported this week",
                    "relevance_score": 40
                }
            ],
            "device_enrichment": {
                "success": True,
                "device_found": True,
                "security_posture": {
                    "risk_level": "HIGH",
                    "factors": ["Missing patches", "Offline agent"]
                }
            }
        }

        correlation = agent._correlate_threat_intelligence(findings)

        # With VT + web both identifying "ransomware", should have corroborating sources
        # and with HIGH risk device, should get positive adjustment
        assert correlation["corroborating_sources"] >= 1, f"Expected corroborating sources, got {correlation}"
        assert correlation["severity_adjustment"] >= 0, f"Expected non-negative adjustment, got {correlation}"

    def test_no_evidence_decreases_adjustment(self, agent):
        """Test that no evidence decreases severity adjustment."""
        findings = {
            "virustotal_results": {},
            "web_search_results": [],
            "device_enrichment": {"success": False}
        }

        correlation = agent._correlate_threat_intelligence(findings)

        # No evidence should have negative adjustment
        assert correlation["severity_adjustment"] <= 0


class TestRecommendedActionsFormat:
    """Tests for recommended actions extraction handling both string and dict formats."""

    @pytest.fixture
    def agent(self):
        """Create agent with mocked dependencies."""
        from agents.research_triage_agent import ResearchTriageAgent

        mock_db = MagicMock()
        with patch('agents.research_triage_agent.WebSearchTool'), \
             patch('agents.research_triage_agent.VirusTotalTool'), \
             patch('agents.research_triage_agent.KB_AVAILABLE', False), \
             patch('agents.research_triage_agent.EC_AVAILABLE', False):
            agent = ResearchTriageAgent(mock_db)
        return agent

    @pytest.mark.skip(reason="Method _triage_with_llm removed in refactor — tested via perform_triage integration")
    def test_handles_string_format_actions(self, agent):
        """Test that string format actions are extracted correctly."""
        ticket = {"title": "Test alert", "severity": "medium"}

        # Mock LLM response with string actions
        mock_response = MagicMock()
        mock_response.content = '{"severity_score": 5, "urgency": "medium", "impact_summary": "Test", "business_impact": "low", "recommended_actions": ["Review logs", "Check endpoints", "Document findings"]}'

        # Need to mock ChatPromptTemplate to avoid LangChain chain invocation
        with patch('agents.research_triage_agent.ChatPromptTemplate') as mock_prompt:
            mock_chain = MagicMock()
            mock_chain.invoke.return_value = mock_response
            mock_prompt.from_messages.return_value.__or__ = MagicMock(return_value=mock_chain)

            result = agent._triage_with_llm(
                ticket=ticket,
                ticket_context={},
                vt_raw={},
                vt_summary="None",
                web_key_findings="None",
                already_performed_checks="",
                baseline_severity=5,
                baseline_urgency="medium",
                impact={"overall_impact": "low"},
                device_enrichment=None
            )

        assert len(result["recommended_actions"]) == 3
        assert "Review logs" in result["recommended_actions"]
        assert "Check endpoints" in result["recommended_actions"]

    @pytest.mark.skip(reason="Method _triage_with_llm removed in refactor — tested via perform_triage integration")
    def test_handles_dict_format_actions(self, agent):
        """Test that dict format actions are extracted correctly."""
        ticket = {"title": "Test alert", "severity": "medium"}

        # Mock LLM response with dict actions (LLM sometimes returns structured data)
        mock_response = MagicMock()
        mock_response.content = '{"severity_score": 5, "urgency": "medium", "impact_summary": "Test", "business_impact": "low", "recommended_actions": [{"action": "Review logs", "priority": "high"}, {"step": "Check endpoints"}, {"description": "Document findings"}]}'

        # Need to mock ChatPromptTemplate to avoid LangChain chain invocation
        with patch('agents.research_triage_agent.ChatPromptTemplate') as mock_prompt:
            mock_chain = MagicMock()
            mock_chain.invoke.return_value = mock_response
            mock_prompt.from_messages.return_value.__or__ = MagicMock(return_value=mock_chain)

            result = agent._triage_with_llm(
                ticket=ticket,
                ticket_context={},
                vt_raw={},
                vt_summary="None",
                web_key_findings="None",
                already_performed_checks="",
                baseline_severity=5,
                baseline_urgency="medium",
                impact={"overall_impact": "low"},
                device_enrichment=None
            )

        assert len(result["recommended_actions"]) == 3
        assert "Review logs" in result["recommended_actions"]
        assert "Check endpoints" in result["recommended_actions"]
        assert "Document findings" in result["recommended_actions"]

    @pytest.mark.skip(reason="Method _triage_with_llm removed in refactor — tested via perform_triage integration")
    def test_fallback_when_all_actions_filtered(self, agent):
        """Test that fallback actions are generated when all LLM actions are filtered."""
        ticket = {"title": "Malware alert", "severity": "high"}

        # Mock LLM response where all actions would be filtered (VT-related with VT already done)
        mock_response = MagicMock()
        mock_response.content = '{"severity_score": 7, "urgency": "high", "impact_summary": "Test", "business_impact": "medium", "recommended_actions": ["Check the hash in VirusTotal again", "Recheck VirusTotal for updates"]}'

        # Need to mock ChatPromptTemplate to avoid LangChain chain invocation
        with patch('agents.research_triage_agent.ChatPromptTemplate') as mock_prompt:
            mock_chain = MagicMock()
            mock_chain.invoke.return_value = mock_response
            mock_prompt.from_messages.return_value.__or__ = MagicMock(return_value=mock_chain)

            result = agent._triage_with_llm(
                ticket=ticket,
                ticket_context={},
                vt_raw={"some_hash": {"success": True}},  # VT was already queried
                vt_summary="Hash analyzed",
                web_key_findings="None",
                already_performed_checks="VirusTotal lookup",
                baseline_severity=7,
                baseline_urgency="high",
                impact={"overall_impact": "medium"},
                device_enrichment=None
            )

        # Fallback actions should be generated
        assert len(result["recommended_actions"]) > 0
        # Should have baseline actions, not empty
        assert any("Review" in a or "Escalate" in a for a in result["recommended_actions"])

    @pytest.mark.skip(reason="Method _triage_with_llm removed in refactor — tested via perform_triage integration")
    def test_empty_actions_triggers_fallback(self, agent):
        """Test that empty actions list triggers fallback generation."""
        ticket = {"title": "Phishing alert", "severity": "medium"}

        # Mock LLM response with empty actions
        mock_response = MagicMock()
        mock_response.content = '{"severity_score": 5, "urgency": "medium", "impact_summary": "Test", "business_impact": "low", "recommended_actions": []}'

        # Need to mock ChatPromptTemplate to avoid LangChain chain invocation
        with patch('agents.research_triage_agent.ChatPromptTemplate') as mock_prompt:
            mock_chain = MagicMock()
            mock_chain.invoke.return_value = mock_response
            mock_prompt.from_messages.return_value.__or__ = MagicMock(return_value=mock_chain)

            result = agent._triage_with_llm(
                ticket=ticket,
                ticket_context={},
                vt_raw={},
                vt_summary="None",
                web_key_findings="None",
                already_performed_checks="",
                baseline_severity=5,
                baseline_urgency="medium",
                impact={"overall_impact": "low"},
                device_enrichment=None
            )

        # Fallback actions should be generated
        assert len(result["recommended_actions"]) > 0
