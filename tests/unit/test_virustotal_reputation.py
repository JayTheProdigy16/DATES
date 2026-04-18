"""Tests for VirusTotal IP and domain reputation features."""

import sys
import os
import pytest
from unittest.mock import patch, MagicMock

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from tools.virustotal_tool import VirusTotalTool


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def vt_tool():
    """Create a VirusTotalTool with mocked config."""
    with patch("tools.virustotal_tool.config") as mock_config:
        mock_config.PROXY_BASE_URL = "http://localhost:9000"
        mock_config.PROXY_INTERNAL_TOKEN = "test-token"
        tool = VirusTotalTool()
    return tool


def _mock_vt_ip_response():
    """Sample VT API v3 IP response."""
    return {
        "data": {
            "id": "8.8.8.8",
            "attributes": {
                "reputation": 50,
                "country": "US",
                "as_owner": "GOOGLE",
                "asn": 15169,
                "network": "8.8.8.0/24",
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 80,
                    "undetected": 10,
                },
                "last_analysis_date": 1700000000,
                "tags": [],
            }
        }
    }


def _mock_vt_ip_malicious_response():
    """Sample VT API v3 malicious IP response."""
    return {
        "data": {
            "id": "185.220.101.1",
            "attributes": {
                "reputation": -800,
                "country": "DE",
                "as_owner": "SuspiciousHost",
                "asn": 99999,
                "network": "185.220.101.0/24",
                "last_analysis_stats": {
                    "malicious": 15,
                    "suspicious": 5,
                    "harmless": 50,
                    "undetected": 20,
                },
                "last_analysis_date": 1700000000,
                "tags": ["malware", "botnet"],
            }
        }
    }


def _mock_vt_domain_response():
    """Sample VT API v3 domain response."""
    return {
        "data": {
            "id": "example.com",
            "attributes": {
                "reputation": 100,
                "registrar": "GoDaddy",
                "creation_date": 1000000000,
                "categories": {"Forcepoint ThreatSeeker": "information technology"},
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 85,
                    "undetected": 5,
                },
                "last_analysis_date": 1700000000,
                "tags": [],
            }
        }
    }


def _mock_vt_domain_malicious_response():
    """Sample VT API v3 malicious domain response."""
    return {
        "data": {
            "id": "evil-phishing.xyz",
            "attributes": {
                "reputation": -1500,
                "registrar": "Unknown Registrar",
                "creation_date": 1699000000,
                "categories": {"Forcepoint ThreatSeeker": "phishing"},
                "last_analysis_stats": {
                    "malicious": 20,
                    "suspicious": 8,
                    "harmless": 30,
                    "undetected": 32,
                },
                "last_analysis_date": 1700000000,
                "tags": ["trojan", "phishing"],
            }
        }
    }


# ---------------------------------------------------------------------------
# IP Reputation Tests
# ---------------------------------------------------------------------------

class TestCheckIP:
    def test_invalid_ip_format(self, vt_tool):
        result = vt_tool.check_ip("not-an-ip")
        assert result["success"] is False
        assert "Invalid" in result["error"]

    def test_empty_ip(self, vt_tool):
        result = vt_tool.check_ip("")
        assert result["success"] is False

    def test_ip_with_out_of_range_octet(self, vt_tool):
        result = vt_tool.check_ip("999.0.0.1")
        assert result["success"] is False

    def test_missing_proxy_config(self):
        with patch("tools.virustotal_tool.config") as mock_config:
            mock_config.PROXY_BASE_URL = ""
            mock_config.PROXY_INTERNAL_TOKEN = ""
            tool = VirusTotalTool()
            result = tool.check_ip("8.8.8.8")
            assert result["success"] is False
            assert "Proxy API" in result["error"]

    def test_successful_ip_check(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = _mock_vt_ip_response()

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            result = vt_tool.check_ip("8.8.8.8")

        assert result["success"] is True
        assert result["ip"] == "8.8.8.8"
        analysis = result["analysis"]
        assert analysis["country"] == "US"
        assert analysis["as_owner"] == "GOOGLE"
        assert analysis["scan_summary"]["malicious"] == 0

    def test_malicious_ip_check(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = _mock_vt_ip_malicious_response()

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            result = vt_tool.check_ip("185.220.101.1")

        assert result["success"] is True
        analysis = result["analysis"]
        assert analysis["scan_summary"]["malicious"] == 15
        verdict = analysis["security_verdict"]
        assert verdict["status"] in ("MALICIOUS", "SUSPICIOUS")

    def test_ip_not_found(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 404

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            result = vt_tool.check_ip("192.0.2.1")

        assert result["success"] is True
        assert result["analysis"] is None
        assert "not found" in result["message"]

    def test_ip_api_error(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 500
        mock_response.text = "Internal Server Error"

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            result = vt_tool.check_ip("8.8.8.8")

        assert result["success"] is False
        assert "500" in result["error"]

    def test_check_multiple_ips(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = _mock_vt_ip_response()

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            with patch("tools.virustotal_tool.time.sleep"):  # Skip rate limiting
                results = vt_tool.check_multiple_ips(["8.8.8.8", "1.1.1.1"])

        assert len(results) == 2
        assert results["8.8.8.8"]["success"] is True
        assert results["1.1.1.1"]["success"] is True


# ---------------------------------------------------------------------------
# Domain Reputation Tests
# ---------------------------------------------------------------------------

class TestCheckDomain:
    def test_invalid_domain_too_short(self, vt_tool):
        result = vt_tool.check_domain("ab")
        assert result["success"] is False
        assert "Invalid" in result["error"]

    def test_empty_domain(self, vt_tool):
        result = vt_tool.check_domain("")
        assert result["success"] is False

    def test_missing_proxy_config_domain(self):
        with patch("tools.virustotal_tool.config") as mock_config:
            mock_config.PROXY_BASE_URL = ""
            mock_config.PROXY_INTERNAL_TOKEN = ""
            tool = VirusTotalTool()
            result = tool.check_domain("example.com")
            assert result["success"] is False
            assert "Proxy API" in result["error"]

    def test_successful_domain_check(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = _mock_vt_domain_response()

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            result = vt_tool.check_domain("example.com")

        assert result["success"] is True
        assert result["domain"] == "example.com"
        analysis = result["analysis"]
        assert analysis["registrar"] == "GoDaddy"
        assert analysis["scan_summary"]["malicious"] == 0

    def test_malicious_domain_check(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = _mock_vt_domain_malicious_response()

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            result = vt_tool.check_domain("evil-phishing.xyz")

        assert result["success"] is True
        analysis = result["analysis"]
        assert analysis["scan_summary"]["malicious"] == 20
        verdict = analysis["security_verdict"]
        assert verdict["status"] == "MALICIOUS"

    def test_domain_not_found(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 404

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            result = vt_tool.check_domain("nonexistent-domain-xyz.test")

        assert result["success"] is True
        assert result["analysis"] is None
        assert "not found" in result["message"]

    def test_domain_api_error(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 502
        mock_response.text = "Bad Gateway"

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            result = vt_tool.check_domain("example.com")

        assert result["success"] is False
        assert "502" in result["error"]

    def test_check_multiple_domains(self, vt_tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = _mock_vt_domain_response()

        with patch.object(vt_tool, '_make_request_with_retry', return_value=mock_response):
            with patch("tools.virustotal_tool.time.sleep"):
                results = vt_tool.check_multiple_domains(["example.com", "test.org"])

        assert len(results) == 2
        assert results["example.com"]["success"] is True
        assert results["test.org"]["success"] is True


# ---------------------------------------------------------------------------
# Processing Helper Tests
# ---------------------------------------------------------------------------

class TestProcessIPAnalysis:
    def test_clean_ip(self, vt_tool):
        analysis = vt_tool._process_ip_analysis(_mock_vt_ip_response())
        assert analysis["ip"] == "8.8.8.8"
        assert analysis["country"] == "US"
        assert analysis["as_owner"] == "GOOGLE"
        assert analysis["asn"] == 15169
        assert analysis["scan_summary"]["malicious"] == 0
        assert analysis["security_verdict"]["status"] == "CLEAN"

    def test_malicious_ip(self, vt_tool):
        analysis = vt_tool._process_ip_analysis(_mock_vt_ip_malicious_response())
        assert analysis["scan_summary"]["malicious"] == 15
        assert analysis["threat_classification"]["risk_level"] in ("HIGH", "MEDIUM")
        assert analysis["security_verdict"]["status"] in ("MALICIOUS", "SUSPICIOUS")

    def test_empty_data(self, vt_tool):
        analysis = vt_tool._process_ip_analysis({"data": {"attributes": {}}})
        assert analysis["country"] == "Unknown"
        assert analysis["as_owner"] == "Unknown"

    def test_missing_data_key(self, vt_tool):
        analysis = vt_tool._process_ip_analysis({})
        assert analysis.get("country") == "Unknown" or analysis == {}


class TestProcessDomainAnalysis:
    def test_clean_domain(self, vt_tool):
        analysis = vt_tool._process_domain_analysis(_mock_vt_domain_response())
        assert analysis["domain"] == "example.com"
        assert analysis["registrar"] == "GoDaddy"
        assert analysis["scan_summary"]["malicious"] == 0
        assert analysis["security_verdict"]["status"] == "TRUSTED"

    def test_malicious_domain(self, vt_tool):
        analysis = vt_tool._process_domain_analysis(_mock_vt_domain_malicious_response())
        assert analysis["scan_summary"]["malicious"] == 20
        assert analysis["security_verdict"]["status"] == "MALICIOUS"

    def test_empty_data(self, vt_tool):
        analysis = vt_tool._process_domain_analysis({"data": {"attributes": {}}})
        assert analysis["registrar"] == "Unknown"

    def test_categories_preserved(self, vt_tool):
        analysis = vt_tool._process_domain_analysis(_mock_vt_domain_response())
        assert "Forcepoint ThreatSeeker" in analysis["categories"]


# ---------------------------------------------------------------------------
# Proxy Route Tests
# ---------------------------------------------------------------------------

class TestProxyRoutes:
    """Test the proxy API routes for IP and domain lookups."""

    def test_ip_route_exists(self):
        """Verify the IP route is registered."""
        from proxy_api.routes.virustotal import router
        paths = [r.path for r in router.routes]
        assert "/v1/virustotal/ip_addresses/{ip}" in paths

    def test_domain_route_exists(self):
        """Verify the domain route is registered."""
        from proxy_api.routes.virustotal import router
        paths = [r.path for r in router.routes]
        assert "/v1/virustotal/domains/{domain}" in paths

    def test_file_route_still_exists(self):
        """Verify the original file hash route is still there."""
        from proxy_api.routes.virustotal import router
        paths = [r.path for r in router.routes]
        assert "/v1/virustotal/files/{file_hash}" in paths


# ---------------------------------------------------------------------------
# LLM Summary Tests (agent-level)
# ---------------------------------------------------------------------------

class TestReputationSummaries:
    """Test the LLM summary methods in the research triage agent."""

    @pytest.fixture
    def agent(self):
        """Minimal agent setup for testing summary methods."""
        with patch("agents.research_triage_agent.ChatOpenAI"), \
             patch("agents.research_triage_agent.config") as mock_config:
            mock_config.PROXY_BASE_URL = "http://localhost:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.DEFAULT_TEMPERATURE = 0.7

            from agents.research_triage_agent import ResearchTriageAgent
            agent = ResearchTriageAgent.__new__(ResearchTriageAgent)
            agent.research_findings = {}
            return agent

    def test_ip_summary_empty(self, agent):
        result = agent._summarize_ip_reputation_for_llm({})
        assert "No IP" in result

    def test_ip_summary_with_results(self, agent):
        ip_results = {
            "8.8.8.8": {
                "success": True,
                "analysis": {
                    "reputation_score": 50,
                    "country": "US",
                    "as_owner": "GOOGLE",
                    "scan_summary": {"malicious": 0, "suspicious": 0},
                    "security_verdict": {"status": "TRUSTED"},
                },
            }
        }
        result = agent._summarize_ip_reputation_for_llm(ip_results)
        assert "8.8.8.8" in result
        assert "TRUSTED" in result
        assert "GOOGLE" in result

    def test_domain_summary_empty(self, agent):
        result = agent._summarize_domain_reputation_for_llm({})
        assert "No domain" in result

    def test_domain_summary_with_results(self, agent):
        domain_results = {
            "evil.xyz": {
                "success": True,
                "analysis": {
                    "reputation_score": -1500,
                    "registrar": "BadRegistrar",
                    "scan_summary": {"malicious": 20, "suspicious": 5},
                    "security_verdict": {"status": "MALICIOUS"},
                },
            }
        }
        result = agent._summarize_domain_reputation_for_llm(domain_results)
        assert "evil.xyz" in result
        assert "MALICIOUS" in result
        assert "20" in result


# ---------------------------------------------------------------------------
# IOC Enrichment Integration Tests
# ---------------------------------------------------------------------------

class TestEnrichIOCsReputation:
    """Test that _enrich_iocs uses VT reputation data when available."""

    @pytest.fixture
    def agent(self):
        with patch("agents.research_triage_agent.ChatOpenAI"), \
             patch("agents.research_triage_agent.config") as mock_config:
            mock_config.PROXY_BASE_URL = "http://localhost:9000"
            mock_config.PROXY_INTERNAL_TOKEN = "test-token"
            mock_config.DEFAULT_MODEL = "gpt-4o-mini"
            mock_config.DEFAULT_TEMPERATURE = 0.7

            from agents.research_triage_agent import ResearchTriageAgent
            agent = ResearchTriageAgent.__new__(ResearchTriageAgent)
            agent.research_findings = {}
            return agent

    def test_enrichment_with_ip_reputation(self, agent):
        agent.research_findings["ip_reputation_results"] = {
            "8.8.8.8": {
                "success": True,
                "analysis": {
                    "reputation_score": 50,
                    "country": "US",
                    "as_owner": "GOOGLE",
                    "scan_summary": {"malicious": 0, "suspicious": 0},
                    "security_verdict": {"status": "TRUSTED"},
                },
            }
        }
        agent.research_findings["domain_reputation_results"] = {}

        ticket_context = {"ip_addresses": ["8.8.8.8"], "domains": [], "file_hashes": []}
        enriched = agent._enrich_iocs(ticket_context)

        ip_entry = enriched["ip_addresses"][0]
        assert ip_entry["value"] == "8.8.8.8"
        assert ip_entry["verdict"] == "trusted"
        assert ip_entry["country"] == "US"
        assert ip_entry["enriched_via"] == "virustotal"

    def test_enrichment_without_reputation(self, agent):
        agent.research_findings["ip_reputation_results"] = {}
        agent.research_findings["domain_reputation_results"] = {}

        ticket_context = {"ip_addresses": ["10.0.0.1"], "domains": [], "file_hashes": []}
        enriched = agent._enrich_iocs(ticket_context)

        ip_entry = enriched["ip_addresses"][0]
        assert ip_entry["reputation"] == "unknown"
        assert ip_entry["enriched_via"] == "none"

    def test_enrichment_with_domain_reputation(self, agent):
        agent.research_findings["ip_reputation_results"] = {}
        agent.research_findings["domain_reputation_results"] = {
            "evil.xyz": {
                "success": True,
                "analysis": {
                    "reputation_score": -1500,
                    "registrar": "BadReg",
                    "scan_summary": {"malicious": 20, "suspicious": 5},
                    "security_verdict": {"status": "MALICIOUS"},
                },
            }
        }

        ticket_context = {"ip_addresses": [], "domains": ["evil.xyz"], "file_hashes": []}
        enriched = agent._enrich_iocs(ticket_context)

        dom_entry = enriched["domains"][0]
        assert dom_entry["value"] == "evil.xyz"
        assert dom_entry["verdict"] == "malicious"
        assert dom_entry["malicious_detections"] == 20
        assert dom_entry["enriched_via"] == "virustotal"

    def test_enrichment_summary_counts_malicious(self, agent):
        agent.research_findings["ip_reputation_results"] = {
            "1.2.3.4": {
                "success": True,
                "analysis": {
                    "security_verdict": {"status": "MALICIOUS"},
                    "scan_summary": {"malicious": 10, "suspicious": 0},
                    "reputation_score": -1000,
                    "country": "RU",
                    "as_owner": "BadHost",
                },
            }
        }
        agent.research_findings["domain_reputation_results"] = {}

        ticket_context = {"ip_addresses": ["1.2.3.4"], "domains": [], "file_hashes": []}
        enriched = agent._enrich_iocs(ticket_context)

        assert enriched["enrichment_summary"]["malicious_ips"] == 1
