"""
Unit tests for EndpointCentralTool.

Tests hostname extraction, security posture assessment, last_contact staleness
parsing, and enrichment orchestration WITHOUT hitting the real proxy API.
"""

import time
import pytest
from unittest.mock import patch, MagicMock

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from tools.endpoint_central_tool import EndpointCentralTool


# ============================================================================
# Hostname extraction
# ============================================================================

class TestExtractHostname:
    """Test hostname extraction from ticket text."""

    @pytest.fixture
    def tool(self):
        with patch("tools.endpoint_central_tool.config") as mock_cfg:
            mock_cfg.PROXY_BASE_URL = "http://localhost:9000"
            mock_cfg.PROXY_INTERNAL_TOKEN = "test-token"
            return EndpointCentralTool()

    def test_explicit_hostname_label(self, tool):
        ticket = {"title": "Alert", "details": "hostname: DC01-PROD", "description": "", "notes": ""}
        assert tool.extract_hostname_from_ticket(ticket) == "DC01-PROD"

    def test_affected_system_label(self, tool):
        ticket = {"title": "Alert", "details": "Affected system: SRV-WEB03", "description": "", "notes": ""}
        assert tool.extract_hostname_from_ticket(ticket) == "SRV-WEB03"

    def test_windows_desktop_format(self, tool):
        ticket = {"title": "Malware on DESKTOP-ABC1234", "details": "", "description": "", "notes": ""}
        assert tool.extract_hostname_from_ticket(ticket) == "DESKTOP-ABC1234"

    def test_windows_laptop_format(self, tool):
        ticket = {"title": "Alert", "details": "Source host LAPTOP-XY9876Z", "description": "", "notes": ""}
        assert tool.extract_hostname_from_ticket(ticket) == "LAPTOP-XY9876Z"

    def test_win_prefix(self, tool):
        ticket = {"title": "Alert on WIN-SERVER01", "details": "", "description": "", "notes": ""}
        assert tool.extract_hostname_from_ticket(ticket) == "WIN-SERVER01"

    def test_domain_backslash_format(self, tool):
        ticket = {"title": "Alert", "details": r"CORP\WORKSTATION05 logon failure", "description": "", "notes": ""}
        assert tool.extract_hostname_from_ticket(ticket) == "WORKSTATION05"

    def test_no_hostname_found(self, tool):
        ticket = {"title": "General alert", "details": "Something happened", "description": "", "notes": ""}
        assert tool.extract_hostname_from_ticket(ticket) is None

    def test_filters_false_positives(self, tool):
        ticket = {"title": "Alert for system", "details": "The system is down", "description": "", "notes": ""}
        # "system" alone should be filtered as a false positive
        result = tool.extract_hostname_from_ticket(ticket)
        assert result is None or result.lower() != "system"

    def test_ip_address_not_treated_as_hostname(self, tool):
        """IP addresses should not be returned as hostnames."""
        ticket = {"title": "Alert", "details": "Source: 192.168.1.100", "description": "", "notes": ""}
        result = tool.extract_hostname_from_ticket(ticket)
        assert result != "192.168.1.100"


# ============================================================================
# Security posture assessment
# ============================================================================

class TestAssessSecurityPosture:
    @pytest.fixture
    def tool(self):
        with patch("tools.endpoint_central_tool.config") as mock_cfg:
            mock_cfg.PROXY_BASE_URL = "http://localhost:9000"
            mock_cfg.PROXY_INTERNAL_TOKEN = "test-token"
            return EndpointCentralTool()

    def test_no_device_info(self, tool):
        result = tool.assess_security_posture(None)
        assert result["risk_level"] == "UNKNOWN"

    def test_empty_device_info(self, tool):
        # Empty dict is falsy-ish but passes the `not device_info` check as truthy
        # The method checks `if not device_info` which is False for {}, so it returns UNKNOWN
        result = tool.assess_security_posture({})
        assert result["risk_level"] == "UNKNOWN"

    def test_missing_critical_patches_high_risk(self, tool):
        device = {
            "patch_status": {"missing_critical": 2, "missing_security": 0},
            "agent_status": "online",
        }
        result = tool.assess_security_posture(device)
        assert result["risk_level"] == "HIGH"
        assert result["score"] >= 50

    def test_offline_agent_adds_risk(self, tool):
        device = {
            "patch_status": {"missing_critical": 0, "missing_security": 0},
            "agent_status": "offline",
        }
        result = tool.assess_security_posture(device)
        assert result["score"] >= 20
        assert any("agent" in f.lower() for f in result["factors"])

    def test_eol_os_high_risk(self, tool):
        device = {
            "os_name": "Windows 7 Enterprise",
            "patch_status": {"missing_critical": 0, "missing_security": 0},
        }
        result = tool.assess_security_posture(device)
        assert result["risk_level"] in ("HIGH", "MEDIUM")
        assert any("end-of-life" in f.lower() for f in result["factors"])

    def test_minimal_risk_clean_device(self, tool):
        device = {
            "os_name": "Windows 11 Enterprise",
            "os_version": "23H2",
            "agent_status": "online",
            "patch_status": {"missing_critical": 0, "missing_security": 0},
        }
        result = tool.assess_security_posture(device)
        assert result["risk_level"] == "MINIMAL"
        assert result["score"] == 0

    def test_score_capped_at_100(self, tool):
        device = {
            "os_name": "Windows XP",
            "agent_status": "disconnected",
            "patch_status": {"missing_critical": 5, "missing_security": 10},
        }
        result = tool.assess_security_posture(device)
        assert result["score"] <= 100

    def test_patch_compliance_field(self, tool):
        device = {
            "patch_status": {
                "missing_critical": 1,
                "missing_security": 0,
                "compliance_status": "non-compliant",
            },
        }
        result = tool.assess_security_posture(device)
        assert result["patch_compliance"] == "non-compliant"


# ============================================================================
# Last-contact staleness parsing
# ============================================================================

class TestDaysSinceContact:

    def test_iso_timestamp(self):
        # A date far in the past should return a large number of days
        result = EndpointCentralTool._days_since_contact("2020-01-01T00:00:00Z")
        assert result is not None
        assert result > 365

    def test_iso_date_only(self):
        result = EndpointCentralTool._days_since_contact("2020-06-15")
        assert result is not None
        assert result > 365

    def test_epoch_seconds(self):
        # 1 day ago
        one_day_ago = time.time() - 86400
        result = EndpointCentralTool._days_since_contact(str(one_day_ago))
        assert result is not None
        assert result in (0, 1)

    def test_epoch_milliseconds(self):
        # ManageEngine often returns milliseconds
        one_day_ago_ms = (time.time() - 86400) * 1000
        result = EndpointCentralTool._days_since_contact(str(one_day_ago_ms))
        assert result is not None
        assert result in (0, 1)

    def test_human_readable_days(self):
        result = EndpointCentralTool._days_since_contact("10 days ago")
        assert result == 10

    def test_human_readable_weeks(self):
        result = EndpointCentralTool._days_since_contact("2 weeks ago")
        assert result == 14

    def test_none_input(self):
        assert EndpointCentralTool._days_since_contact(None) is None

    def test_empty_string(self):
        assert EndpointCentralTool._days_since_contact("") is None

    def test_unparseable_string(self):
        assert EndpointCentralTool._days_since_contact("recently") is None

    def test_recent_timestamp(self):
        # A few seconds ago should return 0 days
        now_str = str(time.time())
        result = EndpointCentralTool._days_since_contact(now_str)
        assert result == 0


# ============================================================================
# Device lookup (mocked proxy)
# ============================================================================

class TestLookupDevice:
    @pytest.fixture
    def tool(self):
        with patch("tools.endpoint_central_tool.config") as mock_cfg:
            mock_cfg.PROXY_BASE_URL = "http://localhost:9000"
            mock_cfg.PROXY_INTERNAL_TOKEN = "test-token"
            return EndpointCentralTool()

    def test_no_proxy_configured(self):
        with patch("tools.endpoint_central_tool.config") as mock_cfg:
            mock_cfg.PROXY_BASE_URL = ""
            mock_cfg.PROXY_INTERNAL_TOKEN = ""
            tool = EndpointCentralTool()
            result = tool.lookup_device("DC01")
            assert result["success"] is False
            assert "not configured" in result["error"].lower()

    def test_successful_lookup(self, tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "success": True,
            "hostname": "DC01",
            "device_id": "12345",
            "device_info": {
                "hostname": "DC01",
                "os_name": "Windows Server 2022",
                "agent_status": "online",
            },
        }

        with patch.object(tool, "_make_request_with_retry", return_value=mock_response):
            result = tool.lookup_device("DC01")
            assert result["success"] is True
            assert result["device_id"] == "12345"

    def test_caches_results(self, tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "success": True,
            "hostname": "DC01",
            "device_id": "12345",
            "device_info": {"hostname": "DC01"},
        }

        with patch.object(tool, "_make_request_with_retry", return_value=mock_response) as mock_req:
            tool.lookup_device("DC01")
            tool.lookup_device("DC01")
            # Second call should hit cache
            assert mock_req.call_count == 1

    def test_cache_cleared(self, tool):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "success": True,
            "hostname": "DC01",
            "device_id": "12345",
            "device_info": {"hostname": "DC01"},
        }

        with patch.object(tool, "_make_request_with_retry", return_value=mock_response) as mock_req:
            tool.lookup_device("DC01")
            tool.clear_cache()
            tool.lookup_device("DC01")
            assert mock_req.call_count == 2


# ============================================================================
# Enrichment orchestration
# ============================================================================

class TestEnrichTicket:
    @pytest.fixture
    def tool(self):
        with patch("tools.endpoint_central_tool.config") as mock_cfg:
            mock_cfg.PROXY_BASE_URL = "http://localhost:9000"
            mock_cfg.PROXY_INTERNAL_TOKEN = "test-token"
            return EndpointCentralTool()

    def test_no_hostname_in_ticket(self, tool):
        ticket = {"title": "Generic alert", "details": "Something happened"}
        result = tool.enrich_ticket_with_device_context(ticket)
        assert result["success"] is False
        assert "No hostname" in result["enrichment_summary"]

    def test_successful_enrichment(self, tool):
        ticket = {"title": "Malware on DESKTOP-ABC123", "details": "Alert fired"}
        mock_lookup = {
            "success": True,
            "device_id": "99",
            "ec_console_url": "https://ec.example.com",
            "device_info": {
                "hostname": "DESKTOP-ABC123",
                "os_name": "Windows 11",
                "agent_status": "online",
                "logged_in_user": "jdoe",
                "ip_address": "10.0.0.5",
                "branch_office": "Main Office",
                "patch_status": {"missing_critical": 0, "missing_security": 0, "compliance_status": "compliant"},
            },
        }
        with patch.object(tool, "lookup_device", return_value=mock_lookup):
            result = tool.enrich_ticket_with_device_context(ticket)
            assert result["success"] is True
            assert result["device_found"] is True
            assert result["device_id"] == "99"
            assert result["ec_console_url"] == "https://ec.example.com"
            assert result["security_posture"]["risk_level"] in ("MINIMAL", "LOW", "MEDIUM", "HIGH")
            assert "DESKTOP-ABC123" in result["enrichment_summary"]

    def test_device_not_found(self, tool):
        ticket = {"title": "Alert on DESKTOP-ZZZZZZ", "details": ""}
        mock_lookup = {
            "success": True,
            "device_id": None,
            "device_info": None,
        }
        with patch.object(tool, "lookup_device", return_value=mock_lookup):
            result = tool.enrich_ticket_with_device_context(ticket)
            assert result["device_found"] is False

    def test_enrichment_includes_software_request(self, tool):
        """Verify that enrich_ticket_with_device_context passes include_software=True."""
        ticket = {"title": "Alert on DESKTOP-ABC123", "details": ""}
        mock_lookup = {
            "success": True,
            "device_id": "99",
            "device_info": {
                "hostname": "DESKTOP-ABC123",
                "os_name": "Windows 11",
                "patch_status": {},
            },
        }
        with patch.object(tool, "lookup_device", return_value=mock_lookup) as mock_fn:
            tool.enrich_ticket_with_device_context(ticket)
            mock_fn.assert_called_once_with("DESKTOP-ABC123", include_software=True)
