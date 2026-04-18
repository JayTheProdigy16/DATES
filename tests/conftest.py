"""
Pytest configuration and shared fixtures for EVAA test suite.

This module provides:
- Common fixtures for mocking external services (Tavily, VirusTotal, Endpoint Central)
- Sample ticket data for testing
- Configuration overrides for test isolation
"""

import os
import sys
import pytest
from unittest.mock import Mock, patch, MagicMock
from typing import Dict, Any, List

# Add src to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))


# ============================================================================
# Environment Setup
# ============================================================================

@pytest.fixture(autouse=True)
def reset_triage_config():
    """Reset triage configuration before each test."""
    from core.triage_config import reload_config
    reload_config()
    yield
    reload_config()


@pytest.fixture
def mock_env_vars(monkeypatch):
    """Set up test environment variables."""
    monkeypatch.setenv("PROXY_BASE_URL", "http://test-proxy:9000")
    monkeypatch.setenv("PROXY_INTERNAL_TOKEN", "test-token")
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("OPENAI_API_BASE", "http://localhost:11434/v1")
    monkeypatch.setenv("USE_DYNAMODB", "false")


# ============================================================================
# Sample Ticket Data
# ============================================================================

@pytest.fixture
def sample_ticket_ransomware_dc() -> Dict[str, Any]:
    """Sample ransomware ticket on domain controller - should score HIGH."""
    return {
        "case_number": "INC-2024-001",
        "title": "Ransomware Activity Detected on Domain Controller DC01",
        "severity": "critical",
        "status": "new",
        "created": "2024-01-15T10:30:00Z",
        "details": """
        CrowdStrike Falcon detected ransomware-like behavior on domain controller DC01.
        Process: cmd.exe spawning vssadmin.exe to delete shadow copies.
        File hash: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4
        User context: DOMAIN\\admin_user
        Multiple encrypted files detected in C:\\Users\\Public
        Network connections to 185.234.72.91 observed.
        MITRE ATT&CK: T1486 (Data Encrypted for Impact)
        """,
        "defendify_link": "https://portal.defendify.com/incidents/123"
    }


@pytest.fixture
def sample_ticket_false_positive() -> Dict[str, Any]:
    """Sample low-severity ticket likely to be false positive."""
    return {
        "case_number": "INC-2024-002",
        "title": "Suspicious PowerShell Activity",
        "severity": "low",
        "status": "new",
        "created": "2024-01-15T14:00:00Z",
        "details": """
        Defendify detected PowerShell script execution on workstation WS-123.
        Script: Get-Process | Select-Object Name, CPU
        User: john.doe
        No network connections observed.
        Antivirus: No detections
        """,
        "defendify_link": "https://portal.defendify.com/incidents/456"
    }


@pytest.fixture
def sample_ticket_with_iocs() -> Dict[str, Any]:
    """Sample ticket with multiple IOCs for extraction testing."""
    return {
        "case_number": "INC-2024-003",
        "title": "Malware Infection on Production Database Server",
        "severity": "high",
        "status": "new",
        "created": "2024-01-16T08:00:00Z",
        "details": """
        Multiple indicators detected on production database server DB-PROD-01:

        File Hashes:
        - MD5: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4
        - SHA256: abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890

        Network IOCs:
        - IP: 192.168.1.100 (internal)
        - IP: 45.33.32.156 (external - suspicious)
        - Domain: evil-malware.com
        - Domain: updates.microsoft.com (legitimate)
        - Domain: c2.badactor.local (internal)

        CVEs:
        - CVE-2024-1234
        - CVE-2023-44487

        MITRE Techniques:
        - T1059 (Command and Scripting Interpreter)
        - T1071.001 (Web Protocols)
        """,
        "defendify_link": "https://portal.defendify.com/incidents/789"
    }


# ============================================================================
# Mock VirusTotal Responses
# ============================================================================

@pytest.fixture
def mock_vt_malicious_high_confidence() -> Dict[str, Any]:
    """VT response: high malicious detection (15/70 vendors)."""
    return {
        "success": True,
        "analysis": {
            "last_analysis_stats": {
                "malicious": 15,
                "suspicious": 5,
                "undetected": 45,
                "harmless": 5,
                "timeout": 0
            },
            "last_analysis_date": "2024-01-15",
            "reputation": -50
        }
    }


@pytest.fixture
def mock_vt_suspicious_low_vendors() -> Dict[str, Any]:
    """VT response: suspicious with few vendors (1/2) - low confidence."""
    return {
        "success": True,
        "analysis": {
            "last_analysis_stats": {
                "malicious": 1,
                "suspicious": 0,
                "undetected": 1,
                "harmless": 0,
                "timeout": 0
            },
            "last_analysis_date": "2024-01-15",
            "reputation": 0
        }
    }


@pytest.fixture
def mock_vt_clean() -> Dict[str, Any]:
    """VT response: clean file (0/60 vendors)."""
    return {
        "success": True,
        "analysis": {
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 55,
                "harmless": 5,
                "timeout": 0
            },
            "last_analysis_date": "2024-01-15",
            "reputation": 10
        }
    }


# ============================================================================
# Mock Web Search Responses
# ============================================================================

@pytest.fixture
def mock_tavily_threat_results() -> Dict[str, Any]:
    """Mock Tavily search results for threat intelligence."""
    return {
        "results": [
            {
                "title": "New Ransomware Campaign Targets Enterprise Networks",
                "url": "https://threatpost.com/ransomware-campaign-2024",
                "content": "A new ransomware variant has been observed targeting domain controllers using living-off-the-land techniques. The malware uses vssadmin to delete shadow copies before encrypting files. MITRE ATT&CK technique T1486.",
                "score": 0.95,
                "published_date": "2024-01-14"
            },
            {
                "title": "IOC Report: Ransomware Hash Analysis",
                "url": "https://virustotal.com/report/abc123",
                "content": "Hash a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4 identified as ransomware dropper. Associated with APT group. CVE-2024-1234 exploitation observed.",
                "score": 0.88,
                "published_date": "2024-01-13"
            }
        ]
    }


@pytest.fixture
def mock_tavily_empty_results() -> Dict[str, Any]:
    """Mock Tavily search with no results."""
    return {"results": []}


# ============================================================================
# Mock Device Enrichment Responses
# ============================================================================

@pytest.fixture
def mock_device_high_risk() -> Dict[str, Any]:
    """Mock Endpoint Central response: high-risk device."""
    return {
        "success": True,
        "device_found": True,
        "device_id": "12345",
        "ec_console_url": "https://ec.example.com",
        "device_info": {
            "hostname": "DC01",
            "os_name": "Windows Server 2019",
            "os_version": "10.0.17763",
            "logged_in_user": "DOMAIN\\admin_user",
            "last_contact": "2024-01-15T10:00:00Z",
            "agent_status": "offline",
            "ip_address": "10.0.1.50",
            "branch_office": "HQ",
            "patch_status": {
                "missing_critical": 5,
                "missing_security": 12,
                "compliance_status": "non-compliant",
            },
        },
        "security_posture": {
            "risk_level": "HIGH",
            "score": 25,
            "factors": [
                "Agent offline for 24+ hours",
                "Missing critical patches",
                "Outdated antivirus definitions"
            ],
            "recommendations": [
                "Apply 5 critical security patches immediately",
                "Verify endpoint management agent connectivity",
            ],
            "patch_compliance": "non-compliant",
        },
    }


@pytest.fixture
def mock_device_minimal_risk() -> Dict[str, Any]:
    """Mock Endpoint Central response: minimal-risk device."""
    return {
        "success": True,
        "device_found": True,
        "device_id": "67890",
        "ec_console_url": "https://ec.example.com",
        "device_info": {
            "hostname": "WS-123",
            "os_name": "Windows 11",
            "os_version": "10.0.22621",
            "logged_in_user": "john.doe",
            "last_contact": "2024-01-15T14:00:00Z",
            "agent_status": "online",
            "ip_address": "10.0.2.100",
            "branch_office": "Branch-East",
            "patch_status": {
                "missing_critical": 0,
                "missing_security": 0,
                "compliance_status": "compliant",
            },
        },
        "security_posture": {
            "risk_level": "MINIMAL",
            "score": 0,
            "factors": [],
            "recommendations": ["No immediate security concerns identified"],
            "patch_compliance": "compliant",
        },
    }


# ============================================================================
# Mock Service Classes
# ============================================================================

@pytest.fixture
def mock_web_search_tool():
    """Create a mock WebSearchTool that returns configured responses."""
    mock = MagicMock()
    mock.search_threat_intelligence.return_value = {
        "success": True,
        "results": [],
        "total_results": 0,
        "message": "Mock search"
    }
    mock.search_history = []
    return mock


@pytest.fixture
def mock_virustotal_tool():
    """Create a mock VirusTotalTool."""
    mock = MagicMock()
    mock.check_hash.return_value = {"success": True, "analysis": {}}
    mock.check_multiple_hashes.return_value = {}
    return mock


@pytest.fixture
def mock_database_tool():
    """Create a mock DatabaseTool."""
    mock = MagicMock()
    mock.store_virustotal_results.return_value = True
    mock.get_ticket.return_value = None
    return mock


@pytest.fixture
def mock_llm_response():
    """Create a mock LLM response."""
    mock_response = MagicMock()
    mock_response.content = '{"severity_score": 5, "urgency": "medium", "impact_summary": "Test", "business_impact": "medium", "recommended_actions": ["Action 1"]}'
    return mock_response
