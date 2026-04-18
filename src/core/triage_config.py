"""
Centralized configuration for triage and web search functionality.

This module provides dataclasses and configuration management for:
- Triage thresholds and severity adjustments
- Web search settings (retry, caching, relevance scoring)
- Critical asset keyword definitions
- Domain filtering rules

All values can be overridden via environment variables.
"""

import os
from dataclasses import dataclass, field
from typing import List, Set, FrozenSet


def _env_int(key: str, default: int) -> int:
    """Get integer from environment variable with default."""
    try:
        return int(os.environ.get(key, default))
    except ValueError:
        return default


def _env_float(key: str, default: float) -> float:
    """Get float from environment variable with default."""
    try:
        return float(os.environ.get(key, default))
    except ValueError:
        return default


def _env_bool(key: str, default: bool) -> bool:
    """Get boolean from environment variable with default."""
    val = os.environ.get(key, "").lower()
    if val in ("true", "1", "yes"):
        return True
    if val in ("false", "0", "no"):
        return False
    return default


@dataclass(frozen=True)
class TriageThresholds:
    """Configuration for triage severity and risk calculations."""

    # Maximum severity adjustment from correlation analysis (default ±2)
    max_severity_adjustment: int = field(
        default_factory=lambda: _env_int("TRIAGE_MAX_SEVERITY_ADJUSTMENT", 2)
    )

    # VirusTotal minimum vendor count for meaningful signal
    vt_minimum_vendors: int = field(
        default_factory=lambda: _env_int("TRIAGE_VT_MIN_VENDORS", 5)
    )

    # Risk score threshold for CRITICAL classification (0-100 scale)
    risk_critical_threshold: int = field(
        default_factory=lambda: _env_int("TRIAGE_RISK_CRITICAL", 80)
    )

    # Risk score threshold for HIGH classification
    risk_high_threshold: int = field(
        default_factory=lambda: _env_int("TRIAGE_RISK_HIGH", 60)
    )

    # Risk score threshold for MEDIUM classification
    risk_medium_threshold: int = field(
        default_factory=lambda: _env_int("TRIAGE_RISK_MEDIUM", 40)
    )

    # Risk score threshold for LOW classification
    risk_low_threshold: int = field(
        default_factory=lambda: _env_int("TRIAGE_RISK_LOW", 20)
    )

    # Suspicious VT detection weight relative to malicious (0.0-1.0)
    vt_suspicious_weight: float = field(
        default_factory=lambda: _env_float("TRIAGE_VT_SUSPICIOUS_WEIGHT", 0.5)
    )

    # Minimum severity when HIGH risk device + ANY indicator
    high_risk_device_min_severity: int = field(
        default_factory=lambda: _env_int("TRIAGE_HIGH_RISK_MIN_SEVERITY", 5)
    )

    # Minimum severity when HIGH risk device + strong evidence
    high_risk_device_strong_evidence_severity: int = field(
        default_factory=lambda: _env_int("TRIAGE_HIGH_RISK_STRONG_SEVERITY", 7)
    )

    # Asset criticality multiplier (replaces divide-by-1.25 bug)
    asset_criticality_multiplier: float = field(
        default_factory=lambda: _env_float("TRIAGE_ASSET_CRITICALITY_MULT", 0.8)
    )


@dataclass(frozen=True)
class WebSearchConfig:
    """Configuration for web search tool."""

    # Maximum retry attempts for failed requests
    max_retries: int = field(
        default_factory=lambda: _env_int("WEBSEARCH_MAX_RETRIES", 3)
    )

    # Cache TTL in seconds (default 15 minutes)
    cache_ttl_seconds: int = field(
        default_factory=lambda: _env_int("WEBSEARCH_CACHE_TTL", 900)
    )

    # Maximum cache entries
    cache_max_entries: int = field(
        default_factory=lambda: _env_int("WEBSEARCH_CACHE_MAX_ENTRIES", 100)
    )

    # Enable LLM-based relevance scoring
    llm_relevance_scoring: bool = field(
        default_factory=lambda: _env_bool("WEBSEARCH_LLM_RELEVANCE", False)
    )

    # Maximum search history entries (bounded)
    max_history_entries: int = field(
        default_factory=lambda: _env_int("WEBSEARCH_MAX_HISTORY", 100)
    )

    # Request timeout in seconds
    request_timeout: int = field(
        default_factory=lambda: _env_int("WEBSEARCH_TIMEOUT", 30)
    )

    # Base delay for exponential backoff (seconds)
    retry_base_delay: float = field(
        default_factory=lambda: _env_float("WEBSEARCH_RETRY_DELAY", 2.0)
    )


@dataclass(frozen=True)
class CriticalAssetKeywords:
    """Keywords that indicate critical asset involvement in tickets."""

    # Keywords that trigger severity boost (+1)
    severity_boost_keywords: FrozenSet[str] = frozenset([
        # Original keywords
        "ransomware",
        "domain controller",
        "data exfil",
        "data exfiltration",
        "crown jewel",
        # Added critical infrastructure keywords
        "active directory",
        "backup server",
        "email gateway",
        "mail server",
        "exchange server",
        "dns server",
        "certificate authority",
        "ca server",
        "pki",
        "production database",
        "prod db",
        "erp",
        "sap",
        "oracle financials",
        "pci",
        "pci-dss",
        "hipaa",
        "phi",
        "pii",
        "payment",
        "cardholder",
        "credit card",
        # Identity and access
        "privileged account",
        "admin account",
        "service account",
        "azure ad",
        "entra id",
        # Security infrastructure
        "siem",
        "edr",
        "firewall",
        "vpn concentrator",
        "jump host",
        "bastion",
    ])

    # Tier 0 keywords (most critical - max boost)
    tier0_keywords: FrozenSet[str] = frozenset([
        "domain controller",
        "active directory",
        "azure ad",
        "entra id",
        "certificate authority",
        "ca server",
        "pki",
        "vault",
        "secrets manager",
        "key management",
        "kms",
        "hsm",
        "backup server",
        "backup infrastructure",
        "disaster recovery",
        "dr site",
        "siem",
        "security operations",
        "edr console",
    ])


@dataclass(frozen=True)
class DomainFilterConfig:
    """Configuration for domain extraction and filtering."""

    # Internal/private domain suffixes to exclude
    internal_suffixes: FrozenSet[str] = frozenset([
        ".local",
        ".internal",
        ".corp",
        ".home",
        ".lan",
        ".localdomain",
        ".private",
        ".intranet",
    ])

    # Known-safe domains to skip (false positive reduction)
    safe_domains: FrozenSet[str] = frozenset([
        "microsoft.com",
        "windows.com",
        "windowsupdate.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "amazon.com",
        "amazonaws.com",
        "apple.com",
        "icloud.com",
        "cloudflare.com",
        "akamai.com",
        "akamaitechnologies.com",
        "office.com",
        "office365.com",
        "outlook.com",
        "live.com",
        "msn.com",
        "github.com",
        "githubusercontent.com",
        "gitlab.com",
        "mozilla.org",
        "mozilla.com",
        "ubuntu.com",
        "debian.org",
        "centos.org",
        "redhat.com",
    ])

    # Short TLDs that require subdomain for validity
    short_tlds_require_subdomain: FrozenSet[str] = frozenset([
        ".io",
        ".co",
        ".me",
        ".tv",
        ".cc",
        ".ws",
        ".to",
    ])

    # Minimum domain length (excluding TLD)
    min_domain_length: int = 3


@dataclass(frozen=True)
class CorrelationConfig:
    """Configuration for threat correlation adjustments."""

    # Severity adjustment for 3+ corroborating sources
    adjustment_3plus_sources: int = field(
        default_factory=lambda: _env_int("CORRELATION_ADJ_3PLUS", 2)
    )

    # Severity adjustment for 2 corroborating sources
    adjustment_2_sources: int = field(
        default_factory=lambda: _env_int("CORRELATION_ADJ_2", 1)
    )

    # Severity adjustment for no corroborating sources
    adjustment_no_sources: int = field(
        default_factory=lambda: _env_int("CORRELATION_ADJ_NONE", -1)
    )

    # Severity adjustment for contradictory evidence
    adjustment_contradictory: int = field(
        default_factory=lambda: _env_int("CORRELATION_ADJ_CONTRADICT", -2)
    )


@dataclass(frozen=True)
class SeverityFloors:
    """Minimum severity floors for critical threat indicators.

    These floors ensure that certain high-risk keywords always receive
    a minimum severity score, preventing dangerous under-triage of
    critical threats like ransomware or domain controller compromise.
    """

    # CRITICAL indicators - minimum severity 8
    critical_floor: int = field(
        default_factory=lambda: _env_int("SEVERITY_FLOOR_CRITICAL", 8)
    )
    critical_keywords: FrozenSet[str] = frozenset([
        "ransomware", "ransom", "lockbit", "blackcat", "conti", "ryuk",
        "domain controller compromised", "ad compromised", "active directory compromised",
        "data breach confirmed", "enterprise admin", "domain admin compromised"
    ])

    # HIGH indicators - minimum severity 6
    high_floor: int = field(
        default_factory=lambda: _env_int("SEVERITY_FLOOR_HIGH", 6)
    )
    high_keywords: FrozenSet[str] = frozenset([
        "lateral movement", "credential dump", "mimikatz", "cobalt strike",
        "c2 communication", "command and control", "backdoor installed",
        "rootkit", "privilege escalation confirmed", "data exfiltration"
    ])

    # MEDIUM indicators - minimum severity 4
    medium_floor: int = field(
        default_factory=lambda: _env_int("SEVERITY_FLOOR_MEDIUM", 4)
    )
    medium_keywords: FrozenSet[str] = frozenset([
        "malware", "trojan", "worm", "unauthorized access", "brute force",
        "suspicious process", "persistence mechanism"
    ])


# Singleton instances (cached at module load)
_triage_thresholds: TriageThresholds | None = None
_web_search_config: WebSearchConfig | None = None
_critical_asset_keywords: CriticalAssetKeywords | None = None
_domain_filter_config: DomainFilterConfig | None = None
_correlation_config: CorrelationConfig | None = None
_severity_floors: SeverityFloors | None = None


def get_triage_thresholds() -> TriageThresholds:
    """Get triage thresholds configuration (singleton)."""
    global _triage_thresholds
    if _triage_thresholds is None:
        _triage_thresholds = TriageThresholds()
    return _triage_thresholds


def get_web_search_config() -> WebSearchConfig:
    """Get web search configuration (singleton)."""
    global _web_search_config
    if _web_search_config is None:
        _web_search_config = WebSearchConfig()
    return _web_search_config


def get_critical_asset_keywords() -> CriticalAssetKeywords:
    """Get critical asset keywords configuration (singleton)."""
    global _critical_asset_keywords
    if _critical_asset_keywords is None:
        _critical_asset_keywords = CriticalAssetKeywords()
    return _critical_asset_keywords


def get_domain_filter_config() -> DomainFilterConfig:
    """Get domain filter configuration (singleton)."""
    global _domain_filter_config
    if _domain_filter_config is None:
        _domain_filter_config = DomainFilterConfig()
    return _domain_filter_config


def get_correlation_config() -> CorrelationConfig:
    """Get correlation configuration (singleton)."""
    global _correlation_config
    if _correlation_config is None:
        _correlation_config = CorrelationConfig()
    return _correlation_config


def get_severity_floors() -> SeverityFloors:
    """Get severity floors configuration (singleton)."""
    global _severity_floors
    if _severity_floors is None:
        _severity_floors = SeverityFloors()
    return _severity_floors


def reload_config() -> None:
    """Force reload of all configuration (useful for testing)."""
    global _triage_thresholds, _web_search_config, _critical_asset_keywords
    global _domain_filter_config, _correlation_config, _severity_floors
    _triage_thresholds = None
    _web_search_config = None
    _critical_asset_keywords = None
    _domain_filter_config = None
    _correlation_config = None
    _severity_floors = None
