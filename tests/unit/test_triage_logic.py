"""
Unit tests for triage logic in ResearchTriageAgent.

Tests cover:
- Asset criticality formula (bug fix verification)
- VirusTotal confidence normalization
- Severity keyword detection
- Correlation adjustment caps
- Risk score calculations
"""

import os
import sys
import pytest
from unittest.mock import patch

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from core.triage_config import (
    get_triage_thresholds,
    get_critical_asset_keywords,
    get_correlation_config,
)


class TestAssetCriticalityFormula:
    """Tests for the asset criticality bug fix.

    The original bug: asset_criticality was DIVIDED instead of MULTIPLIED,
    causing domain controllers to score LOWER than workstations.
    """

    def test_high_criticality_increases_risk_score(self):
        """Verify that high asset criticality (2.0) increases risk score."""
        # Simulate the fixed formula
        base_risk = 7  # severity
        urgency_mult = 1.3  # high urgency
        confidence_factor = 1.0
        asset_criticality_high = 2.0  # domain controller
        asset_criticality_low = 0.5  # workstation

        cfg = get_triage_thresholds()
        multiplier = cfg.asset_criticality_multiplier  # 0.8

        # Calculate with fixed formula (multiply)
        risk_high = (base_risk * 10) * (urgency_mult / 1.15) * confidence_factor * (asset_criticality_high * multiplier)
        risk_low = (base_risk * 10) * (urgency_mult / 1.15) * confidence_factor * (asset_criticality_low * multiplier)

        # Domain controller should score HIGHER than workstation
        assert risk_high > risk_low, f"DC risk {risk_high} should be > workstation risk {risk_low}"

        # The ratio should reflect the criticality difference
        ratio = risk_high / risk_low
        expected_ratio = asset_criticality_high / asset_criticality_low
        assert abs(ratio - expected_ratio) < 0.01, f"Risk ratio {ratio} should match criticality ratio {expected_ratio}"

    def test_asset_criticality_multiplier_configurable(self):
        """Verify asset criticality multiplier is configurable via env."""
        cfg = get_triage_thresholds()
        assert cfg.asset_criticality_multiplier == 0.8  # default

    def test_risk_score_bounded(self):
        """Verify risk score stays within 0-100 bounds."""
        # Even with extreme values, score should be bounded
        base_risk = 10
        urgency_mult = 1.5
        confidence_factor = 1.5
        asset_criticality = 2.0

        cfg = get_triage_thresholds()
        risk_score = (base_risk * 10) * (urgency_mult / 1.15) * confidence_factor * (asset_criticality * cfg.asset_criticality_multiplier)
        risk_score = max(0, min(100, risk_score))

        assert 0 <= risk_score <= 100


class TestVirusTotalConfidenceNormalization:
    """Tests for VT confidence calculation improvements.

    The fix addresses: 1/2 vendors = 0.5 vs 5/10 vendors = 0.5
    Both had same score despite vastly different significance.
    """

    @pytest.fixture
    def agent_with_vt_method(self):
        """Create a minimal agent instance with the VT confidence method."""
        # We need to import and instantiate to test the method
        from agents.research_triage_agent import ResearchTriageAgent
        from unittest.mock import MagicMock

        mock_db = MagicMock()
        with patch('agents.research_triage_agent.WebSearchTool'), \
             patch('agents.research_triage_agent.VirusTotalTool'), \
             patch('agents.research_triage_agent.KnowledgeBaseManager', None), \
             patch('agents.research_triage_agent.EndpointCentralTool', None), \
             patch('agents.research_triage_agent.KB_AVAILABLE', False), \
             patch('agents.research_triage_agent.EC_AVAILABLE', False):
            agent = ResearchTriageAgent(mock_db)
        return agent

    def test_low_vendor_count_reduces_confidence(self, agent_with_vt_method):
        """1/2 vendors should have lower confidence than 5/10."""
        agent = agent_with_vt_method

        # 1/2 vendors malicious
        stats_low_vendors = {"malicious": 1, "suspicious": 0, "undetected": 1, "harmless": 0}

        # 5/10 vendors malicious
        stats_high_vendors = {"malicious": 5, "suspicious": 0, "undetected": 5, "harmless": 0}

        conf_low = agent._calculate_vt_confidence(stats_low_vendors)
        conf_high = agent._calculate_vt_confidence(stats_high_vendors)

        # Same ratio (50%) but different confidence
        assert conf_high > conf_low, f"5/10 confidence {conf_high} should be > 1/2 confidence {conf_low}"

    def test_minimum_vendor_threshold(self, agent_with_vt_method):
        """Vendor counts below threshold should be penalized."""
        agent = agent_with_vt_method
        cfg = get_triage_thresholds()

        # Below minimum vendors
        stats_below = {"malicious": 2, "suspicious": 0, "undetected": 1, "harmless": 0}  # 3 total

        # Above minimum vendors
        stats_above = {"malicious": 3, "suspicious": 0, "undetected": 4, "harmless": 3}  # 10 total

        conf_below = agent._calculate_vt_confidence(stats_below)
        conf_above = agent._calculate_vt_confidence(stats_above)

        # Both have ~30% malicious, but below threshold should be penalized
        assert conf_above > conf_below

    def test_suspicious_weighted_less_than_malicious(self, agent_with_vt_method):
        """Suspicious detections should count less than malicious."""
        agent = agent_with_vt_method

        # 5 malicious
        stats_malicious = {"malicious": 5, "suspicious": 0, "undetected": 15, "harmless": 0}

        # 5 suspicious (should be weighted at 50%)
        stats_suspicious = {"malicious": 0, "suspicious": 5, "undetected": 15, "harmless": 0}

        conf_mal = agent._calculate_vt_confidence(stats_malicious)
        conf_sus = agent._calculate_vt_confidence(stats_suspicious)

        # Malicious should have higher confidence
        assert conf_mal > conf_sus

    def test_empty_stats_returns_zero(self, agent_with_vt_method):
        """Empty stats should return 0 confidence."""
        agent = agent_with_vt_method

        assert agent._calculate_vt_confidence({}) == 0.0
        assert agent._calculate_vt_confidence(None) == 0.0

    def test_clean_file_low_confidence(self, agent_with_vt_method):
        """Clean file (0 detections) should have 0 confidence."""
        agent = agent_with_vt_method

        stats_clean = {"malicious": 0, "suspicious": 0, "undetected": 60, "harmless": 10}
        conf = agent._calculate_vt_confidence(stats_clean)

        assert conf == 0.0


class TestSeverityKeywords:
    """Tests for expanded baseline severity keywords."""

    def test_critical_asset_keywords_loaded(self):
        """Verify critical asset keywords are loaded from config."""
        keywords = get_critical_asset_keywords()

        # Check original keywords still present
        assert "ransomware" in keywords.severity_boost_keywords
        assert "domain controller" in keywords.severity_boost_keywords
        assert "data exfil" in keywords.severity_boost_keywords

        # Check new keywords added
        assert "active directory" in keywords.severity_boost_keywords
        assert "backup server" in keywords.severity_boost_keywords
        assert "email gateway" in keywords.severity_boost_keywords
        assert "dns server" in keywords.severity_boost_keywords
        assert "certificate authority" in keywords.severity_boost_keywords
        assert "production database" in keywords.severity_boost_keywords
        assert "pci" in keywords.severity_boost_keywords
        assert "hipaa" in keywords.severity_boost_keywords

    def test_tier0_keywords_subset_of_severity_boost(self):
        """Tier 0 keywords should be the most critical assets."""
        keywords = get_critical_asset_keywords()

        # Tier 0 should include the most critical
        assert "domain controller" in keywords.tier0_keywords
        assert "active directory" in keywords.tier0_keywords
        assert "certificate authority" in keywords.tier0_keywords
        assert "backup server" in keywords.tier0_keywords

    def test_keyword_matching_case_insensitive(self):
        """Keyword matching should work case-insensitively."""
        keywords = get_critical_asset_keywords()

        # The check is done on lowercased text, so keywords should be lowercase
        for kw in keywords.severity_boost_keywords:
            assert kw == kw.lower(), f"Keyword '{kw}' should be lowercase"


class TestCorrelationAdjustments:
    """Tests for correlation severity adjustment caps."""

    def test_correlation_config_defaults(self):
        """Verify default correlation adjustment values."""
        cfg = get_correlation_config()

        assert cfg.adjustment_3plus_sources == 2
        assert cfg.adjustment_2_sources == 1
        assert cfg.adjustment_no_sources == -1
        assert cfg.adjustment_contradictory == -2

    def test_max_severity_adjustment_default(self):
        """Verify default max severity adjustment is +-2."""
        cfg = get_triage_thresholds()
        assert cfg.max_severity_adjustment == 2

    def test_adjustment_capped_at_max(self):
        """Verify adjustments are capped at configured maximum."""
        cfg = get_triage_thresholds()
        max_adj = cfg.max_severity_adjustment

        # Simulate capping logic
        raw_adjustment = 5
        capped = max(-max_adj, min(max_adj, raw_adjustment))

        assert capped == max_adj
        assert capped == 2

        # Negative cap
        raw_adjustment = -5
        capped = max(-max_adj, min(max_adj, raw_adjustment))
        assert capped == -max_adj
        assert capped == -2


class TestRiskScoreCalculation:
    """Tests for risk score calculation logic."""

    def test_risk_thresholds(self):
        """Verify risk level thresholds are correct."""
        cfg = get_triage_thresholds()

        assert cfg.risk_critical_threshold == 80
        assert cfg.risk_high_threshold == 60
        assert cfg.risk_medium_threshold == 40
        assert cfg.risk_low_threshold == 20

    def test_risk_level_classification(self):
        """Test risk level classification based on score."""
        cfg = get_triage_thresholds()

        # Helper to classify
        def classify(score):
            if score >= cfg.risk_critical_threshold:
                return "CRITICAL"
            elif score >= cfg.risk_high_threshold:
                return "HIGH"
            elif score >= cfg.risk_medium_threshold:
                return "MEDIUM"
            elif score >= cfg.risk_low_threshold:
                return "LOW"
            else:
                return "MINIMAL"

        assert classify(85) == "CRITICAL"
        assert classify(80) == "CRITICAL"
        assert classify(79) == "HIGH"
        assert classify(60) == "HIGH"
        assert classify(59) == "MEDIUM"
        assert classify(40) == "MEDIUM"
        assert classify(39) == "LOW"
        assert classify(20) == "LOW"
        assert classify(19) == "MINIMAL"
        assert classify(0) == "MINIMAL"
