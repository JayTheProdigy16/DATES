"""
Unit tests for the Decision Engine.
"""

import sys
import os
import importlib.util

# Direct import of decision_engine module to avoid __init__.py chain
src_dir = os.path.join(os.path.dirname(__file__), '..', 'src')
spec = importlib.util.spec_from_file_location(
    "decision_engine",
    os.path.join(src_dir, "agents", "decision_engine.py")
)
decision_engine_module = importlib.util.module_from_spec(spec)
sys.modules["decision_engine"] = decision_engine_module
spec.loader.exec_module(decision_engine_module)

import unittest
from decision_engine import (
    DecisionEngine,
    Recommendation,
    RecommendationTier,
    ThreatType,
    ActionType,
    TIER_THRESHOLDS,
    ACTION_MAPPINGS,
)


class TestDecisionEngine(unittest.TestCase):
    """Test cases for DecisionEngine."""

    def setUp(self):
        """Set up test fixtures."""
        self.engine = DecisionEngine()

        # Sample ticket
        self.sample_ticket = {
            "case_number": "DEF-2024-001",
            "title": "Ransomware detected on WORKSTATION-PC01",
            "severity": "critical",
            "status": "pending",
            "details": "Lockbit ransomware hash detected: a4f2b3c1d2e3f4a5b6c7d8e9f0a1b2c3",
            "description": "CrowdStrike detected ransomware activity on endpoint WORKSTATION-PC01",
        }

        # Sample triage results
        self.sample_triage = {
            "severity_score": 9,
            "urgency": "immediate",
            "recommended_actions": ["Isolate endpoint", "Block hash"],
            "impact_assessment": 8,
            "business_impact": 9,
            "mitre_techniques": [
                {"technique_id": "T1486", "technique_name": "Data Encrypted for Impact", "confidence": 0.95}
            ],
        }

        # Sample threat intelligence
        self.sample_threat_intel = {
            "ioc_analysis": {
                "a4f2b3c1d2e3f4a5b6c7d8e9f0a1b2c3": [
                    {"title": "VirusTotal Report", "url": "https://virustotal.com/..."}
                ]
            },
            "aggregated_intelligence": "Known Lockbit ransomware variant",
        }

    def test_threat_type_classification_ransomware(self):
        """Test ransomware threat classification."""
        threat_type = self.engine._classify_threat_type(
            self.sample_ticket,
            self.sample_triage,
            self.sample_threat_intel,
        )
        self.assertEqual(threat_type, ThreatType.RANSOMWARE)

    def test_threat_type_classification_phishing(self):
        """Test phishing threat classification."""
        phishing_ticket = {
            "title": "Phishing email detected",
            "details": "Suspicious email with credential harvesting link",
            "description": "User reported phishing attempt",
            "severity": "medium",
        }
        threat_type = self.engine._classify_threat_type(
            phishing_ticket, {}, None
        )
        self.assertEqual(threat_type, ThreatType.PHISHING)

    def test_threat_type_classification_unknown(self):
        """Test unknown threat classification."""
        unknown_ticket = {
            "title": "Generic security alert",
            "details": "Some activity detected",
            "description": "",
            "severity": "low",
        }
        threat_type = self.engine._classify_threat_type(
            unknown_ticket, {}, None
        )
        self.assertEqual(threat_type, ThreatType.UNKNOWN)

    def test_confidence_calculation(self):
        """Test confidence score calculation."""
        # High confidence with full data
        confidence = self.engine._calculate_confidence(
            self.sample_triage,
            self.sample_threat_intel,
        )
        self.assertGreaterEqual(confidence, 70)
        self.assertLessEqual(confidence, 100)

        # Low confidence with minimal data
        low_confidence = self.engine._calculate_confidence({}, None)
        self.assertLess(low_confidence, confidence)

    def test_risk_score_calculation(self):
        """Test risk score calculation."""
        risk_score = self.engine._calculate_risk_score(
            self.sample_ticket,
            self.sample_triage,
            self.sample_threat_intel,
        )
        # Critical ticket should have high risk
        self.assertGreaterEqual(risk_score, 70)

        # Low severity ticket
        low_ticket = {"severity": "low"}
        low_risk = self.engine._calculate_risk_score(low_ticket, {}, None)
        self.assertLess(low_risk, risk_score)

    def test_tier_determination_auto_recommend(self):
        """Test AUTO_RECOMMEND tier for high confidence, low risk."""
        tier = self.engine._determine_tier(confidence=97, risk_score=25)
        self.assertEqual(tier, RecommendationTier.AUTO_RECOMMEND)

    def test_tier_determination_strong_recommend(self):
        """Test STRONG_RECOMMEND tier."""
        tier = self.engine._determine_tier(confidence=80, risk_score=50)
        self.assertEqual(tier, RecommendationTier.STRONG_RECOMMEND)

    def test_tier_determination_escalate(self):
        """Test ESCALATE tier for low confidence or high risk."""
        # Low confidence
        tier = self.engine._determine_tier(confidence=30, risk_score=20)
        self.assertEqual(tier, RecommendationTier.ESCALATE)

        # High risk
        tier = self.engine._determine_tier(confidence=90, risk_score=90)
        self.assertEqual(tier, RecommendationTier.ESCALATE)

    def test_action_selection_ransomware(self):
        """Test action selection for ransomware."""
        primary, alternatives = self.engine._select_actions(
            ThreatType.RANSOMWARE,
            RecommendationTier.STRONG_RECOMMEND,
            self.sample_triage,
        )
        self.assertEqual(primary, ActionType.ISOLATE_ENDPOINT)
        self.assertIn(ActionType.BLOCK_HASH, alternatives)

    def test_action_selection_phishing(self):
        """Test action selection for phishing."""
        primary, alternatives = self.engine._select_actions(
            ThreatType.PHISHING,
            RecommendationTier.SUGGEST,
            {},
        )
        self.assertEqual(primary, ActionType.QUARANTINE_EMAIL)
        self.assertIn(ActionType.BLOCK_SENDER, alternatives)

    def test_target_determination_hostname(self):
        """Test target extraction from ticket."""
        target = self.engine._determine_target(
            self.sample_ticket,
            self.sample_triage,
            None,
            ActionType.ISOLATE_ENDPOINT,
        )
        self.assertIn("WORKSTATION-PC01", target)

    def test_target_determination_from_device_context(self):
        """Test target extraction from device context."""
        device_context = {
            "device_found": True,
            "device_info": {
                "hostname": "CORP-WKS-001",
                "device_id": "12345",
            }
        }
        target = self.engine._determine_target(
            {"title": "Alert", "details": "", "description": ""},
            {},
            device_context,
            ActionType.ISOLATE_ENDPOINT,
        )
        self.assertEqual(target, "CORP-WKS-001")

    def test_evidence_links_curation(self):
        """Test evidence links are curated to max 5."""
        links = self.engine._curate_evidence_links(
            {"defendify_link": "https://defendify.com/ticket/123"},
            {"enriched_iocs": {"cves": ["CVE-2024-1234"]}},
            self.sample_threat_intel,
            {"device_found": True, "device_info": {"device_id": "123", "hostname": "TEST"}},
        )
        self.assertLessEqual(len(links), 5)
        # Should include Defendify link
        self.assertTrue(any("defendify" in l.get("url", "").lower() for l in links))

    def test_routing_critical_severity(self):
        """Test routing for critical severity."""
        routing = self.engine._determine_routing(
            {"severity": "critical"},
            RecommendationTier.STRONG_RECOMMEND,
            risk_score=85,
        )
        self.assertIn("teams", routing["channels"])
        self.assertEqual(routing["urgency"], "critical")
        self.assertTrue(routing["teams_mention"])

    def test_routing_low_severity(self):
        """Test routing for low severity."""
        routing = self.engine._determine_routing(
            {"severity": "low"},
            RecommendationTier.AUTO_RECOMMEND,
            risk_score=20,
        )
        self.assertIn("ticket", routing["channels"])
        self.assertEqual(routing["urgency"], "low")

    def test_full_decision_flow(self):
        """Test full decision making flow."""
        recommendation = self.engine.make_decision(
            ticket=self.sample_ticket,
            triage_results=self.sample_triage,
            threat_intelligence=self.sample_threat_intel,
            device_context=None,
        )

        # Verify recommendation structure
        self.assertIsInstance(recommendation, Recommendation)
        self.assertEqual(recommendation.ticket_id, "DEF-2024-001")
        self.assertEqual(recommendation.threat_type, ThreatType.RANSOMWARE)
        self.assertEqual(recommendation.action, ActionType.ISOLATE_ENDPOINT)

        # Verify confidence and risk are reasonable
        self.assertGreater(recommendation.confidence, 50)
        self.assertGreater(recommendation.risk_score, 50)

        # Verify to_dict works
        rec_dict = recommendation.to_dict()
        self.assertEqual(rec_dict["ticket_id"], "DEF-2024-001")
        self.assertEqual(rec_dict["action"], "isolate_endpoint")

    def test_message_formatting_teams(self):
        """Test message formatting for Teams."""
        recommendation = self.engine.make_decision(
            ticket=self.sample_ticket,
            triage_results=self.sample_triage,
            threat_intelligence=self.sample_threat_intel,
        )

        message = self.engine.format_message(recommendation, format_type="teams")
        self.assertIn("Recommended Action", message)
        self.assertIn("Confidence", message)
        self.assertIn("Risk Score", message)

    def test_message_formatting_email(self):
        """Test message formatting for email."""
        recommendation = self.engine.make_decision(
            ticket=self.sample_ticket,
            triage_results=self.sample_triage,
            threat_intelligence=self.sample_threat_intel,
        )

        message = self.engine.format_message(recommendation, format_type="email")
        self.assertIn("Recommended Action", message)
        self.assertIn("DEF-2024-001", message)


class TestRecommendationTierThresholds(unittest.TestCase):
    """Test tier threshold configuration."""

    def test_thresholds_are_ordered(self):
        """Test that thresholds are properly ordered."""
        auto = TIER_THRESHOLDS[RecommendationTier.AUTO_RECOMMEND]
        strong = TIER_THRESHOLDS[RecommendationTier.STRONG_RECOMMEND]
        suggest = TIER_THRESHOLDS[RecommendationTier.SUGGEST]

        # More restrictive tiers should have higher confidence requirements
        self.assertGreater(auto["min_confidence"], strong["min_confidence"])
        self.assertGreater(strong["min_confidence"], suggest["min_confidence"])

        # More restrictive tiers should have lower risk tolerance
        self.assertLess(auto["max_risk"], strong["max_risk"])
        self.assertLess(strong["max_risk"], suggest["max_risk"])


class TestActionMappings(unittest.TestCase):
    """Test action mapping configuration."""

    def test_all_threat_types_have_mappings(self):
        """Test that all threat types have action mappings."""
        for threat_type in ThreatType:
            self.assertIn(threat_type, ACTION_MAPPINGS)
            self.assertIn("primary", ACTION_MAPPINGS[threat_type])
            self.assertIn("fallback", ACTION_MAPPINGS[threat_type])

    def test_primary_fallback_are_different(self):
        """Test that primary and fallback actions are different."""
        for threat_type, mapping in ACTION_MAPPINGS.items():
            self.assertNotEqual(
                mapping["primary"],
                mapping["fallback"],
                f"Primary and fallback should differ for {threat_type}"
            )


if __name__ == "__main__":
    unittest.main()
