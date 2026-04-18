"""
Unit tests for the Anomaly Detector.
"""

import sys
import os
import importlib.util
from datetime import datetime, timezone, timedelta

# Direct import of anomaly_detector module
src_dir = os.path.join(os.path.dirname(__file__), '..', 'src')
spec = importlib.util.spec_from_file_location(
    "anomaly_detector",
    os.path.join(src_dir, "analytics", "anomaly_detector.py")
)
anomaly_module = importlib.util.module_from_spec(spec)
sys.modules["anomaly_detector"] = anomaly_module
spec.loader.exec_module(anomaly_module)

import unittest
from anomaly_detector import (
    AnomalyDetector,
    AnomalyType,
    AnomalySeverity,
    Anomaly,
    AnomalyThresholds,
)


class TestAnomaly(unittest.TestCase):
    """Test cases for Anomaly dataclass."""

    def test_anomaly_creation(self):
        """Test creating an Anomaly object."""
        anomaly = Anomaly(
            anomaly_type=AnomalyType.VOLUME_SPIKE,
            severity=AnomalySeverity.HIGH,
            description="Test anomaly",
            metrics={"count": 100},
        )

        self.assertEqual(anomaly.anomaly_type, AnomalyType.VOLUME_SPIKE)
        self.assertEqual(anomaly.severity, AnomalySeverity.HIGH)
        self.assertEqual(anomaly.description, "Test anomaly")
        self.assertIsNotNone(anomaly.detected_at)

    def test_anomaly_to_dict(self):
        """Test converting Anomaly to dictionary."""
        anomaly = Anomaly(
            anomaly_type=AnomalyType.CLIENT_CONCENTRATION,
            severity=AnomalySeverity.MEDIUM,
            description="Client concentration detected",
            metrics={"concentration": 0.45},
            related_tickets=["T1", "T2"],
        )

        result = anomaly.to_dict()

        self.assertEqual(result["anomaly_type"], "client_concentration")
        self.assertEqual(result["severity"], "medium")
        self.assertEqual(result["metrics"]["concentration"], 0.45)
        self.assertEqual(len(result["related_tickets"]), 2)


class TestAnomalyType(unittest.TestCase):
    """Test AnomalyType enum."""

    def test_all_types_exist(self):
        """Test all expected anomaly types exist."""
        expected_types = [
            "volume_spike",
            "client_concentration",
            "time_of_day_anomaly",
            "severity_escalation",
            "repeated_iocs",
            "novel_threat_surge",
        ]

        for expected in expected_types:
            self.assertTrue(
                any(t.value == expected for t in AnomalyType),
                f"AnomalyType.{expected} should exist"
            )


class TestAnomalyThresholds(unittest.TestCase):
    """Test AnomalyThresholds configuration."""

    def test_default_thresholds(self):
        """Test default threshold values."""
        thresholds = AnomalyThresholds()

        self.assertEqual(thresholds.volume_spike_std_devs, 2.0)
        self.assertEqual(thresholds.client_concentration_threshold, 0.40)
        self.assertEqual(thresholds.repeated_ioc_threshold, 3)

    def test_custom_thresholds(self):
        """Test custom threshold values."""
        thresholds = AnomalyThresholds(
            volume_spike_multiplier=3.0,
            client_concentration_threshold=0.50,
        )

        self.assertEqual(thresholds.volume_spike_multiplier, 3.0)
        self.assertEqual(thresholds.client_concentration_threshold, 0.50)


class TestAnomalyDetector(unittest.TestCase):
    """Test cases for AnomalyDetector."""

    def setUp(self):
        """Set up test fixtures."""
        self.detector = AnomalyDetector()

    def test_record_ticket_basic(self):
        """Test recording a ticket."""
        anomalies = self.detector.record_ticket(
            ticket_id="T1",
            severity="high",
            client="Acme Corp",
            iocs=["192.168.1.1"],
        )

        # Should return list (possibly empty)
        self.assertIsInstance(anomalies, list)

    def test_repeated_iocs_detection(self):
        """Test detection of repeated IOCs."""
        # Record tickets with same IOC
        shared_ioc = "malicious.example.com"

        for i in range(5):
            self.detector.record_ticket(
                ticket_id=f"T{i}",
                severity="medium",
                client=f"Client{i}",
                iocs=[shared_ioc],
            )

        # Check for repeated IOC anomaly
        anomalies = self.detector.get_active_anomalies(
            anomaly_type=AnomalyType.REPEATED_IOCS
        )

        self.assertGreater(len(anomalies), 0)
        self.assertEqual(anomalies[0].anomaly_type, AnomalyType.REPEATED_IOCS)

    def test_client_concentration_detection(self):
        """Test detection of client concentration."""
        # Record many tickets from one client
        for i in range(8):
            self.detector.record_ticket(
                ticket_id=f"T{i}",
                severity="medium",
                client="Concentrated Client",
            )

        # Record few from others
        for i in range(2):
            self.detector.record_ticket(
                ticket_id=f"Other{i}",
                severity="low",
                client=f"Other{i}",
            )

        # Check for concentration anomaly
        anomalies = self.detector.get_active_anomalies(
            anomaly_type=AnomalyType.CLIENT_CONCENTRATION
        )

        # Should detect concentration (8/10 = 80% > 40% threshold)
        self.assertGreater(len(anomalies), 0)

    def test_severity_escalation_detection(self):
        """Test detection of severity escalation."""
        # Record many critical tickets
        for i in range(8):
            self.detector.record_ticket(
                ticket_id=f"Crit{i}",
                severity="critical",
            )

        # Record few others
        for i in range(2):
            self.detector.record_ticket(
                ticket_id=f"Low{i}",
                severity="low",
            )

        # Check for severity escalation
        anomalies = self.detector.get_active_anomalies(
            anomaly_type=AnomalyType.SEVERITY_ESCALATION
        )

        # Should detect escalation (80% critical > 30% threshold)
        self.assertGreater(len(anomalies), 0)

    def test_novel_threat_surge_detection(self):
        """Test detection of novel threat surge (high escalation)."""
        # Record many escalated tickets
        for i in range(8):
            self.detector.record_ticket(
                ticket_id=f"Esc{i}",
                severity="high",
                escalated=True,
            )

        # Record few non-escalated
        for i in range(2):
            self.detector.record_ticket(
                ticket_id=f"Normal{i}",
                severity="medium",
                escalated=False,
            )

        # Check for novel threat surge
        anomalies = self.detector.get_active_anomalies(
            anomaly_type=AnomalyType.NOVEL_THREAT_SURGE
        )

        # Should detect surge (80% escalation > 25% threshold)
        self.assertGreater(len(anomalies), 0)

    def test_get_active_anomalies_filtered(self):
        """Test filtering active anomalies."""
        # Create some anomalies
        for i in range(5):
            self.detector.record_ticket(
                ticket_id=f"T{i}",
                severity="critical",
                iocs=["same-ioc.com"],
            )

        # Get all anomalies
        all_anomalies = self.detector.get_active_anomalies()

        # Get only HIGH severity
        high_only = self.detector.get_active_anomalies(
            min_severity=AnomalySeverity.HIGH
        )

        # High should be subset or equal
        self.assertLessEqual(len(high_only), len(all_anomalies))

    def test_get_anomaly_summary(self):
        """Test getting anomaly summary."""
        # Record some tickets to generate anomalies
        for i in range(5):
            self.detector.record_ticket(
                ticket_id=f"T{i}",
                severity="high",
                iocs=["repeat-ioc.com"],
            )

        summary = self.detector.get_anomaly_summary()

        self.assertIn("total_24h", summary)
        self.assertIn("by_type", summary)
        self.assertIn("by_severity", summary)
        self.assertIn("active_anomalies", summary)

    def test_clear_old_anomalies(self):
        """Test clearing old anomalies."""
        # Record tickets to generate anomalies
        for i in range(5):
            self.detector.record_ticket(
                ticket_id=f"T{i}",
                severity="critical",
                iocs=["shared-ioc.com"],
            )

        # Should have anomalies
        initial_count = len(self.detector.get_active_anomalies())
        self.assertGreater(initial_count, 0)

        # Clear with 0 hours (clears all)
        cleared = self.detector.clear_old_anomalies(max_age_hours=0)

        # All should be cleared
        self.assertEqual(cleared, initial_count)
        self.assertEqual(len(self.detector.get_active_anomalies()), 0)

    def test_custom_thresholds(self):
        """Test using custom thresholds."""
        custom_thresholds = AnomalyThresholds(
            repeated_ioc_threshold=2,  # Lower threshold
        )
        detector = AnomalyDetector(thresholds=custom_thresholds)

        # Record just 2 tickets with same IOC
        detector.record_ticket("T1", "high", iocs=["test-ioc.com"])
        detector.record_ticket("T2", "high", iocs=["test-ioc.com"])

        # Should detect with lower threshold
        anomalies = detector.get_active_anomalies(
            anomaly_type=AnomalyType.REPEATED_IOCS
        )

        self.assertGreater(len(anomalies), 0)


class TestVolumeSpike(unittest.TestCase):
    """Test volume spike detection specifically."""

    def setUp(self):
        """Set up test fixtures."""
        self.detector = AnomalyDetector()

    def test_needs_sufficient_data(self):
        """Test that volume spike needs 24h of data."""
        # Record just a few tickets
        for i in range(3):
            self.detector.record_ticket(f"T{i}", "high")

        # Should not detect spike without baseline
        anomalies = self.detector.get_active_anomalies(
            anomaly_type=AnomalyType.VOLUME_SPIKE
        )

        self.assertEqual(len(anomalies), 0)

    def test_volume_spike_detected_with_baseline(self):
        """Test volume spike detection with sufficient baseline data."""
        detector = AnomalyDetector()
        now = datetime.now(timezone.utc)

        # Build a baseline: simulate 2 tickets per hour for 25 hours
        # by directly populating the hourly volumes structure
        for hours_ago in range(1, 26):
            hour_key = (now - timedelta(hours=hours_ago)).strftime("%Y-%m-%d-%H")
            detector._hourly_volumes[hour_key] = 2

        # Now inject a large spike in the current hour (10x baseline)
        for i in range(20):
            detector.record_ticket(f"SPIKE-{i}", "high")

        # Check for volume spike anomalies
        anomalies = detector.get_active_anomalies(
            anomaly_type=AnomalyType.VOLUME_SPIKE
        )

        # Should detect the spike (20 vs baseline of 2)
        self.assertGreater(len(anomalies), 0)


if __name__ == "__main__":
    unittest.main()
