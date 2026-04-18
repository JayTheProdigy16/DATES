"""
Unit tests for the Metrics Collector.
"""

import sys
import os
import importlib.util

# Direct import of metrics_collector module
src_dir = os.path.join(os.path.dirname(__file__), '..', 'src')
spec = importlib.util.spec_from_file_location(
    "metrics_collector",
    os.path.join(src_dir, "analytics", "metrics_collector.py")
)
metrics_module = importlib.util.module_from_spec(spec)
sys.modules["metrics_collector"] = metrics_module
spec.loader.exec_module(metrics_module)

import unittest
from metrics_collector import (
    MetricsCollector,
    MetricType,
    Metric,
)


class TestMetric(unittest.TestCase):
    """Test cases for Metric dataclass."""

    def test_metric_creation(self):
        """Test creating a Metric object."""
        metric = Metric(
            metric_name="test_metric",
            metric_value=42.5,
            dimensions={"severity": "high"},
        )

        self.assertEqual(metric.metric_name, "test_metric")
        self.assertEqual(metric.metric_value, 42.5)
        self.assertEqual(metric.dimensions["severity"], "high")
        self.assertIsNotNone(metric.recorded_at)

    def test_metric_to_dict(self):
        """Test converting Metric to dictionary."""
        metric = Metric(
            metric_name="test_metric",
            metric_value=10.0,
            dimensions={"channel": "teams"},
            ttl=86400,
        )

        result = metric.to_dict()

        self.assertEqual(result["metric_name"], "test_metric")
        self.assertEqual(result["metric_value"], 10.0)
        self.assertEqual(result["dimensions"]["channel"], "teams")
        self.assertEqual(result["ttl"], 86400)


class TestMetricType(unittest.TestCase):
    """Test MetricType enum."""

    def test_all_types_exist(self):
        """Test all expected metric types exist."""
        expected_types = [
            "ticket_processed",
            "ticket_volume",
            "triage_time",
            "analysis_time",
            "recommendation_made",
            "auto_recommend",
            "escalation",
            "alert_sent",
            "alert_failed",
            "feedback_received",
            "feedback_accepted",
            "feedback_rejected",
            "sla_met",
            "sla_breached",
            "anomaly_detected",
            "campaign_detected",
        ]

        for expected in expected_types:
            self.assertTrue(
                any(t.value == expected for t in MetricType),
                f"MetricType.{expected} should exist"
            )


class TestMetricsCollector(unittest.TestCase):
    """Test cases for MetricsCollector."""

    def setUp(self):
        """Set up test fixtures."""
        self.collector = MetricsCollector(db_manager=None)

    def tearDown(self):
        """Clean up after tests."""
        self.collector.clear_cache()

    def test_record_metric(self):
        """Test recording a basic metric."""
        metric = self.collector.record(
            MetricType.TICKET_PROCESSED,
            value=1.0,
            dimensions={"severity": "high"},
        )

        self.assertEqual(metric.metric_name, "ticket_processed")
        self.assertEqual(metric.metric_value, 1.0)
        self.assertEqual(metric.dimensions["severity"], "high")

    def test_record_with_default_value(self):
        """Test recording with default value (1.0)."""
        metric = self.collector.record(MetricType.ESCALATION)

        self.assertEqual(metric.metric_value, 1.0)

    def test_get_total(self):
        """Test getting total for a metric."""
        self.collector.record(MetricType.TICKET_PROCESSED)
        self.collector.record(MetricType.TICKET_PROCESSED)
        self.collector.record(MetricType.TICKET_PROCESSED)

        total = self.collector.get_total(MetricType.TICKET_PROCESSED)

        self.assertEqual(total, 3.0)

    def test_get_by_dimension(self):
        """Test getting metric breakdown by dimension."""
        self.collector.record(MetricType.TICKET_VOLUME, 1.0, {"severity": "high"})
        self.collector.record(MetricType.TICKET_VOLUME, 1.0, {"severity": "high"})
        self.collector.record(MetricType.TICKET_VOLUME, 1.0, {"severity": "medium"})
        self.collector.record(MetricType.TICKET_VOLUME, 1.0, {"severity": "low"})

        by_severity = self.collector.get_by_dimension(MetricType.TICKET_VOLUME, "severity")

        self.assertEqual(by_severity["high"], 2.0)
        self.assertEqual(by_severity["medium"], 1.0)
        self.assertEqual(by_severity["low"], 1.0)

    def test_record_ticket_processed(self):
        """Test the convenience method for recording ticket processing."""
        self.collector.record_ticket_processed(
            ticket_id="DEF-2024-001",
            severity="critical",
            analysis_time_seconds=45.5,
            escalation_tier="tier_2",
            client="Acme Corp",
        )

        # Check that multiple metrics were recorded
        self.assertGreater(self.collector.get_total(MetricType.TICKET_PROCESSED), 0)
        self.assertGreater(self.collector.get_total(MetricType.ANALYSIS_TIME), 0)
        self.assertGreater(self.collector.get_total(MetricType.ESCALATION), 0)

    def test_record_recommendation(self):
        """Test recording recommendation metrics."""
        self.collector.record_recommendation(
            ticket_id="DEF-2024-002",
            tier="auto_recommend",
            action="isolate_endpoint",
            threat_type="ransomware",
            confidence=95.5,
        )

        self.assertGreater(self.collector.get_total(MetricType.RECOMMENDATION_MADE), 0)
        self.assertGreater(self.collector.get_total(MetricType.AUTO_RECOMMEND), 0)

    def test_record_alert(self):
        """Test recording alert metrics."""
        self.collector.record_alert(
            ticket_id="DEF-2024-003",
            channel="teams",
            success=True,
            severity="high",
        )
        self.collector.record_alert(
            ticket_id="DEF-2024-004",
            channel="email",
            success=False,
            severity="medium",
        )

        self.assertEqual(self.collector.get_total(MetricType.ALERT_SENT), 1.0)
        self.assertEqual(self.collector.get_total(MetricType.ALERT_FAILED), 1.0)

    def test_record_feedback(self):
        """Test recording feedback metrics."""
        self.collector.record_feedback("T1", "accepted")
        self.collector.record_feedback("T2", "accepted")
        self.collector.record_feedback("T3", "rejected")

        self.assertEqual(self.collector.get_total(MetricType.FEEDBACK_RECEIVED), 3.0)
        self.assertEqual(self.collector.get_total(MetricType.FEEDBACK_ACCEPTED), 2.0)
        self.assertEqual(self.collector.get_total(MetricType.FEEDBACK_REJECTED), 1.0)

    def test_get_daily_totals(self):
        """Test getting daily totals."""
        # Record some metrics
        self.collector.record(MetricType.TICKET_PROCESSED)
        self.collector.record(MetricType.TICKET_PROCESSED)

        daily = self.collector.get_daily_totals(MetricType.TICKET_PROCESSED, days=7)

        # Should have today's date with value of 2
        self.assertEqual(len(daily), 7)

        from datetime import datetime, timezone
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self.assertEqual(daily.get(today, 0), 2.0)

    def test_get_operations_summary(self):
        """Test getting operations summary."""
        # Record some data
        self.collector.record_ticket_processed("T1", "high", 30.0)
        self.collector.record_ticket_processed("T2", "medium", 45.0)
        self.collector.record_ticket_processed("T3", "critical", 20.0, "tier_2")

        summary = self.collector.get_operations_summary()

        self.assertEqual(summary["total_tickets_processed"], 3.0)
        self.assertIn("by_severity", summary)
        self.assertIn("avg_analysis_time_seconds", summary)

    def test_get_accuracy_summary(self):
        """Test getting accuracy summary."""
        # Record recommendations and feedback
        self.collector.record_recommendation("T1", "auto_recommend", "action1", "malware", 95)
        self.collector.record_recommendation("T2", "strong_recommend", "action2", "phishing", 80)
        self.collector.record_feedback("T1", "accepted")
        self.collector.record_feedback("T2", "rejected")

        summary = self.collector.get_accuracy_summary()

        self.assertEqual(summary["total_feedback"], 2.0)
        self.assertAlmostEqual(summary["acceptance_rate"], 0.5)

    def test_get_efficiency_summary(self):
        """Test getting efficiency summary."""
        self.collector.record_ticket_processed("T1", "high", 30.0)
        self.collector.record_recommendation("T1", "auto_recommend", "a1", "malware", 95)

        summary = self.collector.get_efficiency_summary()

        self.assertIn("tickets_per_day", summary)
        self.assertIn("auto_recommend_count", summary)
        self.assertIn("estimated_hours_saved", summary)

    def test_clear_cache(self):
        """Test clearing the cache."""
        self.collector.record(MetricType.TICKET_PROCESSED)
        self.collector.record(MetricType.ESCALATION)

        self.assertGreater(len(self.collector._metrics_cache), 0)

        self.collector.clear_cache()

        self.assertEqual(len(self.collector._metrics_cache), 0)
        self.assertEqual(self.collector.get_total(MetricType.TICKET_PROCESSED), 0.0)

    def test_ttl_calculation(self):
        """Test that TTL is calculated as an absolute Unix timestamp (now + ttl_days)."""
        from datetime import datetime, timezone

        before = int(datetime.now(timezone.utc).timestamp())
        metric = self.collector.record(
            MetricType.TICKET_PROCESSED,
            ttl_days=30,
        )
        after = int(datetime.now(timezone.utc).timestamp())

        ttl_offset = 30 * 24 * 60 * 60  # 30 days in seconds
        self.assertGreaterEqual(metric.ttl, before + ttl_offset)
        self.assertLessEqual(metric.ttl, after + ttl_offset)


if __name__ == "__main__":
    unittest.main()
