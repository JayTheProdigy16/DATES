"""
Unit tests for the Feedback Collector.
"""

import sys
import os
import importlib.util

# Direct import of feedback_collector module
src_dir = os.path.join(os.path.dirname(__file__), '..', 'src')
spec = importlib.util.spec_from_file_location(
    "feedback_collector",
    os.path.join(src_dir, "feedback", "feedback_collector.py")
)
feedback_module = importlib.util.module_from_spec(spec)
sys.modules["feedback_collector"] = feedback_module
spec.loader.exec_module(feedback_module)

import unittest
from feedback_collector import (
    FeedbackCollector,
    Feedback,
    FeedbackType,
    FeedbackSource,
)


class TestFeedback(unittest.TestCase):
    """Test cases for Feedback dataclass."""

    def test_feedback_creation(self):
        """Test creating a Feedback object."""
        fb = Feedback(
            feedback_id="fb_test123",
            ticket_id="DEF-2024-001",
            recommendation_id="rec_abc123",
            recommended_action="isolate_endpoint",
            feedback_type=FeedbackType.ACCEPTED,
            responder="analyst@company.com",
            source=FeedbackSource.TEAMS,
        )

        self.assertEqual(fb.feedback_id, "fb_test123")
        self.assertEqual(fb.ticket_id, "DEF-2024-001")
        self.assertEqual(fb.feedback_type, FeedbackType.ACCEPTED)
        self.assertEqual(fb.source, FeedbackSource.TEAMS)

    def test_feedback_to_dict(self):
        """Test converting Feedback to dictionary."""
        fb = Feedback(
            feedback_id="fb_test123",
            ticket_id="DEF-2024-001",
            recommendation_id="rec_abc123",
            recommended_action="isolate_endpoint",
            feedback_type=FeedbackType.REJECTED,
            source=FeedbackSource.EMAIL,
            notes="Endpoint was already isolated",
        )

        result = fb.to_dict()

        self.assertEqual(result["feedback_id"], "fb_test123")
        self.assertEqual(result["feedback_type"], "rejected")
        self.assertEqual(result["source"], "email")
        self.assertEqual(result["notes"], "Endpoint was already isolated")

    def test_feedback_from_dict(self):
        """Test creating Feedback from dictionary."""
        data = {
            "feedback_id": "fb_test456",
            "ticket_id": "DEF-2024-002",
            "recommendation_id": "rec_xyz789",
            "recommended_action": "block_hash",
            "feedback_type": "modified",
            "actual_action": "quarantine_email",
            "source": "ui",
        }

        fb = Feedback.from_dict(data)

        self.assertEqual(fb.feedback_id, "fb_test456")
        self.assertEqual(fb.feedback_type, FeedbackType.MODIFIED)
        self.assertEqual(fb.actual_action, "quarantine_email")
        self.assertEqual(fb.source, FeedbackSource.UI)


class TestFeedbackCollector(unittest.TestCase):
    """Test cases for FeedbackCollector."""

    def setUp(self):
        """Set up test fixtures."""
        self.collector = FeedbackCollector(db_manager=None)

    def test_record_feedback(self):
        """Test recording feedback."""
        fb = self.collector.record_feedback(
            ticket_id="DEF-2024-001",
            recommendation_id="rec_abc123",
            feedback_type="accepted",
            recommended_action="isolate_endpoint",
            responder="analyst@company.com",
            source="teams",
        )

        self.assertIsNotNone(fb.feedback_id)
        self.assertTrue(fb.feedback_id.startswith("fb_"))
        self.assertEqual(fb.ticket_id, "DEF-2024-001")
        self.assertEqual(fb.feedback_type, FeedbackType.ACCEPTED)
        self.assertEqual(fb.source, FeedbackSource.TEAMS)

    def test_record_feedback_modified(self):
        """Test recording modified feedback with actual action."""
        fb = self.collector.record_feedback(
            ticket_id="DEF-2024-002",
            recommendation_id="rec_xyz789",
            feedback_type="modified",
            recommended_action="isolate_endpoint",
            actual_action="block_hash",
            notes="Hash blocking was more appropriate",
        )

        self.assertEqual(fb.feedback_type, FeedbackType.MODIFIED)
        self.assertEqual(fb.actual_action, "block_hash")
        self.assertEqual(fb.notes, "Hash blocking was more appropriate")

    def test_record_feedback_with_response_time(self):
        """Test recording feedback with response time calculation."""
        from datetime import datetime, timezone, timedelta

        # Simulate recommendation created 5 minutes ago
        rec_time = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()

        fb = self.collector.record_feedback(
            ticket_id="DEF-2024-003",
            recommendation_id="rec_time123",
            feedback_type="accepted",
            recommended_action="block_ip",
            recommendation_created_at=rec_time,
        )

        self.assertIsNotNone(fb.response_time_seconds)
        self.assertGreater(fb.response_time_seconds, 290)  # ~5 minutes
        self.assertLess(fb.response_time_seconds, 320)

    def test_get_feedback(self):
        """Test getting feedback by ID."""
        fb = self.collector.record_feedback(
            ticket_id="DEF-2024-004",
            recommendation_id="rec_get123",
            feedback_type="rejected",
            recommended_action="disable_account",
        )

        retrieved = self.collector.get_feedback(fb.feedback_id)

        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.feedback_id, fb.feedback_id)
        self.assertEqual(retrieved.ticket_id, "DEF-2024-004")

    def test_get_feedback_not_found(self):
        """Test getting non-existent feedback."""
        result = self.collector.get_feedback("nonexistent_id")
        self.assertIsNone(result)

    def test_get_feedback_for_ticket(self):
        """Test getting all feedback for a ticket."""
        ticket_id = "DEF-2024-005"

        # Record multiple feedback items
        self.collector.record_feedback(
            ticket_id=ticket_id,
            recommendation_id="rec_a",
            feedback_type="accepted",
            recommended_action="isolate_endpoint",
        )
        self.collector.record_feedback(
            ticket_id=ticket_id,
            recommendation_id="rec_b",
            feedback_type="rejected",
            recommended_action="block_hash",
        )

        feedback_list = self.collector.get_feedback_for_ticket(ticket_id)

        self.assertEqual(len(feedback_list), 2)
        self.assertTrue(all(fb.ticket_id == ticket_id for fb in feedback_list))

    def test_get_feedback_for_recommendation(self):
        """Test getting all feedback for a recommendation."""
        rec_id = "rec_multi123"

        self.collector.record_feedback(
            ticket_id="DEF-2024-006",
            recommendation_id=rec_id,
            feedback_type="rejected",
            recommended_action="block_ip",
        )

        feedback_list = self.collector.get_feedback_for_recommendation(rec_id)

        self.assertEqual(len(feedback_list), 1)
        self.assertEqual(feedback_list[0].recommendation_id, rec_id)

    def test_get_statistics_empty(self):
        """Test statistics with no feedback."""
        collector = FeedbackCollector()  # Fresh collector
        stats = collector.get_statistics()

        self.assertEqual(stats["total_feedback"], 0)
        self.assertEqual(stats["acceptance_rate"], 0.0)

    def test_get_statistics(self):
        """Test statistics calculation."""
        collector = FeedbackCollector()

        # Record various feedback
        collector.record_feedback(
            ticket_id="T1", recommendation_id="R1",
            feedback_type="accepted", recommended_action="a1", source="teams"
        )
        collector.record_feedback(
            ticket_id="T2", recommendation_id="R2",
            feedback_type="accepted", recommended_action="a2", source="email"
        )
        collector.record_feedback(
            ticket_id="T3", recommendation_id="R3",
            feedback_type="rejected", recommended_action="a3", source="ui"
        )
        collector.record_feedback(
            ticket_id="T4", recommendation_id="R4",
            feedback_type="modified", recommended_action="a4", source="teams"
        )

        stats = collector.get_statistics()

        self.assertEqual(stats["total_feedback"], 4)
        self.assertEqual(stats["accepted_count"], 2)
        self.assertEqual(stats["rejected_count"], 1)
        self.assertEqual(stats["modified_count"], 1)
        self.assertAlmostEqual(stats["acceptance_rate"], 0.5)
        self.assertAlmostEqual(stats["rejection_rate"], 0.25)
        self.assertEqual(stats["by_source"]["teams"], 2)
        self.assertEqual(stats["by_source"]["email"], 1)
        self.assertEqual(stats["by_source"]["ui"], 1)

    def test_invalid_feedback_type_defaults(self):
        """Test that invalid feedback type defaults gracefully."""
        fb = self.collector.record_feedback(
            ticket_id="DEF-2024-007",
            recommendation_id="rec_invalid",
            feedback_type="invalid_type",
            recommended_action="block_ip",
        )

        # Should default to ACCEPTED
        self.assertEqual(fb.feedback_type, FeedbackType.ACCEPTED)

    def test_invalid_source_defaults(self):
        """Test that invalid source defaults gracefully."""
        fb = self.collector.record_feedback(
            ticket_id="DEF-2024-008",
            recommendation_id="rec_invalid_src",
            feedback_type="accepted",
            recommended_action="block_ip",
            source="unknown_source",
        )

        # Should default to API
        self.assertEqual(fb.source, FeedbackSource.API)


class TestFeedbackType(unittest.TestCase):
    """Test FeedbackType enum."""

    def test_all_types_exist(self):
        """Test all expected feedback types exist."""
        self.assertEqual(FeedbackType.ACCEPTED.value, "accepted")
        self.assertEqual(FeedbackType.REJECTED.value, "rejected")
        self.assertEqual(FeedbackType.MODIFIED.value, "modified")

    def test_type_from_string(self):
        """Test creating type from string."""
        self.assertEqual(FeedbackType("accepted"), FeedbackType.ACCEPTED)
        self.assertEqual(FeedbackType("rejected"), FeedbackType.REJECTED)
        self.assertEqual(FeedbackType("modified"), FeedbackType.MODIFIED)


class TestFeedbackSource(unittest.TestCase):
    """Test FeedbackSource enum."""

    def test_all_sources_exist(self):
        """Test all expected feedback sources exist."""
        self.assertEqual(FeedbackSource.TEAMS.value, "teams")
        self.assertEqual(FeedbackSource.EMAIL.value, "email")
        self.assertEqual(FeedbackSource.UI.value, "ui")
        self.assertEqual(FeedbackSource.API.value, "api")


if __name__ == "__main__":
    unittest.main()
