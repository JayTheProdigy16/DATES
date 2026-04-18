"""Tests for notification message formatters."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from communication.notification_formatters import (
    NotificationType,
    format_batch_summary,
    format_escalation_alert,
    format_ticket_lifecycle,
    format_digest_summary,
)
from communication.base_adapter import MessagePriority


class TestBatchSummaryFormatter:
    def test_basic_structure(self):
        results = {
            "total": 10, "succeeded": 8, "failed": 2,
            "top_threats": ["Ransomware", "Phishing"],
            "duration_seconds": 120,
        }
        msg = format_batch_summary(results)
        assert msg.subject == "EVAA Batch Analysis Complete: 8/10 succeeded"
        assert msg.priority == MessagePriority.MEDIUM
        assert "10" in msg.body
        assert "Ransomware" in msg.body

    def test_all_failed_is_high_priority(self):
        results = {"total": 5, "succeeded": 0, "failed": 5, "top_threats": [], "duration_seconds": 60}
        msg = format_batch_summary(results)
        assert msg.priority == MessagePriority.HIGH


class TestEscalationFormatter:
    def test_basic_structure(self):
        ticket = {"case_number": "CA-1001", "title": "Ransomware Alert", "severity": "CRITICAL"}
        msg = format_escalation_alert(ticket, tier=2, timeout_minutes=15)
        assert "CA-1001" in msg.subject
        assert "ESCALATION" in msg.subject.upper()
        assert msg.priority == MessagePriority.CRITICAL
        assert "15" in msg.body
        assert "Tier 2" in msg.body


class TestTicketLifecycleFormatter:
    def test_ticket_created(self):
        ticket = {"case_number": "CA-2001", "title": "Phishing Email", "severity": "HIGH"}
        msg = format_ticket_lifecycle(ticket, event="created")
        assert "CA-2001" in msg.subject
        assert msg.ticket_id == "CA-2001"
        assert msg.priority == MessagePriority.MEDIUM

    def test_ticket_closed(self):
        ticket = {"case_number": "CA-2002", "title": "FP Alert", "severity": "LOW"}
        msg = format_ticket_lifecycle(ticket, event="closed")
        assert "closed" in msg.subject.lower() or "closed" in msg.body.lower()


class TestDigestFormatter:
    def test_basic_structure(self):
        metrics = {
            "period_days": 7,
            "tickets_processed": 42,
            "avg_confidence": 78.5,
            "top_threats": ["Ransomware (5)", "Phishing (12)"],
            "sla_compliance": 95.2,
            "hours_saved": 15.3,
        }
        msg = format_digest_summary(metrics)
        assert "Weekly" in msg.subject or "Digest" in msg.subject
        assert "42" in msg.body
        assert msg.priority == MessagePriority.LOW
