"""Tests for the digest scheduler."""

import os
import sys
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from communication.digest_scheduler import DigestScheduler


@pytest.fixture
def mock_send_fn():
    return AsyncMock()


@pytest.fixture
def mock_audit():
    return AsyncMock()


@pytest.fixture
def mock_dashboard_service():
    svc = MagicMock()
    svc.get_summary_stats.return_value = {
        "tickets_processed": 42,
        "avg_confidence": 78.5,
        "sla_compliance": 95.2,
    }
    svc.get_top_threats.return_value = ["Ransomware (5)", "Phishing (12)"]
    return svc


@pytest.fixture
def mock_cost_tracker():
    ct = MagicMock()
    ct.estimate_time_saved.return_value = 15.3
    return ct


class TestDigestScheduler:
    def test_build_digest_metrics(
        self, mock_send_fn, mock_audit, mock_dashboard_service, mock_cost_tracker
    ):
        scheduler = DigestScheduler(
            send_fn=mock_send_fn,
            audit_logger=mock_audit,
            dashboard_service=mock_dashboard_service,
            cost_tracker=mock_cost_tracker,
            channels=["email"],
        )
        metrics = scheduler._build_digest_metrics(days=7)
        assert metrics["tickets_processed"] == 42
        assert metrics["hours_saved"] == 15.3
        assert "Ransomware (5)" in metrics["top_threats"]

    @pytest.mark.asyncio
    async def test_send_digest(
        self, mock_send_fn, mock_audit, mock_dashboard_service, mock_cost_tracker
    ):
        scheduler = DigestScheduler(
            send_fn=mock_send_fn,
            audit_logger=mock_audit,
            dashboard_service=mock_dashboard_service,
            cost_tracker=mock_cost_tracker,
            channels=["email"],
        )
        await scheduler.send_digest()
        assert mock_send_fn.call_count == 1
        msg, channels = mock_send_fn.call_args[0]
        assert channels == ["email"]
        assert "Digest" in msg.subject or "Weekly" in msg.subject
