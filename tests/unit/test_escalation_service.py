"""Tests for the escalation service."""

import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from communication.escalation_service import EscalationService


@pytest.fixture
def escalation_config():
    return {
        "enabled": True,
        "timeout_minutes": 15,
        "tiers": [
            {"channels": ["teams"], "mention": True},
            {"channels": ["teams", "email"], "recipients": ["manager@co.com"]},
        ],
    }


@pytest.fixture
def mock_send_fn():
    return AsyncMock()


@pytest.fixture
def mock_audit():
    return AsyncMock()


@pytest.fixture
def service(escalation_config, mock_send_fn, mock_audit):
    return EscalationService(config=escalation_config, send_fn=mock_send_fn, audit_logger=mock_audit)


class TestEscalationService:
    def test_track_alert(self, service):
        service.track_alert("CA-1001", {"case_number": "CA-1001", "title": "Test", "severity": "CRITICAL"})
        assert "CA-1001" in service._pending

    def test_acknowledge_removes_from_pending(self, service):
        service.track_alert("CA-1001", {"case_number": "CA-1001", "title": "Test", "severity": "CRITICAL"})
        service.acknowledge("CA-1001")
        assert "CA-1001" not in service._pending

    @pytest.mark.asyncio
    async def test_check_timeouts_escalates(self, service, mock_send_fn, mock_audit):
        service.track_alert("CA-1001", {"case_number": "CA-1001", "title": "Test", "severity": "CRITICAL"})
        service._pending["CA-1001"]["sent_at"] = datetime.now(timezone.utc) - timedelta(minutes=20)
        await service.check_timeouts()
        assert mock_send_fn.call_count == 1
        call_args = mock_send_fn.call_args
        msg = call_args[0][0]
        channels = call_args[0][1]
        assert "ESCALATION" in msg.subject.upper()
        assert channels == ["teams"]

    @pytest.mark.asyncio
    async def test_max_tier_reached(self, service, mock_send_fn):
        service.track_alert("CA-1001", {"case_number": "CA-1001", "title": "Test", "severity": "CRITICAL"})
        service._pending["CA-1001"]["sent_at"] = datetime.now(timezone.utc) - timedelta(minutes=20)
        service._pending["CA-1001"]["current_tier"] = 2
        await service.check_timeouts()
        assert mock_send_fn.call_count == 0

    def test_disabled_config(self, mock_send_fn, mock_audit):
        svc = EscalationService(config={"enabled": False}, send_fn=mock_send_fn, audit_logger=mock_audit)
        svc.track_alert("CA-1001", {"case_number": "CA-1001"})
        assert "CA-1001" not in svc._pending
