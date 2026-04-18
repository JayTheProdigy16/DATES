"""Tests for the SSE streaming batch analyze endpoint."""

import asyncio
import json
import os
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


def _parse_sse_events(body: str):
    """Parse SSE text into list of (event_type, data_dict) tuples."""
    events = []
    current_event = None
    current_data = None
    for line in body.split('\n'):
        if line.startswith('event: '):
            current_event = line[7:].strip()
        elif line.startswith('data: '):
            current_data = line[6:].strip()
        elif line == '' and current_event and current_data:
            events.append((current_event, json.loads(current_data)))
            current_event = None
            current_data = None
    return events


class TestSSEEventFormat:
    """Test that _format_sse_event produces valid SSE frames."""

    def test_format_sse_event(self):
        from main_production_enhanced import _format_sse_event
        result = _format_sse_event("ticket_start", {"case_number": "INC-001", "index": 1})
        assert result.startswith("event: ticket_start\n")
        assert "data: " in result
        assert result.endswith("\n\n")
        data_line = [l for l in result.split('\n') if l.startswith('data: ')][0]
        parsed = json.loads(data_line[6:])
        assert parsed["case_number"] == "INC-001"

    def test_format_sse_event_batch_start(self):
        from main_production_enhanced import _format_sse_event
        result = _format_sse_event("batch_start", {"batch_id": "abc", "total": 5})
        events = _parse_sse_events(result)
        assert len(events) == 1
        assert events[0][0] == "batch_start"
        assert events[0][1]["total"] == 5


class TestBatchStreamGenerator:
    """Test the streaming generator logic."""

    @pytest.mark.asyncio
    async def test_zero_unanalyzed_tickets(self):
        """When no unanalyzed tickets exist, should emit batch_start(total=0) then batch_complete."""
        from main_production_enhanced import _stream_batch_generator

        analyst = MagicMock()
        analyst.db_manager = MagicMock()
        analyst.db_manager.get_tickets.return_value = []
        analyst.state_manager = MagicMock()
        analyst._active_batches = {}

        events = []
        async for chunk in _stream_batch_generator(analyst, max_tickets=20):
            events.extend(_parse_sse_events(chunk))

        event_types = [e[0] for e in events]
        assert "batch_start" in event_types
        assert "batch_complete" in event_types
        assert events[0][1]["total"] == 0

    @pytest.mark.asyncio
    async def test_cancellation_stops_processing(self):
        """Setting cancelled flag should stop after current ticket."""
        from main_production_enhanced import _stream_batch_generator

        analyst = MagicMock()
        analyst.db_manager = MagicMock()
        analyst.db_manager.get_tickets.return_value = [
            {"case_number": "INC-001"},
            {"case_number": "INC-002"},
            {"case_number": "INC-003"},
        ]
        analyst.state_manager = MagicMock()
        analyst._active_batches = {}

        call_count = 0
        async def mock_process(ticket):
            nonlocal call_count
            call_count += 1
            # Cancel after first ticket completes
            if call_count == 1:
                for bid in analyst._active_batches:
                    analyst._active_batches[bid]["cancelled"] = True
            return {"status": "completed", "verdict": {"verdict": "true_positive"}}

        analyst.process_mdr_ticket = mock_process

        events = []
        async for chunk in _stream_batch_generator(analyst, max_tickets=20):
            events.extend(_parse_sse_events(chunk))

        event_types = [e[0] for e in events]
        assert "batch_cancelled" in event_types
        assert "batch_complete" not in event_types
        # Should process 1 ticket then cancel before starting 2nd
        assert call_count == 1

    @pytest.mark.asyncio
    async def test_successful_batch_processing(self):
        """All tickets processed successfully should emit correct events."""
        from main_production_enhanced import _stream_batch_generator

        analyst = MagicMock()
        analyst.db_manager = MagicMock()
        analyst.db_manager.get_tickets.return_value = [
            {"case_number": "INC-001"},
            {"case_number": "INC-002"},
        ]
        analyst.state_manager = MagicMock()
        analyst._active_batches = {}

        async def mock_process(ticket):
            return {"status": "completed", "verdict": {"verdict": "true_positive"}}

        analyst.process_mdr_ticket = mock_process

        events = []
        async for chunk in _stream_batch_generator(analyst, max_tickets=20):
            events.extend(_parse_sse_events(chunk))

        event_types = [e[0] for e in events]
        assert event_types == [
            "batch_start",
            "ticket_start", "ticket_complete",
            "ticket_start", "ticket_complete",
            "batch_complete",
        ]
        # Verify batch_complete data
        batch_complete = [e for e in events if e[0] == "batch_complete"][0][1]
        assert batch_complete["successful"] == 2
        assert batch_complete["failed"] == 0
        assert batch_complete["total"] == 2

    @pytest.mark.asyncio
    async def test_circuit_breaker_triggers(self):
        """3 consecutive failures should trigger circuit breaker."""
        from main_production_enhanced import _stream_batch_generator

        analyst = MagicMock()
        analyst.db_manager = MagicMock()
        analyst.db_manager.get_tickets.return_value = [
            {"case_number": f"INC-{i:03d}"} for i in range(5)
        ]
        analyst.state_manager = MagicMock()
        analyst._active_batches = {}

        async def mock_process(ticket):
            return {"status": "failed", "message": "LLM timeout"}

        analyst.process_mdr_ticket = mock_process

        events = []
        async for chunk in _stream_batch_generator(analyst, max_tickets=20):
            events.extend(_parse_sse_events(chunk))

        event_types = [e[0] for e in events]
        # Should stop after 3 errors (circuit breaker)
        error_count = event_types.count("ticket_error")
        assert error_count == 3
        # batch_complete should have circuit_breaker flag
        batch_complete = [e for e in events if e[0] == "batch_complete"][0][1]
        assert batch_complete.get("circuit_breaker") is True
        assert batch_complete["failed"] == 3
