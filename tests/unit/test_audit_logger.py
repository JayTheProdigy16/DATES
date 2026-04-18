"""Tests for the system-wide audit logger."""

import json
import os
import sqlite3
import sys
import tempfile
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test_audit.db")


class TestAuditLogSchema:
    def test_audit_log_table_created(self, db_path):
        """The audit_log table should be created during DB initialization."""
        from database.database_manager import DatabaseManager
        dm = DatabaseManager(db_path=db_path)
        conn = sqlite3.connect(db_path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='audit_log'"
        )
        assert cursor.fetchone() is not None
        conn.close()

    def test_audit_log_columns(self, db_path):
        """audit_log should have the expected columns."""
        from database.database_manager import DatabaseManager
        dm = DatabaseManager(db_path=db_path)
        conn = sqlite3.connect(db_path)
        cursor = conn.execute("PRAGMA table_info(audit_log)")
        columns = {row[1] for row in cursor.fetchall()}
        expected = {
            "id", "timestamp", "event_type", "ticket_id", "actor",
            "channel", "status", "summary", "details", "correlation_id",
        }
        assert expected.issubset(columns)
        conn.close()

    def test_audit_log_indexes(self, db_path):
        """audit_log should have indexes for common queries."""
        from database.database_manager import DatabaseManager
        dm = DatabaseManager(db_path=db_path)
        conn = sqlite3.connect(db_path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='audit_log'"
        )
        index_names = {row[0] for row in cursor.fetchall()}
        assert "idx_audit_log_ticket" in index_names
        assert "idx_audit_log_event_type" in index_names
        assert "idx_audit_log_timestamp" in index_names
        conn.close()


class TestAuditLogger:
    @pytest.fixture
    def audit_logger(self, db_path):
        from database.database_manager import DatabaseManager
        from core.audit_logger import AuditLogger
        dm = DatabaseManager(db_path=db_path)
        return AuditLogger(dm)

    @pytest.mark.asyncio
    async def test_record_event(self, audit_logger):
        await audit_logger.record(
            event_type="ticket.created",
            ticket_id="CA-1001",
            actor="system",
            status="success",
            summary="Ticket created from Defendify import",
        )
        events = await audit_logger.get_ticket_events("CA-1001")
        assert len(events) == 1
        assert events[0]["event_type"] == "ticket.created"
        assert events[0]["ticket_id"] == "CA-1001"

    @pytest.mark.asyncio
    async def test_record_with_details_json(self, audit_logger):
        details = {"severity": "HIGH", "tool": "virustotal", "hash": "abc123"}
        await audit_logger.record(
            event_type="tool.virustotal",
            ticket_id="CA-1002",
            status="success",
            summary="VT hash lookup completed",
            details=details,
        )
        events = await audit_logger.get_ticket_events("CA-1002")
        assert len(events) == 1
        parsed = json.loads(events[0]["details"])
        assert parsed["severity"] == "HIGH"

    @pytest.mark.asyncio
    async def test_record_with_correlation_id(self, audit_logger):
        corr_id = "run-abc-123"
        await audit_logger.record(event_type="analysis.started", ticket_id="CA-1003", correlation_id=corr_id, summary="Analysis started")
        await audit_logger.record(event_type="tool.web_search", ticket_id="CA-1003", correlation_id=corr_id, summary="Web search completed")
        await audit_logger.record(event_type="analysis.completed", ticket_id="CA-1003", correlation_id=corr_id, summary="Analysis completed")
        events = await audit_logger.get_events_by_correlation(corr_id)
        assert len(events) == 3

    @pytest.mark.asyncio
    async def test_get_ticket_events_ordered(self, audit_logger):
        await audit_logger.record(event_type="ticket.created", ticket_id="CA-1004", summary="Created")
        await audit_logger.record(event_type="analysis.started", ticket_id="CA-1004", summary="Analysis started")
        events = await audit_logger.get_ticket_events("CA-1004")
        assert len(events) == 2
        # Newest first
        assert events[0]["event_type"] == "analysis.started"
        assert events[1]["event_type"] == "ticket.created"

    @pytest.mark.asyncio
    async def test_get_events_with_filters(self, audit_logger):
        await audit_logger.record(event_type="ticket.created", summary="a")
        await audit_logger.record(event_type="notification.sent", summary="b")
        await audit_logger.record(event_type="ticket.updated", summary="c")
        ticket_events = await audit_logger.get_events(event_type_prefix="ticket.")
        assert len(ticket_events) == 2

    @pytest.mark.asyncio
    async def test_record_never_raises(self, db_path):
        """record() should never raise, even with bad data."""
        from database.database_manager import DatabaseManager
        from core.audit_logger import AuditLogger
        dm = DatabaseManager(db_path=db_path)
        al = AuditLogger(dm)
        # Force a DB error by closing the connection
        dm.conn.close()
        # Should not raise
        await al.record(event_type="test.event", summary="Should not raise")

    @pytest.mark.asyncio
    async def test_record_notification_event(self, audit_logger):
        await audit_logger.record(
            event_type="notification.sent",
            ticket_id="CA-1005",
            channel="teams",
            status="success",
            summary="Teams adaptive card sent",
            details={"message_id": "teams_CA-1005", "webhook_status": 200},
        )
        events = await audit_logger.get_ticket_events("CA-1005")
        assert events[0]["channel"] == "teams"
