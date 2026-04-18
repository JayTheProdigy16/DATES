"""Tests for dashboard SQL aggregation performance improvements."""
import json
import pytest
from src.database.database_manager import DatabaseManager


@pytest.fixture
def db(tmp_path):
    db_path = str(tmp_path / "test.db")
    dm = DatabaseManager(db_path)
    conn = dm._get_connection()
    tickets = [
        ("CASE-001", "Critical Alert", "critical", "open", "2026-02-12T00:00:00", "Details 1"),
        ("CASE-002", "High Alert", "high", "open", "2026-02-11T00:00:00", "Details 2"),
        ("CASE-003", "Medium Alert", "medium", "resolved", "2026-02-10T00:00:00", "Details 3"),
        ("CASE-004", "Low Alert", "low", "open", "2026-02-09T00:00:00", "Details 4"),
    ]
    for cn, title, sev, status, created, details in tickets:
        conn.execute(
            "INSERT INTO tickets (case_number, title, severity, status, created, last_updated, details) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cn, title, sev, status, created, created, details)
        )
    conn.commit()
    analysis = json.dumps({"verdict": {"verdict": "true_positive"}, "confidence_breakdown": {"total": 85}})
    conn.execute("UPDATE tickets SET analysis_results = ? WHERE case_number = 'CASE-001'", (analysis,))
    conn.execute("UPDATE tickets SET analysis_results = ? WHERE case_number = 'CASE-002'", (analysis,))
    conn.commit()
    yield dm
    dm.close()


class TestGetDashboardStats:
    def test_total_tickets(self, db):
        stats = db.get_dashboard_stats()
        assert stats["total_tickets"] == 4

    def test_severity_counts(self, db):
        stats = db.get_dashboard_stats()
        assert stats["severity_counts"]["critical"] == 1
        assert stats["severity_counts"]["high"] == 1
        assert stats["severity_counts"]["medium"] == 1
        assert stats["severity_counts"]["low"] == 1

    def test_status_counts(self, db):
        stats = db.get_dashboard_stats()
        assert stats["status_counts"]["open"] == 3
        assert stats["status_counts"]["resolved"] == 1

    def test_analyzed_count(self, db):
        stats = db.get_dashboard_stats()
        assert stats["analyzed_count"] == 2

    def test_pending_analysis(self, db):
        stats = db.get_dashboard_stats()
        assert stats["pending_analysis"] == 1

    def test_active_threats(self, db):
        stats = db.get_dashboard_stats()
        assert stats["active_threats"] == 2


class TestGetTicketTrend:
    def test_returns_list(self, db):
        trend = db.get_ticket_trend(days=30)
        assert isinstance(trend, list)

    def test_entries_have_required_fields(self, db):
        trend = db.get_ticket_trend(days=30)
        for entry in trend:
            assert "date" in entry
            assert "count" in entry
            assert "critical" in entry
            assert "high" in entry

    def test_empty_for_future_dates(self, db):
        trend = db.get_ticket_trend(days=0)
        assert len(trend) <= 1


class TestGetSlaRiskCount:
    def test_returns_int(self, db):
        count = db.get_sla_risk_count(sla_hours=4)
        assert isinstance(count, int)

    def test_all_old_tickets_at_risk(self, db):
        # Test tickets were created days ago, so all open ones exceed 4-hour SLA
        count = db.get_sla_risk_count(sla_hours=4)
        assert count == 3  # 3 open tickets, all older than 4 hours

    def test_zero_with_generous_sla(self, db):
        # With a very large SLA, no tickets should be at risk
        count = db.get_sla_risk_count(sla_hours=99999)
        assert count == 0
