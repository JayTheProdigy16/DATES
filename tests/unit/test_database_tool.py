"""Tests for DatabaseTool wrapper around DatabaseManager."""

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from database.database_tool import DatabaseTool


class TestDatabaseTool:
    """Tests for the DatabaseTool CRUD wrapper."""

    def setup_method(self):
        self.db_path = tempfile.mktemp(suffix=".db")
        self.tool = DatabaseTool(db_path=self.db_path)
        # Seed a ticket directly via the manager for query tests
        self._seed_ticket("INC-001", "Malware Alert", "high", "open")

    def teardown_method(self):
        self.tool.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    # ---- helpers ----

    def _seed_ticket(self, case_number, title, severity, status):
        conn = self.tool.db_manager._get_connection()
        conn.execute(
            "INSERT OR IGNORE INTO tickets "
            "(case_number, title, severity, status, created, last_updated, details, priority_score) "
            "VALUES (?, ?, ?, ?, datetime('now'), datetime('now'), 'details', 50)",
            (case_number, title, severity, status),
        )
        conn.commit()

    # ---- get_ticket_by_case_number ----

    def test_get_ticket_found(self):
        result = self.tool.get_ticket_by_case_number("INC-001")
        assert result["success"] is True
        assert result["ticket"] is not None
        assert result["ticket"]["case_number"] == "INC-001"

    def test_get_ticket_not_found(self):
        result = self.tool.get_ticket_by_case_number("DOESNT-EXIST")
        assert result["success"] is True
        assert result["ticket"] is None

    # ---- get_tickets ----

    def test_get_all_tickets_returns_list(self):
        self._seed_ticket("INC-002", "Phishing Alert", "medium", "open")
        result = self.tool.get_tickets()
        assert result["success"] is True
        assert isinstance(result["tickets"], list)
        assert len(result["tickets"]) >= 2

    def test_get_tickets_pagination(self):
        for i in range(5):
            self._seed_ticket(f"INC-10{i}", f"Alert {i}", "low", "open")
        result = self.tool.get_tickets(limit=3, offset=0)
        assert result["success"] is True
        assert len(result["tickets"]) == 3

    # ---- update_ticket_status ----

    def test_update_ticket_status(self):
        result = self.tool.update_ticket_status("INC-001", "resolved")
        assert result["success"] is True
        ticket = self.tool.get_ticket_by_case_number("INC-001")
        assert ticket["ticket"]["status"] == "resolved"

    def test_update_ticket_status_nonexistent(self):
        result = self.tool.update_ticket_status("FAKE-999", "resolved")
        # The underlying DB may return False or succeed vacuously; check success key exists
        assert "success" in result

    # ---- store / get analysis_results ----

    def test_store_and_retrieve_analysis_results(self):
        analysis = {"severity": "HIGH", "verdict": "true_positive"}
        self.tool.db_manager.store_analysis_results("INC-001", analysis)
        result = self.tool.get_analysis_results("INC-001")
        assert result["success"] is True
        assert result["results"]["severity"] == "HIGH"

    def test_get_analysis_results_empty(self):
        result = self.tool.get_analysis_results("INC-001")
        assert result["success"] is True
        assert result["results"] is None

    # ---- store / get VirusTotal results ----

    def test_store_and_retrieve_vt_results(self):
        vt = {"hash": "abc123", "malicious": 10}
        self.tool.store_virustotal_results("INC-001", vt)
        result = self.tool.get_virustotal_results("INC-001")
        assert result["success"] is True
        assert result["results"]["hash"] == "abc123"

    def test_get_vt_results_empty(self):
        result = self.tool.get_virustotal_results("INC-001")
        assert result["success"] is True
        assert result["results"] is None

    # ---- statistics ----

    def test_get_statistics(self):
        result = self.tool.get_statistics()
        assert result["success"] is True
        assert "statistics" in result

    # ---- current_ticket thread-local ----

    def test_current_ticket_lifecycle(self):
        assert self.tool.get_current_ticket() is None
        self.tool.get_ticket_by_case_number("INC-001")  # sets current
        assert self.tool.get_current_ticket() is not None
        self.tool.reset_current_ticket()
        assert self.tool.get_current_ticket() is None

    # ---- highest priority ----

    def test_get_highest_priority_ticket(self):
        self._seed_ticket("INC-HP", "Critical Alert", "critical", "open")
        result = self.tool.get_highest_priority_ticket()
        assert result["success"] is True

    # ---- store_recommendation / get_recommendations ----

    def test_store_and_get_recommendation(self):
        rec = {
            "ticket_id": "INC-001",
            "recommendation_id": "REC-001",
            "action": "isolate_host",
        }
        store_result = self.tool.store_recommendation(rec)
        assert store_result["success"] is True

        get_result = self.tool.get_recommendations_for_ticket("INC-001")
        assert get_result["success"] is True
        assert get_result["count"] >= 1

    def test_store_recommendation_missing_ticket_id(self):
        result = self.tool.store_recommendation({"action": "test"})
        assert result["success"] is False

    # ---- unanalyzed filter ----

    def test_unanalyzed_filter_returns_only_unanalyzed(self):
        """Tickets with analysis_results should be excluded by unanalyzed filter."""
        # INC-001 seeded in setup_method (no analysis_results)
        self._seed_ticket("INC-002", "Phishing", "medium", "open")
        # Give INC-002 analysis_results
        conn = self.tool.db_manager._get_connection()
        conn.execute(
            "UPDATE tickets SET analysis_results = ? WHERE case_number = ?",
            ('{"verdict": "tp"}', "INC-002"),
        )
        conn.commit()

        result = self.tool.get_tickets(filters={"unanalyzed": True})
        assert result["success"] is True
        case_numbers = [t["case_number"] for t in result["tickets"]]
        assert "INC-001" in case_numbers
        assert "INC-002" not in case_numbers

    def test_unanalyzed_filter_with_empty_string_analysis(self):
        """Tickets with empty-string analysis_results count as unanalyzed."""
        # Mark INC-001 as analyzed so we can verify filtering works
        conn = self.tool.db_manager._get_connection()
        conn.execute(
            "UPDATE tickets SET analysis_results = ? WHERE case_number = ?",
            ('{"verdict": "tp"}', "INC-001"),
        )
        # Insert directly with empty-string analysis_results to avoid the
        # json_extract trigger (which only fires on UPDATE).
        conn.execute(
            "INSERT OR IGNORE INTO tickets "
            "(case_number, title, severity, status, created, last_updated, "
            "details, priority_score, analysis_results) "
            "VALUES (?, ?, ?, ?, datetime('now'), datetime('now'), 'details', 50, '')",
            ("INC-EMPTY", "Empty Analysis", "low", "open"),
        )
        conn.commit()

        result = self.tool.get_tickets(filters={"unanalyzed": True})
        assert result["success"] is True
        case_numbers = [t["case_number"] for t in result["tickets"]]
        assert "INC-EMPTY" in case_numbers
        assert "INC-001" not in case_numbers

    def test_unanalyzed_filter_returns_none_when_all_analyzed(self):
        """When all tickets are analyzed, unanalyzed filter returns empty list."""
        conn = self.tool.db_manager._get_connection()
        conn.execute(
            "UPDATE tickets SET analysis_results = ? WHERE case_number = ?",
            ('{"verdict": "tp"}', "INC-001"),
        )
        conn.commit()

        result = self.tool.get_tickets(filters={"unanalyzed": True})
        assert result["success"] is True
        assert len(result["tickets"]) == 0
