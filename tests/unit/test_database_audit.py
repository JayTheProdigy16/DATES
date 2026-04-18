import tempfile, os, sys, time, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


class TestAuditTrail:
    def setup_method(self):
        self.db_path = tempfile.mktemp(suffix=".db")
        from database.database_manager import DatabaseManager
        self.db = DatabaseManager(db_path=self.db_path)

    def teardown_method(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_audit_table_exists(self):
        conn = self.db._get_connection()
        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='ticket_audit'")
        assert cursor.fetchone() is not None

    def test_log_audit_event(self):
        self.db.log_audit_event("INC-001", "status_change", "pending", "processing")
        events = self.db.get_audit_trail("INC-001")
        assert len(events) == 1
        assert events[0]["event_type"] == "status_change"
        assert events[0]["old_value"] == "pending"
        assert events[0]["new_value"] == "processing"

    def test_audit_trail_ordered_by_time(self):
        self.db.log_audit_event("INC-001", "status_change", "pending", "processing")
        time.sleep(0.01)
        self.db.log_audit_event("INC-001", "analysis_run", None, "completed")
        events = self.db.get_audit_trail("INC-001")
        assert len(events) == 2
        assert events[0]["event_type"] == "analysis_run"  # Most recent first

    def test_log_audit_with_metadata(self):
        self.db.log_audit_event("INC-001", "manual_override", None, "CRITICAL", metadata={"reason": "analyst review"})
        events = self.db.get_audit_trail("INC-001")
        assert len(events) == 1
        import json
        meta = json.loads(events[0]["metadata"])
        assert meta["reason"] == "analyst review"

    def test_audit_default_changed_by(self):
        self.db.log_audit_event("INC-001", "test", None, None)
        events = self.db.get_audit_trail("INC-001")
        assert events[0]["changed_by"] == "system"

    def test_status_change_logs_audit(self):
        # First insert a ticket
        conn = self.db._get_connection()
        conn.execute("INSERT INTO tickets (case_number, title, severity, status, created, last_updated) VALUES (?, ?, ?, ?, ?, ?)",
                     ("INC-100", "Test", "medium", "pending", "2026-01-01", "2026-01-01"))
        conn.commit()
        # Update status
        self.db.update_ticket_status("INC-100", "processing")
        events = self.db.get_audit_trail("INC-100")
        assert any(e["event_type"] == "status_change" for e in events)

    def test_analysis_run_logs_audit(self):
        conn = self.db._get_connection()
        conn.execute("INSERT INTO tickets (case_number, title, severity, status, created, last_updated) VALUES (?, ?, ?, ?, ?, ?)",
                     ("INC-101", "Test", "medium", "pending", "2026-01-01", "2026-01-01"))
        conn.commit()
        self.db.store_analysis_results("INC-101", {"verdict": "benign"})
        events = self.db.get_audit_trail("INC-101")
        assert any(e["event_type"] == "analysis_run" for e in events)


class TestIOCTable:
    def setup_method(self):
        self.db_path = tempfile.mktemp(suffix=".db")
        from database.database_manager import DatabaseManager
        self.db = DatabaseManager(db_path=self.db_path)

    def teardown_method(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_ioc_table_exists(self):
        conn = self.db._get_connection()
        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='ticket_iocs'")
        assert cursor.fetchone() is not None

    def test_store_and_retrieve_iocs(self):
        iocs = [
            {"type": "ip", "value": "192.168.1.1", "verdict": "malicious"},
            {"type": "domain", "value": "evil.com", "verdict": "suspicious"},
        ]
        count = self.db.store_iocs("INC-200", iocs)
        assert count == 2
        stored = self.db.get_iocs_for_ticket("INC-200")
        assert len(stored) == 2

    def test_store_skips_empty_values(self):
        iocs = [{"type": "ip", "value": ""}, {"type": "ip", "value": "1.2.3.4"}]
        count = self.db.store_iocs("INC-201", iocs)
        assert count == 1

    def test_get_tickets_by_ioc(self):
        self.db.store_iocs("INC-300", [{"type": "ip", "value": "10.0.0.1"}])
        self.db.store_iocs("INC-301", [{"type": "ip", "value": "10.0.0.1"}])
        self.db.store_iocs("INC-302", [{"type": "ip", "value": "10.0.0.2"}])
        tickets = self.db.get_tickets_by_ioc("10.0.0.1")
        assert set(tickets) == {"INC-300", "INC-301"}

    def test_store_empty_list(self):
        count = self.db.store_iocs("INC-400", [])
        assert count == 0

    def test_ioc_with_metadata(self):
        iocs = [{"type": "hash", "value": "abc123", "metadata": {"source": "virustotal", "detection_ratio": "15/70"}}]
        self.db.store_iocs("INC-500", iocs)
        stored = self.db.get_iocs_for_ticket("INC-500")
        assert len(stored) == 1
        meta = json.loads(stored[0]["metadata"])
        assert meta["source"] == "virustotal"


class TestMaterializedFields:
    """Tests for materialized analysis fields and SQLite trigger."""

    def setup_method(self):
        self.db_path = tempfile.mktemp(suffix=".db")
        from database.database_manager import DatabaseManager
        self.db = DatabaseManager(db_path=self.db_path)

    def teardown_method(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def _insert_ticket(self, case_number, title="Test", severity="medium", status="open"):
        """Helper to insert a ticket via raw SQL."""
        conn = self.db._get_connection()
        conn.execute(
            "INSERT INTO tickets (case_number, title, severity, status, created, last_updated) VALUES (?, ?, ?, ?, ?, ?)",
            (case_number, title, severity, status, "2026-01-01", "2026-01-01"),
        )
        conn.commit()

    def test_materialized_columns_exist(self):
        """ai_verdict, ai_confidence, threat_type columns should exist."""
        conn = self.db._get_connection()
        cursor = conn.execute("PRAGMA table_info(tickets)")
        columns = {row["name"] for row in cursor.fetchall()}
        assert "ai_verdict" in columns
        assert "ai_confidence" in columns
        assert "threat_type" in columns

    def test_trigger_populates_fields(self):
        """Storing analysis results should auto-populate materialized fields via trigger."""
        self._insert_ticket("CS-MAT-1")
        analysis = {
            "verdict": {"verdict_type": "TRUE_POSITIVE"},
            "confidence_assessment": {"overall_confidence": 82.5},
            "threat_type": "malware",
        }
        self.db.store_analysis_results("CS-MAT-1", analysis)
        conn = self.db._get_connection()
        cursor = conn.execute(
            "SELECT ai_verdict, ai_confidence, threat_type FROM tickets WHERE case_number = ?",
            ("CS-MAT-1",),
        )
        row = cursor.fetchone()
        assert row["ai_verdict"] == "TRUE_POSITIVE"
        assert row["ai_confidence"] == 82.5
        assert row["threat_type"] == "malware"

    def test_trigger_handles_missing_keys(self):
        """Trigger should set NULL for missing JSON keys."""
        self._insert_ticket("CS-MAT-2", severity="low")
        self.db.store_analysis_results("CS-MAT-2", {"some_other": "data"})
        conn = self.db._get_connection()
        cursor = conn.execute(
            "SELECT ai_verdict, ai_confidence, threat_type FROM tickets WHERE case_number = ?",
            ("CS-MAT-2",),
        )
        row = cursor.fetchone()
        assert row["ai_verdict"] is None
        assert row["ai_confidence"] is None
        assert row["threat_type"] is None


class TestAnalysisVersioning:
    """Tests for analysis versioning."""

    def setup_method(self):
        self.db_path = tempfile.mktemp(suffix=".db")
        from database.database_manager import DatabaseManager
        self.db = DatabaseManager(db_path=self.db_path)

    def teardown_method(self):
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def _insert_ticket(self, case_number, title="Test", severity="medium", status="open"):
        """Helper to insert a ticket via raw SQL."""
        conn = self.db._get_connection()
        conn.execute(
            "INSERT INTO tickets (case_number, title, severity, status, created, last_updated) VALUES (?, ?, ?, ?, ?, ?)",
            (case_number, title, severity, status, "2026-01-01", "2026-01-01"),
        )
        conn.commit()

    def test_analysis_history_table_exists(self):
        """analysis_history table should be created."""
        conn = self.db._get_connection()
        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='analysis_history'")
        assert cursor.fetchone() is not None

    def test_first_analysis_creates_version_1(self):
        """First analysis should be version 1 with type 'full'."""
        self._insert_ticket("CS-VER-1", severity="high")
        self.db.store_analysis_results("CS-VER-1", {"verdict": {"verdict_type": "TP"}})
        history = self.db.get_analysis_history("CS-VER-1")
        assert len(history) == 1
        assert history[0]["analysis_version"] == 1
        assert history[0]["analysis_type"] == "full"
        assert history[0]["is_latest"] == 1

    def test_reanalysis_creates_version_2(self):
        """Second analysis should be version 2 with type 'reanalysis'."""
        self._insert_ticket("CS-VER-2")
        self.db.store_analysis_results("CS-VER-2", {"v": 1})
        self.db.store_analysis_results("CS-VER-2", {"v": 2})
        history = self.db.get_analysis_history("CS-VER-2")
        assert len(history) == 2
        assert history[0]["analysis_version"] == 2
        assert history[0]["analysis_type"] == "reanalysis"
        assert history[0]["is_latest"] == 1
        assert history[1]["analysis_version"] == 1
        assert history[1]["is_latest"] == 0

    def test_audit_records_version(self):
        """Audit trail should record the version number."""
        self._insert_ticket("CS-VER-3", severity="low")
        self.db.store_analysis_results("CS-VER-3", {"data": "test"})
        trail = self.db.get_audit_trail("CS-VER-3")
        analysis_events = [e for e in trail if e["event_type"] == "analysis_run"]
        assert len(analysis_events) == 1
        assert analysis_events[0]["new_value"] == "v1"

    def test_main_table_still_updated(self):
        """Main tickets.analysis_results should still be updated (backward compat)."""
        self._insert_ticket("CS-VER-4", severity="high")
        self.db.store_analysis_results("CS-VER-4", {"verdict": "safe"})
        result = self.db.get_analysis_results("CS-VER-4")
        assert result == {"verdict": "safe"}

    def test_empty_history_returns_empty_list(self):
        """get_analysis_history for unknown case returns empty list."""
        assert self.db.get_analysis_history("CS-UNKNOWN") == []
