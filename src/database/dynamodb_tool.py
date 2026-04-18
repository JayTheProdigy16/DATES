import logging
from typing import Any, Dict, List, Optional, Tuple
import os

from database.database_manager import DatabaseManager
from database.dynamodb_manager import DynamoDBManager

logger = logging.getLogger(__name__)


class DynamoDBTool:
    """API-compatible wrapper that targets DynamoDB with optional SQLite dual-write."""

    def __init__(
        self,
        table_name: Optional[str] = None,
        region_name: Optional[str] = None,
        use_sqlite_fallback: bool = False,
        dual_write: bool = False,
        primary_backend: str = None,
    ) -> None:
        self.dynamo_manager = DynamoDBManager(
            table_name=table_name,
            region_name=region_name,
            endpoint_url=os.getenv("DYNAMODB_ENDPOINT"),
        )
        self.sqlite_manager = DatabaseManager() if use_sqlite_fallback else None

        self.dual_write_enabled = dual_write
        self.primary_backend = primary_backend or os.getenv("DB_PRIMARY", "dynamo")
        self.current_ticket: Optional[Dict[str, Any]] = None

    # ------------------------------------------------------------------
    # Control toggles
    # ------------------------------------------------------------------
    def dual_write_mode(self, enable: bool) -> None:
        self.dual_write_enabled = bool(enable)

    def set_primary_backend(self, backend: str) -> None:
        if backend not in {"dynamo", "sqlite"}:
            raise ValueError("backend must be 'dynamo' or 'sqlite'")
        self.primary_backend = backend

    # ------------------------------------------------------------------
    # CRUD wrappers
    # ------------------------------------------------------------------
    def create_ticket(self, ticket_data: Dict[str, Any]) -> Dict[str, Any]:
        success = self.dynamo_manager.create_ticket(ticket_data)
        if self.dual_write_enabled and self.sqlite_manager:
            try:
                with self.sqlite_manager._transaction() as conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO tickets
                        (case_number, title, severity, status, created, last_updated, details, defendify_link, priority_score, created_at, updated_at, virustotal_results, analysis_results)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?, ?)
                        """,
                        (
                            ticket_data.get("case_number"),
                            ticket_data.get("title"),
                            ticket_data.get("severity"),
                            ticket_data.get("status"),
                            ticket_data.get("created"),
                            ticket_data.get("last_updated"),
                            ticket_data.get("details"),
                            ticket_data.get("defendify_link"),
                            ticket_data.get("priority_score"),
                            ticket_data.get("virustotal_results"),
                            ticket_data.get("analysis_results"),
                        ),
                    )
            except Exception as e:
                logger.error(f"Dual-write to SQLite failed for create_ticket: {e}")
        return {"success": success}

    def get_ticket_by_case_number(self, case_number: str) -> Dict[str, Any]:
        if self.primary_backend == "dynamo":
            ticket = self.dynamo_manager.get_ticket_by_case_number(case_number)
        else:
            if not self.sqlite_manager:
                raise RuntimeError("SQLite backend requested but not configured")
            ticket = self.sqlite_manager.get_ticket_by_case_number(case_number)

        self.current_ticket = ticket
        return {"success": True, "ticket": ticket}

    def update_ticket_status(self, case_number: str, status: str) -> Dict[str, Any]:
        success = self.dynamo_manager.update_ticket_status(case_number, status)
        if self.dual_write_enabled and self.sqlite_manager:
            try:
                self.sqlite_manager.update_ticket_status(case_number, status)
            except Exception as e:
                logger.error(f"Dual-write to SQLite failed for update_ticket_status: {e}")
        return {"success": success}

    def delete_ticket(self, case_number: str) -> Dict[str, Any]:
        success = self.dynamo_manager.delete_ticket(case_number)
        if self.dual_write_enabled and self.sqlite_manager:
            try:
                with self.sqlite_manager._transaction() as conn:
                    conn.execute(
                        "DELETE FROM tickets WHERE case_number = ?", (case_number,)
                    )
            except Exception as e:
                logger.error(f"Dual-write to SQLite failed for delete_ticket: {e}")
        return {"success": success}

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------
    def get_tickets(
        self,
        filters: Optional[Dict[str, Any]] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> Dict[str, Any]:
        if self.primary_backend == "dynamo":
            tickets = self.dynamo_manager.get_tickets(filters, limit, offset)
            total_count = self.dynamo_manager.get_ticket_count(filters)
        else:
            tickets = (
                self.sqlite_manager.get_tickets(filters, limit, offset)
                if self.sqlite_manager
                else []
            )
            total_count = (
                self.sqlite_manager.get_ticket_count(filters) if self.sqlite_manager else 0
            )
        return {
            "success": True,
            "tickets": tickets,
            "total_count": total_count,
            "limit": limit,
            "offset": offset,
        }

    def get_highest_priority_ticket(
        self, filters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        if self.primary_backend == "dynamo":
            ticket = self.dynamo_manager.get_highest_priority_ticket(filters)
        else:
            if not self.sqlite_manager:
                raise RuntimeError("SQLite backend requested but not configured")
            ticket = self.sqlite_manager.get_highest_priority_ticket(filters)
        self.current_ticket = ticket
        return {"success": True, "ticket": ticket}

    def get_ticket_count(self, filters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self.primary_backend == "dynamo":
            count = self.dynamo_manager.get_ticket_count(filters)
        else:
            count = self.sqlite_manager.get_ticket_count(filters) if self.sqlite_manager else 0
        return {"success": True, "count": count}

    # ------------------------------------------------------------------
    # Specialized operations
    # ------------------------------------------------------------------
    def store_virustotal_results(self, ticket_case_number: str, vt_results: Dict[str, Any]) -> Dict[str, Any]:
        success = self.dynamo_manager.store_virustotal_results(ticket_case_number, vt_results)
        if self.dual_write_enabled and self.sqlite_manager:
            try:
                self.sqlite_manager.store_virustotal_results(ticket_case_number, vt_results)
            except Exception as e:
                logger.error(f"Dual-write to SQLite failed for store_virustotal_results: {e}")
        return {"success": success}

    def get_virustotal_results(self, ticket_case_number: str) -> Dict[str, Any]:
        if self.primary_backend == "dynamo":
            res = self.dynamo_manager.get_virustotal_results(ticket_case_number)
        else:
            if not self.sqlite_manager:
                raise RuntimeError("SQLite backend requested but not configured")
            res = self.sqlite_manager.get_virustotal_results(ticket_case_number)
        return {"success": True, "results": res}

    def store_analysis_results(self, ticket_case_number: str, analysis_results: Dict[str, Any]) -> Dict[str, Any]:
        success = self.dynamo_manager.store_analysis_results(ticket_case_number, analysis_results)
        if self.dual_write_enabled and self.sqlite_manager:
            try:
                self.sqlite_manager.store_analysis_results(ticket_case_number, analysis_results)
            except Exception as e:
                logger.error(f"Dual-write to SQLite failed for store_analysis_results: {e}")
        return {"success": success}

    def get_analysis_results(self, ticket_case_number: str) -> Dict[str, Any]:
        if self.primary_backend == "dynamo":
            res = self.dynamo_manager.get_analysis_results(ticket_case_number)
        else:
            if not self.sqlite_manager:
                raise RuntimeError("SQLite backend requested but not configured")
            res = self.sqlite_manager.get_analysis_results(ticket_case_number)
        return {"success": True, "results": res}

    def store_recommendation(self, recommendation_data: Dict[str, Any]) -> Dict[str, Any]:
        """Store a recommendation in the database."""
        success = self.dynamo_manager.store_recommendation(recommendation_data)
        if self.dual_write_enabled and self.sqlite_manager:
            try:
                # SQLite doesn't have dedicated recommendation storage
                # It stores in analysis_results, handled by DatabaseTool
                pass
            except Exception as e:
                logger.error(f"Dual-write to SQLite failed for store_recommendation: {e}")
        return {"success": success}

    def store_intelligent_analysis(self, ticket_case_number: str, ia_report: Dict[str, Any]) -> Dict[str, Any]:
        success = self.dynamo_manager.store_intelligent_analysis(ticket_case_number, ia_report)
        if self.dual_write_enabled and self.sqlite_manager:
            try:
                self.sqlite_manager.store_intelligent_analysis(ticket_case_number, ia_report)
            except Exception as e:
                logger.error(f"Dual-write to SQLite failed for store_intelligent_analysis: {e}")
        return {"success": success}

    def store_analysis_health(self, ticket_case_number: str, health_data: Dict[str, Any]) -> Dict[str, Any]:
        success = self.dynamo_manager.store_analysis_health(ticket_case_number, health_data)
        if self.dual_write_enabled and self.sqlite_manager:
            try:
                self.sqlite_manager.store_analysis_health(ticket_case_number, health_data)
            except Exception as e:
                logger.error(f"Dual-write to SQLite failed for store_analysis_health: {e}")
        return {"success": success}

    def get_statistics(self) -> Dict[str, Any]:
        stats = self.dynamo_manager.get_statistics()
        return {"success": True, "statistics": stats}

    # ------------------------------------------------------------------
    # Migration helpers
    # ------------------------------------------------------------------
    def import_from_sqlite(self, sqlite_db_path: str) -> Dict[str, Any]:
        imported, errors = self.dynamo_manager.import_from_sqlite(sqlite_db_path)
        return {
            "success": True,
            "imported_count": imported,
            "errors": errors,
            "message": f"Imported {imported} rows from SQLite"
            if not errors
            else f"Imported {imported} rows with {len(errors)} errors",
        }

    def close(self) -> None:
        if self.sqlite_manager:
            self.sqlite_manager.close()
