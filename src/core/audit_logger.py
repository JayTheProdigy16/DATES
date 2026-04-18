"""
System-wide audit logger for DATES (Defendify Automated Triage, Escalation, Security).

Records all ticket lifecycle events, tool calls, decisions, and notifications
for compliance tracking and per-ticket activity trails.

Supports both SQLite (audit_log table) and DynamoDB (AuditLog table) backends.
"""

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


def _is_dynamodb_manager(db_manager) -> bool:
    """Check if the db_manager is a DynamoDBManager instance by class name."""
    return type(db_manager).__name__ == "DynamoDBManager"


class AuditLogger:
    """
    Writes structured audit events.

    Non-blocking: record() catches all exceptions internally so callers
    never need try/except around audit writes.

    Backend detection:
    - If db_manager is a DynamoDBManager, events are stored in a DynamoDB
      AuditLog table (same region/credentials as the main table).
    - Otherwise, events are stored in the SQLite audit_log table.
    """

    def __init__(self, db_manager):
        self._db_manager = db_manager
        self._use_dynamo = _is_dynamodb_manager(db_manager)
        self._dynamo_table = None

        if self._use_dynamo:
            try:
                table_name = os.getenv("DYNAMODB_AUDIT_TABLE", "AuditLog")
                # Reuse the DynamoDBManager's boto3 resource
                self._dynamo_table = db_manager.dynamodb.Table(table_name)
                logger.info("AuditLogger using DynamoDB table: %s", table_name)
            except Exception as e:
                logger.warning("AuditLogger DynamoDB init failed, audit logging disabled: %s", e)
                self._dynamo_table = None

    async def record(
        self,
        event_type: str,
        ticket_id: Optional[str] = None,
        actor: str = "system",
        channel: Optional[str] = None,
        status: str = "success",
        summary: str = "",
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> None:
        """Write one audit event. Never raises."""
        try:
            timestamp = datetime.now(timezone.utc).isoformat()

            if self._use_dynamo:
                self._record_dynamo(
                    timestamp, event_type, ticket_id, actor,
                    channel, status, summary, details, correlation_id,
                )
            else:
                self._record_sqlite(
                    timestamp, event_type, ticket_id, actor,
                    channel, status, summary, details, correlation_id,
                )
        except Exception as e:
            logger.warning("Audit log write failed (%s): %s", event_type, e)

    def _record_sqlite(
        self, timestamp, event_type, ticket_id, actor,
        channel, status, summary, details, correlation_id,
    ) -> None:
        details_json = json.dumps(details) if details else None
        conn = self._db_manager._get_connection()
        conn.execute(
            """INSERT INTO audit_log
               (timestamp, event_type, ticket_id, actor, channel, status, summary, details, correlation_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (timestamp, event_type, ticket_id, actor, channel, status, summary, details_json, correlation_id),
        )
        conn.commit()

    def _record_dynamo(
        self, timestamp, event_type, ticket_id, actor,
        channel, status, summary, details, correlation_id,
    ) -> None:
        if not self._dynamo_table:
            return
        item = {
            "event_id": str(uuid.uuid4()),
            "timestamp": timestamp,
            "event_type": event_type,
            "actor": actor,
            "status": status,
            "summary": summary,
        }
        if ticket_id:
            item["ticket_id"] = ticket_id
        if channel:
            item["channel"] = channel
        if details:
            item["details"] = json.dumps(details)
        if correlation_id:
            item["correlation_id"] = correlation_id
        self._dynamo_table.put_item(Item=item)

    async def get_ticket_events(
        self, ticket_id: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Get audit trail for a specific ticket, newest first."""
        try:
            if self._use_dynamo:
                return self._query_dynamo_by_ticket(ticket_id, limit)
            conn = self._db_manager._get_connection()
            cursor = conn.execute(
                "SELECT * FROM audit_log WHERE ticket_id = ? ORDER BY timestamp DESC LIMIT ?",
                (ticket_id, limit),
            )
            return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.warning("Audit log read failed for %s: %s", ticket_id, e)
            return []

    async def get_events(
        self,
        event_type_prefix: Optional[str] = None,
        since: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Query events with optional filters."""
        try:
            if self._use_dynamo:
                return self._scan_dynamo_events(event_type_prefix, since, limit)
            conn = self._db_manager._get_connection()
            query = "SELECT * FROM audit_log WHERE 1=1"
            params: list = []

            if event_type_prefix:
                query += " AND event_type LIKE ?"
                params.append(f"{event_type_prefix}%")

            if since:
                query += " AND timestamp >= ?"
                params.append(since)

            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)

            cursor = conn.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.warning("Audit log query failed: %s", e)
            return []

    async def get_events_by_correlation(
        self, correlation_id: str
    ) -> List[Dict[str, Any]]:
        """Get all events sharing a correlation_id, oldest first."""
        try:
            if self._use_dynamo:
                return self._scan_dynamo_by_correlation(correlation_id)
            conn = self._db_manager._get_connection()
            cursor = conn.execute(
                "SELECT * FROM audit_log WHERE correlation_id = ? ORDER BY timestamp ASC",
                (correlation_id,),
            )
            return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.warning("Audit log correlation query failed: %s", e)
            return []

    # ------------------------------------------------------------------
    # DynamoDB query helpers
    # ------------------------------------------------------------------
    def _query_dynamo_by_ticket(self, ticket_id: str, limit: int) -> List[Dict[str, Any]]:
        if not self._dynamo_table:
            return []
        resp = self._dynamo_table.scan(
            FilterExpression="ticket_id = :tid",
            ExpressionAttributeValues={":tid": ticket_id},
            Limit=limit,
        )
        items = resp.get("Items", [])
        items.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        return items[:limit]

    def _scan_dynamo_events(
        self, event_type_prefix: Optional[str], since: Optional[str], limit: int
    ) -> List[Dict[str, Any]]:
        if not self._dynamo_table:
            return []
        kwargs: Dict[str, Any] = {}
        parts = []
        expr_vals: Dict[str, Any] = {}

        if event_type_prefix:
            parts.append("begins_with(event_type, :etp)")
            expr_vals[":etp"] = event_type_prefix
        if since:
            parts.append("#ts >= :since")
            expr_vals[":since"] = since
            kwargs["ExpressionAttributeNames"] = {"#ts": "timestamp"}

        if parts:
            kwargs["FilterExpression"] = " AND ".join(parts)
            kwargs["ExpressionAttributeValues"] = expr_vals

        resp = self._dynamo_table.scan(**kwargs)
        items = resp.get("Items", [])
        items.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        return items[:limit]

    def _scan_dynamo_by_correlation(self, correlation_id: str) -> List[Dict[str, Any]]:
        if not self._dynamo_table:
            return []
        resp = self._dynamo_table.scan(
            FilterExpression="correlation_id = :cid",
            ExpressionAttributeValues={":cid": correlation_id},
        )
        items = resp.get("Items", [])
        items.sort(key=lambda x: x.get("timestamp", ""))
        return items
