import logging
import os
import sqlite3
import csv
import time
import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any, Dict, List, Optional, Tuple

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class DynamoDBManager:
    """DynamoDB manager for SecurityTickets table.

    Table schema (provisioned outside the app):
    - PK: case_number (S)
    - GSI_StatusSeverity: PK=status (S), SK=priority_score (N)
    - GSI_CreatedDate: PK=created_date (S, YYYY-MM-DD), SK=case_number (S)
    """

    def __init__(
        self,
        table_name: str = None,
        region_name: str = None,
        endpoint_url: Optional[str] = None,
        aws_access_key_id: Optional[str] = None,
        aws_secret_access_key: Optional[str] = None,
        aws_session_token: Optional[str] = None,
        aws_profile: Optional[str] = None,
    ) -> None:
        self.table_name = table_name or os.getenv("DYNAMODB_TABLE", "SecurityTickets")
        self.region_name = region_name or os.getenv("AWS_REGION", "us-east-1")
        raw_endpoint = endpoint_url if endpoint_url not in {"", None} else os.getenv("DYNAMODB_ENDPOINT")
        self.endpoint_url = raw_endpoint or None

        # Build session kwargs based on credential priority:
        # 1. Named profile (if AWS_PROFILE set) - for local development
        # 2. Explicit credentials (if both access key AND secret key provided) - with optional session token
        # 3. boto3 auto-discovery (IAM role on EC2) - when no credentials specified
        session_kwargs: Dict[str, Any] = {}

        access_key = aws_access_key_id or os.getenv("AWS_ACCESS_KEY_ID")
        secret_key = aws_secret_access_key or os.getenv("AWS_SECRET_ACCESS_KEY")
        session_token = aws_session_token or os.getenv("AWS_SESSION_TOKEN")
        profile = aws_profile or os.getenv("AWS_PROFILE")

        if profile:
            session_kwargs["profile_name"] = profile
            cred_mode = "profile"
        elif access_key and secret_key:
            session_kwargs["aws_access_key_id"] = access_key
            session_kwargs["aws_secret_access_key"] = secret_key
            if session_token:
                session_kwargs["aws_session_token"] = session_token
            cred_mode = "explicit"
        else:
            cred_mode = "auto_discovery"

        if self.region_name:
            session_kwargs["region_name"] = self.region_name

        session = boto3.session.Session(**session_kwargs)
        self.dynamodb = session.resource(
            "dynamodb",
            region_name=self.region_name,
            endpoint_url=self.endpoint_url,
        )
        self.table = self.dynamodb.Table(self.table_name)

        logger.info(
            f"DynamoDBManager initialized: table={self.table_name}, "
            f"region={self.region_name}, credentials={cred_mode}"
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _now_iso() -> str:
        return datetime.utcnow().isoformat()

    @staticmethod
    def _ensure_created_date(created: Optional[str]) -> str:
        """Extract YYYY-MM-DD from created field."""
        if not created:
            return datetime.utcnow().strftime("%Y-%m-%d")
        try:
            return datetime.fromisoformat(created).strftime("%Y-%m-%d")
        except (ValueError, AttributeError, TypeError):
            return created[:10]

    @staticmethod
    def _from_dynamo(value: Any) -> Any:
        """Recursively convert Decimal types to int/float for Python-native consumption."""
        if isinstance(value, Decimal):
            if value == int(value):
                return int(value)
            return float(value)
        if isinstance(value, dict):
            return {k: DynamoDBManager._from_dynamo(v) for k, v in value.items()}
        if isinstance(value, list):
            return [DynamoDBManager._from_dynamo(v) for v in value]
        return value

    @staticmethod
    def _from_item(item: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not item:
            return None
        return DynamoDBManager._from_dynamo(dict(item))

    @staticmethod
    def _build_filters(filters: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], str, Dict[str, str]]:
        """Build FilterExpression components (ExpressionAttributeValues/Names)."""
        if not filters:
            return {}, "", {}

        expr_values: Dict[str, Any] = {}
        expr_names: Dict[str, str] = {}
        parts: List[str] = []

        # Mapping: field_name -> (name_placeholder, value_placeholder)
        mapping = {
            "status": ("#st", "st"),
            "severity": ("#sv", "sv"),
            "min_priority": (None, "minp"),
            "max_priority": (None, "maxp"),
        }

        for key, (name_ph, value_ph) in mapping.items():
            if key in filters:
                if key in ["status", "severity"]:
                    expr_names[name_ph] = key
                    expr_values[f":{value_ph}"] = filters[key]
                    parts.append(f"{name_ph} = :{value_ph}")
                elif key == "min_priority":
                    expr_values[":minp"] = filters[key]
                    parts.append("priority_score >= :minp")
                elif key == "max_priority":
                    expr_values[":maxp"] = filters[key]
                    parts.append("priority_score <= :maxp")

        if filters and filters.get("unanalyzed"):
            expr_names["#ar"] = "analysis_results"
            expr_values[":empty_ar"] = ""
            parts.append("(attribute_not_exists(#ar) OR #ar = :empty_ar)")

        filter_expression = " AND ".join(parts) if parts else ""
        return expr_values, filter_expression, expr_names

    @staticmethod
    def _apply_offset(items: List[Dict[str, Any]], offset: int, limit: int) -> List[Dict[str, Any]]:
        if offset <= 0:
            return items[:limit]
        if offset >= len(items):
            return []
        return items[offset : offset + limit]

    @staticmethod
    def _to_dynamo(value: Any) -> Any:
        """Recursively convert floats to Decimal for DynamoDB."""
        if isinstance(value, float):
            return Decimal(str(value))
        if isinstance(value, list):
            return [DynamoDBManager._to_dynamo(v) for v in value]
        if isinstance(value, dict):
            return {k: DynamoDBManager._to_dynamo(v) for k, v in value.items()}
        return value

    def _retry(self, func, *args, retries: int = 3, base_delay: float = 0.2, **kwargs):
        for attempt in range(retries):
            try:
                return func(*args, **kwargs)
            except ClientError as exc:  # handle throttling/throughput
                code = exc.response["Error"].get("Code", "")
                if code in {"ProvisionedThroughputExceededException", "ThrottlingException"} and attempt < retries - 1:
                    time.sleep(base_delay * (2 ** attempt))
                    continue
                raise

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------
    def create_ticket(self, ticket_data: Dict[str, Any]) -> bool:
        item = dict(ticket_data)
        item.setdefault("data_type", "ticket")
        item.setdefault("created_at", self._now_iso())
        item.setdefault("updated_at", item.get("created_at"))
        item["created_date"] = self._ensure_created_date(item.get("created"))

        try:
            self._retry(
                self.table.put_item,
                Item=item,
                ConditionExpression="attribute_not_exists(case_number)",
            )
            return True
        except ClientError as exc:
            if exc.response["Error"].get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def get_ticket_by_case_number(self, case_number: str) -> Optional[Dict[str, Any]]:
        resp = self._retry(self.table.get_item, Key={"case_number": case_number})
        return self._from_item(resp.get("Item"))

    def update_ticket_status(self, case_number: str, status: str) -> bool:
        try:
            self._retry(
                self.table.update_item,
                Key={"case_number": case_number},
                UpdateExpression="SET #st = :s, updated_at = :u",
                ExpressionAttributeNames={"#st": "status"},
                ExpressionAttributeValues={":s": status, ":u": self._now_iso()},
                ConditionExpression="attribute_exists(case_number)",
            )
            return True
        except ClientError as exc:
            if exc.response["Error"].get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def delete_ticket(self, case_number: str) -> bool:
        try:
            self._retry(
                self.table.delete_item,
                Key={"case_number": case_number},
                ConditionExpression="attribute_exists(case_number)",
            )
            return True
        except ClientError as exc:
            if exc.response["Error"].get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------
    def _paginate_query(self, method, **kwargs) -> List[Dict[str, Any]]:
        """Execute a query/scan with full pagination."""
        items: List[Dict[str, Any]] = []
        resp = self._retry(method, **kwargs)
        items.extend(resp.get("Items", []))
        while "LastEvaluatedKey" in resp:
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
            resp = self._retry(method, **kwargs)
            items.extend(resp.get("Items", []))
        return items

    def get_tickets(
        self,
        filters: Optional[Dict[str, Any]] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        # Prefer index when status is present
        items: List[Dict[str, Any]] = []
        if filters and "status" in filters:
            # Build filters excluding status (it's the GSI partition key)
            filters_without_status = {k: v for k, v in filters.items() if k != "status"}
            expr_vals, filter_expr, expr_names = self._build_filters(filters_without_status if filters_without_status else None)

            kwargs: Dict[str, Any] = {
                "IndexName": "GSI_StatusSeverity",
                "KeyConditionExpression": "#st = :status",
                "ExpressionAttributeNames": {"#st": "status"},
                "ExpressionAttributeValues": {":status": filters["status"]},
                "ScanIndexForward": False,  # descending priority_score via SK
            }
            if filter_expr:
                kwargs["FilterExpression"] = filter_expr
                kwargs.setdefault("ExpressionAttributeValues", {}).update(expr_vals)
                kwargs.setdefault("ExpressionAttributeNames", {}).update(expr_names)
            items = self._paginate_query(self.table.query, **kwargs)
        elif filters and "created_date" in filters:
            created_date = filters["created_date"]
            items = self._paginate_query(
                self.table.query,
                IndexName="GSI_CreatedDate",
                KeyConditionExpression="#cd = :cd",
                ExpressionAttributeNames={"#cd": "created_date"},
                ExpressionAttributeValues={":cd": created_date},
                ScanIndexForward=False,
            )
        else:
            expr_vals, filter_expr, expr_names = self._build_filters(filters)
            scan_kwargs: Dict[str, Any] = {}
            if filter_expr:
                scan_kwargs["FilterExpression"] = filter_expr
                scan_kwargs["ExpressionAttributeValues"] = expr_vals
                scan_kwargs["ExpressionAttributeNames"] = expr_names
            items = self._paginate_query(self.table.scan, **scan_kwargs)

        items_sorted = sorted(
            items,
            key=lambda x: (
                -int(x.get("priority_score", 0)),
                x.get("created", ""),
            ),
        )
        page = self._apply_offset(items_sorted, offset, limit)
        return [self._from_dynamo(item) for item in page]

    def get_highest_priority_ticket(
        self, filters: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        tickets = self.get_tickets(filters=filters, limit=1, offset=0)
        return tickets[0] if tickets else None

    def get_ticket_count(self, filters: Optional[Dict[str, Any]] = None) -> int:
        total = 0
        # Use GSI when filtering by status
        if filters and "status" in filters:
            filters_without_status = {k: v for k, v in filters.items() if k != "status"}
            expr_vals, filter_expr, expr_names = self._build_filters(filters_without_status if filters_without_status else None)
            kwargs: Dict[str, Any] = {
                "IndexName": "GSI_StatusSeverity",
                "KeyConditionExpression": "#st = :status",
                "ExpressionAttributeNames": {"#st": "status"},
                "ExpressionAttributeValues": {":status": filters["status"]},
                "Select": "COUNT",
            }
            if filter_expr:
                kwargs["FilterExpression"] = filter_expr
                kwargs.setdefault("ExpressionAttributeValues", {}).update(expr_vals)
                kwargs.setdefault("ExpressionAttributeNames", {}).update(expr_names)
            resp = self._retry(self.table.query, **kwargs)
            total = int(resp.get("Count", 0))
            while "LastEvaluatedKey" in resp:
                kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
                resp = self._retry(self.table.query, **kwargs)
                total += int(resp.get("Count", 0))
        else:
            expr_vals, filter_expr, expr_names = self._build_filters(filters)
            scan_kwargs: Dict[str, Any] = {"Select": "COUNT"}
            if filter_expr:
                scan_kwargs["FilterExpression"] = filter_expr
                scan_kwargs["ExpressionAttributeValues"] = expr_vals
                scan_kwargs["ExpressionAttributeNames"] = expr_names
            resp = self._retry(self.table.scan, **scan_kwargs)
            total = int(resp.get("Count", 0))
            while "LastEvaluatedKey" in resp:
                scan_kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
                resp = self._retry(self.table.scan, **scan_kwargs)
                total += int(resp.get("Count", 0))
        return total

    # ------------------------------------------------------------------
    # Specialized operations
    # ------------------------------------------------------------------
    def store_virustotal_results(self, ticket_case_number: str, vt_results: Dict[str, Any]) -> bool:
        try:
            payload = self._to_dynamo(vt_results)
            self._retry(
                self.table.update_item,
                Key={"case_number": ticket_case_number},
                UpdateExpression="SET virustotal_results = :v, updated_at = :u",
                ExpressionAttributeValues={":v": payload, ":u": self._now_iso()},
                ConditionExpression="attribute_exists(case_number)",
            )
            return True
        except ClientError as exc:
            if exc.response["Error"].get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def get_virustotal_results(self, ticket_case_number: str) -> Optional[Dict[str, Any]]:
        ticket = self.get_ticket_by_case_number(ticket_case_number)
        return ticket.get("virustotal_results") if ticket else None

    def store_analysis_results(self, ticket_case_number: str, analysis_results: Dict[str, Any]) -> bool:
        try:
            payload = self._to_dynamo(analysis_results)
            self._retry(
                self.table.update_item,
                Key={"case_number": ticket_case_number},
                UpdateExpression="SET analysis_results = :a, updated_at = :u",
                ExpressionAttributeValues={":a": payload, ":u": self._now_iso()},
                ConditionExpression="attribute_exists(case_number)",
            )
            return True
        except ClientError as exc:
            if exc.response["Error"].get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def get_analysis_results(self, ticket_case_number: str) -> Optional[Dict[str, Any]]:
        ticket = self.get_ticket_by_case_number(ticket_case_number)
        return ticket.get("analysis_results") if ticket else None

    def store_intelligent_analysis(self, ticket_case_number: str, ia_report: Dict[str, Any]) -> bool:
        """Store intelligent analyst report as a top-level attribute on the ticket item."""
        try:
            payload = self._to_dynamo(ia_report)
            self._retry(
                self.table.update_item,
                Key={"case_number": ticket_case_number},
                UpdateExpression="SET intelligent_analysis = :ia, updated_at = :u",
                ExpressionAttributeValues={":ia": payload, ":u": self._now_iso()},
                ConditionExpression="attribute_exists(case_number)",
            )
            return True
        except ClientError as exc:
            if exc.response["Error"].get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def get_intelligent_analysis(self, ticket_case_number: str) -> Optional[Dict[str, Any]]:
        ticket = self.get_ticket_by_case_number(ticket_case_number)
        return ticket.get("intelligent_analysis") if ticket else None

    def store_analysis_health(self, ticket_case_number: str, health_data: Dict[str, Any]) -> bool:
        """Store analysis health report as a top-level attribute on the ticket item."""
        try:
            payload = self._to_dynamo(health_data)
            self._retry(
                self.table.update_item,
                Key={"case_number": ticket_case_number},
                UpdateExpression="SET analysis_health = :ah, updated_at = :u",
                ExpressionAttributeValues={":ah": payload, ":u": self._now_iso()},
                ConditionExpression="attribute_exists(case_number)",
            )
            return True
        except ClientError as exc:
            if exc.response["Error"].get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def get_analysis_health(self, ticket_case_number: str) -> Optional[Dict[str, Any]]:
        ticket = self.get_ticket_by_case_number(ticket_case_number)
        return ticket.get("analysis_health") if ticket else None

    def get_statistics(self) -> Dict[str, Any]:
        items = self._paginate_query(self.table.scan)
        total = len(items)

        status_counts: Dict[str, int] = {}
        severity_counts: Dict[str, int] = {}
        priority_total = 0
        priority_seen = 0

        for item in items:
            status_counts[item.get("status", "unknown")] = status_counts.get(item.get("status", "unknown"), 0) + 1
            severity_counts[item.get("severity", "unknown")] = severity_counts.get(item.get("severity", "unknown"), 0) + 1
            if "priority_score" in item:
                priority_total += int(item.get("priority_score", 0))
                priority_seen += 1

        avg_priority = round(priority_total / priority_seen, 2) if priority_seen else 0
        return {
            "total_tickets": total,
            "status_counts": status_counts,
            "severity_counts": severity_counts,
            "average_priority": avg_priority,
        }

    # ------------------------------------------------------------------
    # Dashboard helpers (parity with DatabaseManager)
    # ------------------------------------------------------------------

    def get_dashboard_stats(self) -> Dict[str, Any]:
        """Get dashboard statistics by scanning the tickets table."""
        try:
            items = self._paginate_query(self.table.scan)
            total = len(items)

            status_counts: Dict[str, int] = {}
            severity_counts: Dict[str, int] = {}
            analyzed_count = 0
            pending_analysis = 0
            active_threats = 0

            for item in items:
                status = item.get("status", "unknown").lower()
                severity = item.get("severity", "unknown").lower()
                status_counts[status] = status_counts.get(status, 0) + 1
                severity_counts[severity] = severity_counts.get(severity, 0) + 1

                if item.get("analysis_results"):
                    analyzed_count += 1

                if status in ("open", "new", "pending") and not item.get("analysis_results"):
                    pending_analysis += 1

                if status not in ("closed", "resolved", "completed") and severity in ("critical", "high"):
                    active_threats += 1

            return {
                "total_tickets": total,
                "status_counts": status_counts,
                "severity_counts": severity_counts,
                "analyzed_count": analyzed_count,
                "pending_analysis": pending_analysis,
                "active_threats": active_threats,
                "average_priority": 0,
            }
        except ClientError as e:
            logger.error(f"Dashboard stats error: {e}")
            return {
                "total_tickets": 0, "status_counts": {}, "severity_counts": {},
                "analyzed_count": 0, "pending_analysis": 0, "active_threats": 0,
                "average_priority": 0,
            }

    def get_sla_risk_count(self, sla_hours: int = 4) -> int:
        """Count open tickets older than the SLA threshold."""
        try:
            from datetime import datetime, timedelta, timezone
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=sla_hours)).isoformat()
            items = self._paginate_query(self.table.scan)
            count = 0
            for item in items:
                status = item.get("status", "").lower()
                created = item.get("created", "")
                if status in ("open", "pending", "new", "processing") and created and created < cutoff:
                    count += 1
            return count
        except Exception as e:
            logger.error(f"SLA risk count error: {e}")
            return 0

    def get_ticket_trend(self, days: int = 7) -> List[Dict[str, Any]]:
        """Get ticket volume trend by day for the past N days."""
        try:
            from datetime import date, timedelta
            today = date.today()
            start = (today - timedelta(days=days)).isoformat()
            items = self._paginate_query(self.table.scan)

            rows: Dict[str, Dict[str, int]] = {}
            for item in items:
                created = item.get("created", item.get("created_date", ""))
                if not created:
                    continue
                d = created[:10]
                if d < start:
                    continue
                if d not in rows:
                    rows[d] = {"date": d, "count": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
                rows[d]["count"] += 1
                sev = item.get("severity", "").lower()
                if sev in ("critical", "high", "medium", "low"):
                    rows[d][sev] += 1

            result = []
            for i in range(days, -1, -1):
                d = (today - timedelta(days=i)).isoformat()
                result.append(rows.get(d, {"date": d, "count": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}))
            return result
        except Exception as e:
            logger.error(f"Ticket trend error: {e}")
            return []

    def find_similar_tickets(
        self,
        current_ticket: Dict[str, Any],
        iocs: Optional[Dict[str, List[str]]] = None,
        limit: int = 20,
        days_back: int = 90,
    ) -> List[Dict[str, Any]]:
        try:
            from datetime import datetime, timedelta, timezone
            cutoff = (datetime.now(timezone.utc) - timedelta(days=days_back)).isoformat()
            current_case = current_ticket.get("case_number", "")
            current_title = (current_ticket.get("title") or "").lower()
            current_details = (current_ticket.get("details") or "").lower()
            current_severity = current_ticket.get("severity", "medium").lower()

            items = self._paginate_query(self.table.scan)
            similar: List[Dict[str, Any]] = []

            for item in items:
                if item.get("case_number") == current_case:
                    continue
                status = item.get("status", "").lower()
                if status not in ("resolved", "closed", "completed"):
                    continue
                created = item.get("created", "")
                if created and created < cutoff:
                    continue

                score = 0.0
                reasons: List[str] = []
                hist_title = (item.get("title") or "").lower()
                hist_details = (item.get("details") or "").lower()
                hist_combined = f"{hist_title} {hist_details}"
                hist_severity = item.get("severity", "medium").lower()

                if iocs:
                    for ioc_type, ioc_values in iocs.items():
                        for ioc in ioc_values:
                            if ioc and len(ioc) > 3 and ioc.lower() in hist_combined:
                                score += 0.4
                                reasons.append(f"IOC match: {ioc_type}")
                                break

                if current_severity == hist_severity:
                    score += 0.1
                    reasons.append("severity_match")

                stopwords = {"the", "a", "an", "is", "are", "was", "were", "on", "in", "at", "to", "for", "-", ""}
                cur_words = set(current_title.split()) - stopwords
                hist_words = set(hist_title.split()) - stopwords
                if cur_words and hist_words:
                    intersection = cur_words & hist_words
                    union = cur_words | hist_words
                    if union:
                        score += (len(intersection) / len(union)) * 0.25
                        if intersection:
                            reasons.append(f"title_keywords: {list(intersection)[:3]}")

                threat_kw = [
                    "malware", "ransomware", "phishing", "trojan", "virus",
                    "unauthorized", "breach", "suspicious", "anomaly",
                    "exfiltration", "c2", "lateral", "credential", "brute force",
                    "exploit", "vulnerability",
                ]
                cur_threats = {kw for kw in threat_kw if kw in current_title or kw in current_details}
                hist_threats = {kw for kw in threat_kw if kw in hist_title or kw in hist_details}
                common = cur_threats & hist_threats
                if common:
                    score += len(common) * 0.1
                    reasons.append(f"threat_type: {list(common)}")

                if score >= 0.15:
                    similar.append({
                        "ticket": item,
                        "similarity_score": min(1.0, score),
                        "match_reasons": reasons,
                        "resolution": status,
                        "severity": hist_severity,
                    })

            similar.sort(key=lambda x: x["similarity_score"], reverse=True)
            return similar[:limit]
        except Exception as e:
            logger.error(f"Error finding similar tickets: {e}")
            return []

    # ------------------------------------------------------------------
    # Data migration helpers
    # ------------------------------------------------------------------
    def import_from_sqlite(self, sqlite_db_path: str) -> Tuple[int, List[str]]:
        if not os.path.exists(sqlite_db_path):
            return 0, [f"SQLite DB not found: {sqlite_db_path}"]

        conn = sqlite3.connect(sqlite_db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.execute("SELECT * FROM tickets")

        imported = 0
        errors: List[str] = []

        try:
            with self.table.batch_writer(overwrite_by_pkeys=["case_number"]) as batch:
                for row in cur.fetchall():
                    item = dict(row)
                    item["created_date"] = self._ensure_created_date(item.get("created"))
                    item.setdefault("data_type", "ticket")
                    try:
                        batch.put_item(Item=item)
                        imported += 1
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"case_number={item.get('case_number')}: {exc}")
                        continue
        finally:
            conn.close()

        return imported, errors

    def import_csv(self, csv_path: str) -> Tuple[int, List[str]]:
        """Import tickets from CSV into DynamoDB."""
        if not os.path.exists(csv_path):
            return 0, [f"CSV file not found: {csv_path}"]

        imported = 0
        errors: List[str] = []

        with open(csv_path, "r", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            for row_num, row in enumerate(reader, start=2):
                try:
                    ticket = {
                        "case_number": row.get("Case number", "").strip(),
                        "title": row.get("Title", "").strip(),
                        "severity": row.get("Severity", "low").lower(),
                        "status": row.get("Status", "pending").lower(),
                        "created": row.get("Created", "").strip(),
                        "last_updated": row.get("Last updated", "").strip(),
                        "details": row.get("Details", "").strip(),
                        "defendify_link": row.get("Defendify link", "").strip(),
                        "priority_score": self._calculate_priority_score(row.get("Severity", "low")),
                    }
                    if self.create_ticket(ticket):
                        imported += 1
                    else:
                        errors.append(f"Row {row_num}: duplicate case_number {ticket['case_number']}")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"Row {row_num}: {exc}")
                    continue

        return imported, errors

    @staticmethod
    def _calculate_priority_score(severity: str) -> int:
        severity_map = {
            "critical": 100,
            "high": 80,
            "medium": 60,
            "low": 40,
            "info": 20,
        }
        return severity_map.get(str(severity).lower(), 40)

    # Stub for dual write toggle; real coordination happens in tool layer
    def dual_write_mode(self, enable: bool) -> None:
        self.dual_write_enabled = bool(enable)

    # ------------------------------------------------------------------
    # Recommendations Table Operations
    # ------------------------------------------------------------------
    def _get_recommendations_table(self):
        """Get or create reference to Recommendations table."""
        table_name = os.getenv("DYNAMODB_RECOMMENDATIONS_TABLE", "Recommendations")
        return self.dynamodb.Table(table_name)

    def store_recommendation(self, recommendation_data: Dict[str, Any]) -> bool:
        """Store a recommendation in the Recommendations table.

        Args:
            recommendation_data: Dict with recommendation_id, ticket_id, action, etc.

        Returns:
            True if stored successfully, False otherwise.
        """
        try:
            table = self._get_recommendations_table()
            item = dict(recommendation_data)
            item.setdefault("recommendation_id", str(uuid.uuid4()))
            item.setdefault("created_at", self._now_iso())

            # Convert floats to Decimal for DynamoDB
            item = self._to_dynamo(item)

            self._retry(table.put_item, Item=item)
            return True
        except ClientError as exc:
            return False

    def get_recommendation(self, recommendation_id: str, ticket_id: str = None) -> Optional[Dict[str, Any]]:
        """Get a specific recommendation.

        Args:
            recommendation_id: The recommendation ID (partition key).
            ticket_id: Ignored (kept for backward compatibility).

        Returns:
            Recommendation dict if found, None otherwise.
        """
        try:
            table = self._get_recommendations_table()
            resp = self._retry(
                table.get_item,
                Key={"recommendation_id": recommendation_id}
            )
            return self._from_item(resp.get("Item"))
        except ClientError:
            return None

    def get_recommendations_for_ticket(self, ticket_id: str) -> List[Dict[str, Any]]:
        """Get all recommendations for a ticket.

        Args:
            ticket_id: The ticket case number.

        Returns:
            List of recommendation dicts.
        """
        try:
            table = self._get_recommendations_table()
            resp = self._retry(
                table.scan,
                FilterExpression="ticket_id = :tid",
                ExpressionAttributeValues={":tid": ticket_id},
            )
            items = resp.get("Items", [])
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items
        except ClientError:
            return []

    def get_recommendations_by_tier(
        self, tier: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Get recommendations by tier.

        Args:
            tier: The recommendation tier (auto_recommend, strong_recommend, etc.).
            limit: Maximum number of results.

        Returns:
            List of recommendation dicts.
        """
        try:
            table = self._get_recommendations_table()
            resp = self._retry(
                table.scan,
                FilterExpression="#t = :tier",
                ExpressionAttributeNames={"#t": "tier"},
                ExpressionAttributeValues={":tier": tier},
            )
            items = resp.get("Items", [])
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items[:limit]
        except ClientError:
            return []

    def update_recommendation_status(
        self,
        recommendation_id: str,
        status: str,
        ticket_id: str = None,
        feedback: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Update a recommendation's status.

        Args:
            recommendation_id: The recommendation ID (partition key).
            status: New status (pending, accepted, rejected, modified).
            ticket_id: Ignored (kept for backward compatibility).
            feedback: Optional feedback data.

        Returns:
            True if updated successfully, False otherwise.
        """
        try:
            table = self._get_recommendations_table()
            update_expr = "SET #st = :s, updated_at = :u"
            expr_names = {"#st": "status"}
            expr_values: Dict[str, Any] = {":s": status, ":u": self._now_iso()}

            if feedback:
                update_expr += ", feedback = :f"
                expr_values[":f"] = self._to_dynamo(feedback)

            self._retry(
                table.update_item,
                Key={"recommendation_id": recommendation_id},
                UpdateExpression=update_expr,
                ExpressionAttributeNames=expr_names,
                ExpressionAttributeValues=expr_values,
            )
            return True
        except ClientError:
            return False

    # ------------------------------------------------------------------
    # Feedback Table Operations
    # ------------------------------------------------------------------
    def _get_feedback_table(self):
        """Get or create reference to Feedback table."""
        table_name = os.getenv("DYNAMODB_FEEDBACK_TABLE", "Feedback")
        return self.dynamodb.Table(table_name)

    def store_feedback(self, feedback_data: Dict[str, Any]) -> bool:
        """Store feedback in the Feedback table.

        Args:
            feedback_data: Dict with feedback_id, recommendation_id, ticket_id, etc.

        Returns:
            True if stored successfully, False otherwise.
        """
        try:
            table = self._get_feedback_table()
            item = dict(feedback_data)
            item.setdefault("feedback_id", str(uuid.uuid4()))
            item.setdefault("created_at", self._now_iso())

            # Convert floats to Decimal for DynamoDB
            item = self._to_dynamo(item)

            self._retry(table.put_item, Item=item)
            return True
        except ClientError:
            return False

    def get_feedback(self, feedback_id: str) -> Optional[Dict[str, Any]]:
        """Get specific feedback.

        Args:
            feedback_id: The feedback ID (partition key).

        Returns:
            Feedback dict if found, None otherwise.
        """
        try:
            table = self._get_feedback_table()
            resp = self._retry(
                table.get_item,
                Key={"feedback_id": feedback_id}
            )
            return self._from_item(resp.get("Item"))
        except ClientError:
            return None

    def get_feedback_for_recommendation(self, recommendation_id: str) -> List[Dict[str, Any]]:
        """Get all feedback for a recommendation.

        Args:
            recommendation_id: The recommendation ID.

        Returns:
            List of feedback dicts.
        """
        try:
            table = self._get_feedback_table()
            resp = self._retry(
                table.scan,
                FilterExpression="recommendation_id = :rid",
                ExpressionAttributeValues={":rid": recommendation_id},
            )
            items = resp.get("Items", [])
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items
        except ClientError:
            return []

    def get_feedback_by_responder(
        self, responder: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Get feedback by responder.

        Args:
            responder: The responder email/ID.
            limit: Maximum number of results.

        Returns:
            List of feedback dicts.
        """
        try:
            table = self._get_feedback_table()
            resp = self._retry(
                table.scan,
                FilterExpression="responder = :r",
                ExpressionAttributeValues={":r": responder},
            )
            items = resp.get("Items", [])
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items[:limit]
        except ClientError:
            return []

    def get_feedback_by_type(
        self, feedback_type: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Get feedback by type.

        Args:
            feedback_type: The feedback type (accepted, rejected, modified).
            limit: Maximum number of results.

        Returns:
            List of feedback dicts.
        """
        try:
            table = self._get_feedback_table()
            resp = self._retry(
                table.scan,
                FilterExpression="feedback_type = :ft",
                ExpressionAttributeValues={":ft": feedback_type},
            )
            items = resp.get("Items", [])
            items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            return items[:limit]
        except ClientError:
            return []

    def get_feedback_statistics(self) -> Dict[str, Any]:
        """Get aggregated feedback statistics.

        Returns:
            Dict with counts by type, average response times, etc.
        """
        try:
            table = self._get_feedback_table()
            resp = self._retry(table.scan)
            items = resp.get("Items", [])

            total = len(items)
            type_counts: Dict[str, int] = {}
            response_times: List[float] = []
            source_counts: Dict[str, int] = {}

            for item in items:
                # Count by type
                fb_type = item.get("feedback_type", "unknown")
                type_counts[fb_type] = type_counts.get(fb_type, 0) + 1

                # Collect response times
                if "response_time_seconds" in item:
                    try:
                        response_times.append(float(item["response_time_seconds"]))
                    except (ValueError, TypeError):
                        pass

                # Count by source
                source = item.get("source", "unknown")
                source_counts[source] = source_counts.get(source, 0) + 1

            avg_response_time = sum(response_times) / len(response_times) if response_times else 0.0

            return {
                "total_feedback": total,
                "by_type": type_counts,
                "by_source": source_counts,
                "avg_response_time_seconds": avg_response_time,
                "acceptance_rate": type_counts.get("accepted", 0) / total if total > 0 else 0.0,
            }
        except ClientError:
            return {"total_feedback": 0, "error": "Failed to get statistics"}

    # ------------------------------------------------------------------
    # Metrics Table Operations
    # ------------------------------------------------------------------
    def _get_metrics_table(self):
        """Get or create reference to Metrics table."""
        table_name = os.getenv("DYNAMODB_METRICS_TABLE", "Metrics")
        return self.dynamodb.Table(table_name)

    def store_metric(self, metric_data: Dict[str, Any]) -> bool:
        """Store a metric in the Metrics table.

        Args:
            metric_data: Dict with metric_name, metric_value, dimensions, etc.

        Returns:
            True if stored successfully, False otherwise.
        """
        try:
            table = self._get_metrics_table()
            item = dict(metric_data)
            item.setdefault("metric_id", str(uuid.uuid4()))
            item.setdefault("recorded_at", self._now_iso())

            # Set TTL if provided (90 days default)
            if "ttl" in item:
                import time
                item["ttl_expiry"] = int(time.time()) + item["ttl"]

            # Convert floats to Decimal for DynamoDB
            item = self._to_dynamo(item)

            self._retry(table.put_item, Item=item)
            return True
        except ClientError:
            return False

    def get_metrics(
        self,
        metric_name: str,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get metrics by name and optional time range.

        Args:
            metric_name: The metric name.
            start_time: Start of time range (ISO format).
            end_time: End of time range (ISO format).
            limit: Maximum number of results.

        Returns:
            List of metric dicts.
        """
        try:
            table = self._get_metrics_table()

            filter_parts = ["metric_name = :mn"]
            expr_values: Dict[str, Any] = {":mn": metric_name}
            expr_names: Dict[str, str] = {}

            if start_time and end_time:
                filter_parts.append("recorded_at BETWEEN :start AND :end")
                expr_values[":start"] = start_time
                expr_values[":end"] = end_time
            elif start_time:
                filter_parts.append("recorded_at >= :start")
                expr_values[":start"] = start_time
            elif end_time:
                filter_parts.append("recorded_at <= :end")
                expr_values[":end"] = end_time

            kwargs: Dict[str, Any] = {
                "FilterExpression": " AND ".join(filter_parts),
                "ExpressionAttributeValues": expr_values,
            }
            if expr_names:
                kwargs["ExpressionAttributeNames"] = expr_names

            resp = self._retry(table.scan, **kwargs)
            items = resp.get("Items", [])
            items.sort(key=lambda x: x.get("recorded_at", ""), reverse=True)
            return items[:limit]
        except ClientError:
            return []

    def get_metrics_aggregated(
        self,
        metric_name: str,
        days: int = 7,
    ) -> Dict[str, float]:
        """Get aggregated metrics for the last N days.

        Args:
            metric_name: The metric name.
            days: Number of days to look back.

        Returns:
            Dict mapping dates to aggregated values.
        """
        from datetime import datetime, timedelta, timezone

        try:
            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(days=days)

            metrics = self.get_metrics(
                metric_name,
                start_time=start_time.isoformat(),
                end_time=end_time.isoformat(),
                limit=1000,
            )

            # Aggregate by date
            by_date: Dict[str, float] = {}
            for m in metrics:
                recorded = m.get("recorded_at", "")
                if recorded:
                    date = recorded[:10]  # YYYY-MM-DD
                    value = float(m.get("metric_value", 0))
                    by_date[date] = by_date.get(date, 0) + value

            return by_date
        except (ClientError, KeyError, ValueError, TypeError):
            return {}

    # ------------------------------------------------------------------
    # Campaigns Table Operations
    # ------------------------------------------------------------------
    def _get_campaigns_table(self):
        """Get or create reference to Campaigns table."""
        table_name = os.getenv("DYNAMODB_CAMPAIGNS_TABLE", "Campaigns")
        return self.dynamodb.Table(table_name)

    def store_campaign(self, campaign_data: Dict[str, Any]) -> bool:
        """Store a campaign in the Campaigns table.

        Args:
            campaign_data: Dict with campaign_id, primary_ioc, ioc_type, etc.

        Returns:
            True if stored successfully, False otherwise.
        """
        try:
            table = self._get_campaigns_table()
            item = dict(campaign_data)
            item.setdefault("campaign_id", str(uuid.uuid4()))
            item.setdefault("created_at", self._now_iso())
            item.setdefault("updated_at", self._now_iso())

            # Convert sets to lists for DynamoDB
            if "all_iocs" in item and isinstance(item["all_iocs"], set):
                item["all_iocs"] = list(item["all_iocs"])
            if "clients_affected" in item and isinstance(item["clients_affected"], set):
                item["clients_affected"] = list(item["clients_affected"])

            # Convert floats to Decimal for DynamoDB
            item = self._to_dynamo(item)

            self._retry(table.put_item, Item=item)
            return True
        except ClientError:
            return False

    def get_campaign(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        """Get a specific campaign by ID.

        Args:
            campaign_id: The campaign ID (partition key).

        Returns:
            Campaign dict if found, None otherwise.
        """
        try:
            table = self._get_campaigns_table()
            resp = self._retry(
                table.get_item,
                Key={"campaign_id": campaign_id}
            )
            return self._from_item(resp.get("Item"))
        except ClientError:
            return None

    def get_campaign_by_id(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        """Get a campaign by its campaign_id (alias for get_campaign).

        Args:
            campaign_id: The campaign ID (partition key).

        Returns:
            Campaign dict if found, None otherwise.
        """
        return self.get_campaign(campaign_id)

    def get_campaigns_by_status(
        self, status: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Get campaigns by status.

        Args:
            status: The campaign status (active, monitoring, resolved).
            limit: Maximum number of results.

        Returns:
            List of campaign dicts.
        """
        try:
            table = self._get_campaigns_table()
            resp = self._retry(
                table.scan,
                FilterExpression="#st = :s",
                ExpressionAttributeNames={"#st": "status"},
                ExpressionAttributeValues={":s": status},
            )
            items = resp.get("Items", [])
            items.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
            return items[:limit]
        except ClientError:
            return []

    def update_campaign(
        self,
        campaign_id: str,
        updates: Dict[str, Any],
    ) -> bool:
        """Update a campaign.

        Args:
            campaign_id: The campaign ID (partition key).
            updates: Fields to update.

        Returns:
            True if updated successfully, False otherwise.
        """
        try:
            table = self._get_campaigns_table()

            # Build update expression
            update_parts = []
            expr_names: Dict[str, str] = {}
            expr_values: Dict[str, Any] = {}

            for key, value in updates.items():
                # Handle reserved words
                attr_name = f"#{key}"
                attr_value = f":{key}"
                expr_names[attr_name] = key

                # Convert sets to lists
                if isinstance(value, set):
                    value = list(value)

                expr_values[attr_value] = self._to_dynamo(value)
                update_parts.append(f"{attr_name} = {attr_value}")

            # Always update updated_at
            update_parts.append("#ua = :ua")
            expr_names["#ua"] = "updated_at"
            expr_values[":ua"] = self._now_iso()

            update_expr = "SET " + ", ".join(update_parts)

            self._retry(
                table.update_item,
                Key={"campaign_id": campaign_id},
                UpdateExpression=update_expr,
                ExpressionAttributeNames=expr_names,
                ExpressionAttributeValues=expr_values,
            )
            return True
        except ClientError:
            return False

    def add_ticket_to_campaign(
        self,
        campaign_id: str,
        ticket_id: str,
        new_iocs: Optional[List[str]] = None,
        client: Optional[str] = None,
    ) -> bool:
        """Add a ticket to an existing campaign.

        Args:
            campaign_id: The campaign ID (partition key).
            ticket_id: Ticket ID to add.
            new_iocs: Additional IOCs from this ticket.
            client: Client name if known.

        Returns:
            True if updated successfully, False otherwise.
        """
        try:
            table = self._get_campaigns_table()

            update_expr = "SET ticket_count = ticket_count + :one, #ua = :ua"
            update_expr += " ADD ticket_ids :tid"
            expr_names = {"#ua": "updated_at"}
            expr_values: Dict[str, Any] = {
                ":one": 1,
                ":ua": self._now_iso(),
                ":tid": {ticket_id},
            }

            if new_iocs:
                update_expr += ", all_iocs :iocs"
                expr_values[":iocs"] = set(new_iocs)

            if client:
                update_expr += ", clients_affected :client"
                expr_values[":client"] = {client}

            self._retry(
                table.update_item,
                Key={"campaign_id": campaign_id},
                UpdateExpression=update_expr,
                ExpressionAttributeNames=expr_names,
                ExpressionAttributeValues=expr_values,
            )
            return True
        except ClientError:
            return False

    def get_campaign_statistics(self) -> Dict[str, Any]:
        """Get aggregated campaign statistics.

        Returns:
            Dict with counts by status, total tickets affected, etc.
        """
        try:
            table = self._get_campaigns_table()
            resp = self._retry(table.scan)
            items = resp.get("Items", [])

            total = len(items)
            status_counts: Dict[str, int] = {}
            total_tickets = 0
            total_clients: set = set()
            ioc_type_counts: Dict[str, int] = {}

            for item in items:
                # Count by status
                status = item.get("status", "unknown")
                status_counts[status] = status_counts.get(status, 0) + 1

                # Sum tickets
                total_tickets += int(item.get("ticket_count", 0))

                # Collect clients
                clients = item.get("clients_affected", [])
                if isinstance(clients, list):
                    total_clients.update(clients)

                # Count by IOC type
                ioc_type = item.get("ioc_type", "unknown")
                ioc_type_counts[ioc_type] = ioc_type_counts.get(ioc_type, 0) + 1

            return {
                "total_campaigns": total,
                "by_status": status_counts,
                "by_ioc_type": ioc_type_counts,
                "total_tickets_in_campaigns": total_tickets,
                "total_clients_affected": len(total_clients),
            }
        except ClientError:
            return {"total_campaigns": 0, "error": "Failed to get statistics"}
