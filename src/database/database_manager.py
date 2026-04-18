import sqlite3
import csv
import os
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, date
from typing import List, Dict, Any, Optional, Tuple
import json

logger = logging.getLogger(__name__)


class DatabaseManager:
    """SQLite database manager for security tickets with thread-safe connection handling"""

    def __init__(self, db_path: str = "security_tickets.db"):
        self.db_path = db_path
        self.conn = None
        self._lock = threading.Lock()
        self._local = threading.local()  # Thread-local storage for connections
        self._initialize_database()

    def _get_connection(self) -> sqlite3.Connection:
        """Get a thread-local database connection."""
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            self._local.conn = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                timeout=30.0
            )
            self._local.conn.row_factory = sqlite3.Row
        return self._local.conn

    @contextmanager
    def _transaction(self):
        """Context manager for database transactions with proper rollback."""
        conn = self._get_connection()
        try:
            yield conn
            conn.commit()
        except sqlite3.Error:
            conn.rollback()
            raise
    
    def _initialize_database(self) -> None:
        """Initialize the database and create tables if they don't exist"""
        try:
            with self._transaction() as conn:
                # Create tickets table
                conn.execute('''
                    CREATE TABLE IF NOT EXISTS tickets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_number TEXT UNIQUE NOT NULL,
                        title TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created TEXT NOT NULL,
                        last_updated TEXT NOT NULL,
                        details TEXT,
                        defendify_link TEXT,
                        priority_score INTEGER,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')

                # Create indexes for better performance
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_severity ON tickets(severity)
                ''')
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_status ON tickets(status)
                ''')
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_priority ON tickets(priority_score)
                ''')
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_created ON tickets(created)
                ''')
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_status_priority ON tickets(status, priority_score DESC)
                ''')
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_severity_status ON tickets(severity, status)
                ''')

                # Add VirusTotal results column if it doesn't exist
                try:
                    conn.execute('''
                        ALTER TABLE tickets ADD COLUMN virustotal_results TEXT
                    ''')
                except sqlite3.OperationalError:
                    # Column already exists
                    pass

                # Add analysis_results column if it doesn't exist
                try:
                    conn.execute('''
                        ALTER TABLE tickets ADD COLUMN analysis_results TEXT
                    ''')
                except sqlite3.OperationalError:
                    # Column already exists
                    pass

                # Add intelligent_analysis column if it doesn't exist (for new AI analyst)
                try:
                    conn.execute('''
                        ALTER TABLE tickets ADD COLUMN intelligent_analysis TEXT
                    ''')
                except sqlite3.OperationalError:
                    # Column already exists
                    pass

                # Add analysis_health column if it doesn't exist (health tracking)
                try:
                    conn.execute('''
                        ALTER TABLE tickets ADD COLUMN analysis_health TEXT
                    ''')
                except sqlite3.OperationalError:
                    # Column already exists
                    pass

                # Add index on updated_at for queries
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_updated_at ON tickets(updated_at DESC)
                ''')

                # Audit trail table for compliance tracking
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ticket_audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_number TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        old_value TEXT,
                        new_value TEXT,
                        changed_by TEXT DEFAULT 'system',
                        changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        metadata TEXT
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_case ON ticket_audit(case_number, changed_at DESC)")

                # Structured IOC storage for queryable lookups
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ticket_iocs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_number TEXT NOT NULL,
                        ioc_type TEXT NOT NULL,
                        ioc_value TEXT NOT NULL,
                        source TEXT DEFAULT 'extraction',
                        verdict TEXT,
                        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        metadata TEXT,
                        UNIQUE(case_number, ioc_type, ioc_value)
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_iocs_case ON ticket_iocs(case_number)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_iocs_value ON ticket_iocs(ioc_value, ioc_type)")

                # Materialized analysis fields for efficient dashboard queries
                for col_name, col_type in [("ai_verdict", "TEXT"), ("ai_confidence", "REAL"), ("threat_type", "TEXT")]:
                    try:
                        conn.execute(f"ALTER TABLE tickets ADD COLUMN {col_name} {col_type}")
                    except sqlite3.OperationalError:
                        pass  # Column already exists

                # Auto-populate materialized fields when analysis_results is updated
                conn.execute("""
                    CREATE TRIGGER IF NOT EXISTS extract_analysis_fields
                    AFTER UPDATE OF analysis_results ON tickets
                    WHEN NEW.analysis_results IS NOT NULL
                    BEGIN
                        UPDATE tickets SET
                            ai_verdict = json_extract(NEW.analysis_results, '$.verdict.verdict_type'),
                            ai_confidence = json_extract(NEW.analysis_results, '$.confidence_assessment.overall_confidence'),
                            threat_type = json_extract(NEW.analysis_results, '$.threat_type')
                        WHERE case_number = NEW.case_number;
                    END
                """)

                # Analysis versioning table
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS analysis_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        case_number TEXT NOT NULL,
                        analysis_version INTEGER NOT NULL,
                        analysis_type TEXT NOT NULL DEFAULT 'full',
                        analysis_data TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        is_latest BOOLEAN DEFAULT 1
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_analysis_history_case ON analysis_history(case_number, is_latest)")

                # Indexes on materialized fields for dashboard filtering
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_verdict ON tickets(ai_verdict)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_confidence ON tickets(ai_confidence)")

                # System-wide audit log for DATES
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS audit_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        ticket_id TEXT,
                        actor TEXT NOT NULL DEFAULT 'system',
                        channel TEXT,
                        status TEXT NOT NULL DEFAULT 'success',
                        summary TEXT NOT NULL DEFAULT '',
                        details TEXT,
                        correlation_id TEXT
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_ticket ON audit_log(ticket_id, timestamp DESC)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_event_type ON audit_log(event_type, timestamp DESC)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp DESC)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_correlation ON audit_log(correlation_id)")

            # Keep a reference for backward compatibility
            self.conn = self._get_connection()
            logger.info(f"Database initialized successfully: {self.db_path}")

        except sqlite3.Error as e:
            logger.error(f"Database initialization error: {e}")
            raise
    
    def import_csv(self, csv_path: str) -> Tuple[int, List[str]]:
        """Import tickets from CSV file"""
        if not os.path.exists(csv_path):
            raise FileNotFoundError(f"CSV file not found: {csv_path}")

        imported_count = 0
        errors = []

        try:
            with self._transaction() as conn:
                with open(csv_path, 'r', encoding='utf-8') as file:
                    # Skip header row
                    reader = csv.DictReader(file)

                    for row_num, row in enumerate(reader, start=2):  # +1 for header
                        try:
                            self._insert_ticket(row, conn)
                            imported_count += 1

                        except Exception as e:
                            errors.append(f"Row {row_num}: {str(e)}")
                            continue

        except Exception as e:
            errors.append(f"CSV processing error: {str(e)}")

        return imported_count, errors

    def _insert_ticket(self, row: Dict[str, str], conn: Optional[sqlite3.Connection] = None) -> None:
        """Insert a single ticket into the database"""
        if conn is None:
            conn = self._get_connection()

        # Calculate priority score based on severity
        priority_score = self._calculate_priority_score(row.get('Severity', 'low'))

        conn.execute('''
            INSERT OR REPLACE INTO tickets
            (case_number, title, severity, status, created, last_updated, details, defendify_link, priority_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            row.get('Case number', '').strip(),
            row.get('Title', '').strip(),
            row.get('Severity', 'low').lower(),
            row.get('Status', 'pending').lower(),
            row.get('Created', '').strip(),
            row.get('Last updated', '').strip(),
            row.get('Details', '').strip(),
            row.get('Defendify link', '').strip(),
            priority_score
        ))
    
    def _calculate_priority_score(self, severity: str) -> int:
        """Calculate priority score based on severity level"""
        severity_map = {
            'critical': 100,
            'high': 80,
            'medium': 60,
            'low': 40,
            'info': 20
        }
        return severity_map.get(severity.lower(), 40)
    
    def get_highest_priority_ticket(self, filters: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """Get the highest priority ticket based on filters"""
        query = "SELECT * FROM tickets WHERE 1=1"
        params = []
        
        if filters:
            if 'status' in filters:
                query += " AND status = ?"
                params.append(filters['status'])
            
            if 'severity' in filters:
                query += " AND severity = ?"
                params.append(filters['severity'])
            
            if 'not_status' in filters:
                query += " AND status != ?"
                params.append(filters['not_status'])
        
        query += " ORDER BY priority_score DESC, created DESC LIMIT 1"

        try:
            conn = self._get_connection()
            cursor = conn.execute(query, params)
            row = cursor.fetchone()
            return dict(row) if row else None

        except sqlite3.Error as e:
            logger.error(f"Database error: {e}")
            return None

    def get_tickets(self, filters: Optional[Dict[str, Any]] = None, limit: int = 10, offset: int = 0) -> List[Dict[str, Any]]:
        """Get multiple tickets with filters and pagination"""
        query = "SELECT * FROM tickets WHERE 1=1"
        params = []

        if filters:
            if 'status' in filters:
                query += " AND status = ?"
                params.append(filters['status'])

            if 'status_in' in filters:
                placeholders = ', '.join(['?'] * len(filters['status_in']))
                query += f" AND status IN ({placeholders})"
                params.extend(filters['status_in'])

            if 'severity' in filters:
                query += " AND severity = ?"
                params.append(filters['severity'])

            if 'min_priority' in filters:
                query += " AND priority_score >= ?"
                params.append(filters['min_priority'])

            if 'max_priority' in filters:
                query += " AND priority_score <= ?"
                params.append(filters['max_priority'])

            if 'unanalyzed' in filters and filters['unanalyzed']:
                query += " AND (analysis_results IS NULL OR analysis_results = '')"

        query += " ORDER BY priority_score DESC, created DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        try:
            conn = self._get_connection()
            cursor = conn.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

        except sqlite3.Error as e:
            logger.error(f"Database error: {e}")
            return []

    def get_tickets_summary(self, filters: Optional[Dict[str, Any]] = None, limit: int = 10, offset: int = 0) -> List[Dict[str, Any]]:
        """Get multiple tickets with lightweight columns (excludes analysis_results and virustotal_results blobs).
        Includes a truncated details snippet for search preview."""
        query = """SELECT id, case_number, title, severity, status, priority_score,
                   created, last_updated, defendify_link, created_at, updated_at,
                   SUBSTR(details, 1, 200) AS details
                   FROM tickets WHERE 1=1"""
        params = []

        if filters:
            if 'status' in filters:
                query += " AND status = ?"
                params.append(filters['status'])

            if 'status_in' in filters:
                placeholders = ', '.join(['?'] * len(filters['status_in']))
                query += f" AND status IN ({placeholders})"
                params.extend(filters['status_in'])

            if 'severity' in filters:
                query += " AND severity = ?"
                params.append(filters['severity'])

            if 'min_priority' in filters:
                query += " AND priority_score >= ?"
                params.append(filters['min_priority'])

            if 'max_priority' in filters:
                query += " AND priority_score <= ?"
                params.append(filters['max_priority'])

        query += " ORDER BY priority_score DESC, created DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        try:
            conn = self._get_connection()
            cursor = conn.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

        except sqlite3.Error as e:
            logger.error(f"Database error: {e}")
            return []

    def get_ticket_count(self, filters: Optional[Dict[str, Any]] = None) -> int:
        """Get total count of tickets with optional filters"""
        query = "SELECT COUNT(*) as count FROM tickets WHERE 1=1"
        params = []

        if filters:
            if 'status' in filters:
                query += " AND status = ?"
                params.append(filters['status'])

            if 'status_in' in filters:
                placeholders = ', '.join(['?'] * len(filters['status_in']))
                query += f" AND status IN ({placeholders})"
                params.extend(filters['status_in'])

            if 'severity' in filters:
                query += " AND severity = ?"
                params.append(filters['severity'])

        try:
            conn = self._get_connection()
            cursor = conn.execute(query, params)
            result = cursor.fetchone()
            return result['count'] if result else 0

        except sqlite3.Error as e:
            logger.error(f"Database error: {e}")
            return 0
    
    def update_ticket_status(self, case_number: str, status: str) -> bool:
        """Update ticket status"""
        try:
            with self._transaction() as conn:
                # Capture old status for audit trail
                cursor = conn.execute(
                    "SELECT status FROM tickets WHERE case_number = ?",
                    (case_number,),
                )
                row = cursor.fetchone()
                old_status = row["status"] if row else None

                conn.execute('''
                    UPDATE tickets
                    SET status = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE case_number = ?
                ''', (status.lower(), case_number))

                # Log audit inside same transaction
                conn.execute(
                    "INSERT INTO ticket_audit (case_number, event_type, old_value, new_value, changed_by) VALUES (?, ?, ?, ?, ?)",
                    (case_number, "status_change", old_status, status.lower(), "system"),
                )
            return True

        except sqlite3.Error as e:
            logger.error(f"Database error: {e}")
            return False

    def get_ticket_by_case_number(self, case_number: str) -> Optional[Dict[str, Any]]:
        """Get ticket by case number"""
        try:
            conn = self._get_connection()
            cursor = conn.execute('''
                SELECT * FROM tickets WHERE case_number = ?
            ''', (case_number,))
            row = cursor.fetchone()
            return dict(row) if row else None

        except sqlite3.Error as e:
            logger.error(f"Database error: {e}")
            return None

    def get_statistics(self) -> Dict[str, Any]:
        """Get database statistics"""
        try:
            conn = self._get_connection()

            # Total tickets
            cursor = conn.execute("SELECT COUNT(*) as total FROM tickets")
            total = cursor.fetchone()['total']

            # Status counts
            cursor = conn.execute('''
                SELECT status, COUNT(*) as count FROM tickets GROUP BY status
            ''')
            status_counts = {row['status']: row['count'] for row in cursor.fetchall()}

            # Severity counts
            cursor = conn.execute('''
                SELECT severity, COUNT(*) as count FROM tickets GROUP BY severity
            ''')
            severity_counts = {row['severity']: row['count'] for row in cursor.fetchall()}

            # Average priority
            cursor = conn.execute("SELECT AVG(priority_score) as avg FROM tickets")
            avg_priority = cursor.fetchone()['avg'] or 0

            return {
                'total_tickets': total,
                'status_counts': status_counts,
                'severity_counts': severity_counts,
                'average_priority': round(avg_priority, 2)
            }

        except sqlite3.Error as e:
            logger.error(f"Database error: {e}")
            return {}

    def get_dashboard_stats(self) -> Dict[str, Any]:
        """Get dashboard statistics using SQL aggregation (no BLOB loading)."""
        try:
            conn = self._get_connection()

            cursor = conn.execute("SELECT COUNT(*) as total FROM tickets")
            total = cursor.fetchone()['total']

            cursor = conn.execute("SELECT status, COUNT(*) as count FROM tickets GROUP BY status")
            status_counts = {row['status']: row['count'] for row in cursor.fetchall()}

            cursor = conn.execute("SELECT severity, COUNT(*) as count FROM tickets GROUP BY severity")
            severity_counts = {row['severity']: row['count'] for row in cursor.fetchall()}

            cursor = conn.execute(
                "SELECT COUNT(*) as count FROM tickets WHERE analysis_results IS NOT NULL AND analysis_results != ''"
            )
            analyzed_count = cursor.fetchone()['count']

            cursor = conn.execute(
                """SELECT COUNT(*) as count FROM tickets
                   WHERE status IN ('open', 'new', 'pending')
                   AND (analysis_results IS NULL OR analysis_results = '')"""
            )
            pending_analysis = cursor.fetchone()['count']

            cursor = conn.execute(
                """SELECT COUNT(*) as count FROM tickets
                   WHERE status NOT IN ('closed', 'resolved', 'completed')
                   AND severity IN ('critical', 'high')"""
            )
            active_threats = cursor.fetchone()['count']

            return {
                'total_tickets': total,
                'status_counts': status_counts,
                'severity_counts': severity_counts,
                'analyzed_count': analyzed_count,
                'pending_analysis': pending_analysis,
                'active_threats': active_threats,
                'average_priority': 0,
            }

        except sqlite3.Error as e:
            logger.error(f"Dashboard stats error: {e}")
            return {
                'total_tickets': 0, 'status_counts': {}, 'severity_counts': {},
                'analyzed_count': 0, 'pending_analysis': 0, 'active_threats': 0,
                'average_priority': 0,
            }

    def get_sla_risk_count(self, sla_hours: int = 4) -> int:
        """Count open tickets older than the SLA threshold (default 4 hours)."""
        try:
            conn = self._get_connection()
            cursor = conn.execute(
                """SELECT COUNT(*) as count FROM tickets
                   WHERE LOWER(status) IN ('open', 'pending', 'new', 'processing')
                   AND datetime(created) < datetime('now', ?)""",
                (f'-{sla_hours} hours',)
            )
            return cursor.fetchone()['count']
        except sqlite3.Error as e:
            logger.error(f"SLA risk count error: {e}")
            return 0

    def get_ticket_trend(self, days: int = 7) -> List[Dict[str, Any]]:
        """Get ticket volume trend by day for the past N days using SQL aggregation.

        Zero-fills missing days so the chart shows continuous data without gaps.
        """
        try:
            conn = self._get_connection()
            cursor = conn.execute(
                """SELECT DATE(created) as date,
                          COUNT(*) as count,
                          SUM(CASE WHEN LOWER(severity) = 'critical' THEN 1 ELSE 0 END) as critical,
                          SUM(CASE WHEN LOWER(severity) = 'high' THEN 1 ELSE 0 END) as high,
                          SUM(CASE WHEN LOWER(severity) = 'medium' THEN 1 ELSE 0 END) as medium,
                          SUM(CASE WHEN LOWER(severity) = 'low' THEN 1 ELSE 0 END) as low
                   FROM tickets
                   WHERE DATE(created) >= DATE('now', ?)
                   GROUP BY DATE(created)
                   ORDER BY date ASC""",
                (f'-{days} days',)
            )
            rows = {row['date']: dict(row) for row in cursor.fetchall()}

            # Zero-fill missing days for continuous chart data
            result = []
            today = date.today()
            for i in range(days, -1, -1):
                d = (today - timedelta(days=i)).isoformat()
                if d in rows:
                    result.append(rows[d])
                else:
                    result.append({"date": d, "count": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
            return result

        except sqlite3.Error as e:
            logger.error(f"Ticket trend error: {e}")
            return []

    def close(self) -> None:
        """Close database connection for current thread"""
        if hasattr(self._local, 'conn') and self._local.conn:
            try:
                self._local.conn.close()
            except sqlite3.Error as e:
                logger.warning(f"Error closing thread-local connection: {e}")
            finally:
                self._local.conn = None
        # Also close the main connection reference
        if self.conn:
            try:
                self.conn.close()
            except sqlite3.Error as e:
                logger.warning(f"Error closing main connection: {e}")
            finally:
                self.conn = None
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
    
    def store_virustotal_results(self, ticket_case_number: str, vt_results: Dict[str, Any]) -> bool:
        """Store VirusTotal results in database"""
        try:
            # Convert results to JSON for storage
            results_json = json.dumps(vt_results)

            # Update ticket with VirusTotal data using transaction
            with self._transaction() as conn:
                conn.execute('''
                    UPDATE tickets
                    SET virustotal_results = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE case_number = ?
                ''', (results_json, ticket_case_number))
            return True

        except Exception as e:
            logger.error(f"Database error storing VirusTotal results: {e}")
            return False

    def get_virustotal_results(self, ticket_case_number: str) -> Optional[Dict[str, Any]]:
        """Retrieve VirusTotal results from database"""
        try:
            conn = self._get_connection()
            cursor = conn.execute('''
                SELECT virustotal_results FROM tickets WHERE case_number = ?
            ''', (ticket_case_number,))
            row = cursor.fetchone()

            if row and row['virustotal_results']:
                try:
                    return json.loads(row['virustotal_results'])
                except json.JSONDecodeError as e:
                    logger.error(f"Invalid JSON in virustotal_results for {ticket_case_number}: {e}")
                    return None
            return None

        except Exception as e:
            logger.error(f"Database error retrieving VirusTotal results: {e}")
            return None

    def store_analysis_results(self, ticket_case_number: str, analysis_results: Dict[str, Any]) -> bool:
        """Store full analysis results in database with versioning."""
        try:
            results_json = json.dumps(analysis_results)

            with self._transaction() as conn:
                # Verify ticket exists before creating history records
                cursor = conn.execute(
                    "SELECT 1 FROM tickets WHERE case_number = ?",
                    (ticket_case_number,),
                )
                if not cursor.fetchone():
                    logger.warning(f"Cannot store analysis: ticket {ticket_case_number} not found")
                    return False

                # Determine version number
                cursor = conn.execute(
                    "SELECT COALESCE(MAX(analysis_version), 0) FROM analysis_history WHERE case_number = ?",
                    (ticket_case_number,),
                )
                next_version = cursor.fetchone()[0] + 1

                # Mark previous versions as not latest
                conn.execute(
                    "UPDATE analysis_history SET is_latest = 0 WHERE case_number = ? AND is_latest = 1",
                    (ticket_case_number,),
                )

                # Insert new version
                analysis_type = "reanalysis" if next_version > 1 else "full"
                conn.execute(
                    "INSERT INTO analysis_history (case_number, analysis_version, analysis_type, analysis_data, is_latest) VALUES (?, ?, ?, ?, 1)",
                    (ticket_case_number, next_version, analysis_type, results_json),
                )

                # Update main table (backward compat)
                conn.execute('''
                    UPDATE tickets
                    SET analysis_results = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE case_number = ?
                ''', (results_json, ticket_case_number))

                # Audit log
                conn.execute(
                    "INSERT INTO ticket_audit (case_number, event_type, old_value, new_value, changed_by) VALUES (?, ?, ?, ?, ?)",
                    (ticket_case_number, "analysis_run", None, f"v{next_version}", "system"),
                )
            return True

        except Exception as e:
            logger.error(f"Database error storing analysis results: {e}")
            return False

    def get_analysis_history(self, case_number: str) -> list:
        """Get all analysis versions for a ticket, newest first."""
        try:
            conn = self._get_connection()
            cursor = conn.execute(
                "SELECT * FROM analysis_history WHERE case_number = ? ORDER BY analysis_version DESC",
                (case_number,),
            )
            return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get analysis history: {e}")
            return []

    def store_intelligent_analysis(self, ticket_case_number: str, ia_report: Dict[str, Any]) -> bool:
        """
        Store intelligent analyst report in database.

        This is stored separately from analysis_results to maintain backward compatibility
        and allow side-by-side comparison of old vs new systems.
        """
        try:
            # Convert report to JSON for storage
            ia_json = json.dumps(ia_report)

            # Update ticket with intelligent analysis data using transaction
            with self._transaction() as conn:
                conn.execute('''
                    UPDATE tickets
                    SET intelligent_analysis = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE case_number = ?
                ''', (ia_json, ticket_case_number))
            return True

        except Exception as e:
            logger.error(f"Database error storing intelligent analysis: {e}")
            return False

    def get_intelligent_analysis(self, ticket_case_number: str) -> Optional[Dict[str, Any]]:
        """Retrieve intelligent analysis report from database"""
        try:
            conn = self._get_connection()
            cursor = conn.execute('''
                SELECT intelligent_analysis
                FROM tickets
                WHERE case_number = ?
            ''', (ticket_case_number,))

            row = cursor.fetchone()
            if row and row['intelligent_analysis']:
                return json.loads(row['intelligent_analysis'])
            return None

        except Exception as e:
            logger.error(f"Database error retrieving intelligent analysis: {e}")
            return None

    def store_analysis_health(self, ticket_case_number: str, health_data: Dict[str, Any]) -> bool:
        """Store analysis health report in database."""
        try:
            health_json = json.dumps(health_data)
            with self._transaction() as conn:
                conn.execute('''
                    UPDATE tickets
                    SET analysis_health = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE case_number = ?
                ''', (health_json, ticket_case_number))
            return True
        except Exception as e:
            logger.error(f"Database error storing analysis health: {e}")
            return False

    def get_analysis_health(self, ticket_case_number: str) -> Optional[Dict[str, Any]]:
        """Retrieve analysis health report from database."""
        try:
            conn = self._get_connection()
            cursor = conn.execute('''
                SELECT analysis_health FROM tickets WHERE case_number = ?
            ''', (ticket_case_number,))
            row = cursor.fetchone()
            if row and row['analysis_health']:
                return json.loads(row['analysis_health'])
            return None
        except Exception as e:
            logger.error(f"Database error retrieving analysis health: {e}")
            return None

    def get_analysis_results(self, ticket_case_number: str) -> Optional[Dict[str, Any]]:
        """Retrieve analysis results from database"""
        try:
            conn = self._get_connection()
            cursor = conn.execute('''
                SELECT analysis_results FROM tickets WHERE case_number = ?
            ''', (ticket_case_number,))
            row = cursor.fetchone()

            if row and row['analysis_results']:
                try:
                    return json.loads(row['analysis_results'])
                except json.JSONDecodeError as e:
                    logger.error(f"Invalid JSON in analysis_results for {ticket_case_number}: {e}")
                    return None
            return None

        except Exception as e:
            logger.error(f"Database error retrieving analysis results: {e}")
            return None

    def log_audit_event(self, case_number: str, event_type: str, old_value=None, new_value=None, changed_by="system", metadata=None) -> None:
        """Log an audit event for a ticket."""
        try:
            with self._transaction() as conn:
                conn.execute(
                    "INSERT INTO ticket_audit (case_number, event_type, old_value, new_value, changed_by, metadata) VALUES (?, ?, ?, ?, ?, ?)",
                    (case_number, event_type, old_value, new_value, changed_by, json.dumps(metadata) if metadata else None)
                )
        except Exception as e:
            logger.warning(f"Failed to log audit event: {e}")

    def get_audit_trail(self, case_number: str, limit: int = 50) -> list:
        """Get audit trail for a ticket, most recent first."""
        try:
            conn = self._get_connection()
            cursor = conn.execute(
                "SELECT * FROM ticket_audit WHERE case_number = ? ORDER BY changed_at DESC, id DESC LIMIT ?",
                (case_number, limit)
            )
            return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get audit trail: {e}")
            return []

    def store_iocs(self, case_number: str, iocs: list) -> int:
        """Store extracted IOCs for a ticket.

        Args:
            case_number: Ticket case number
            iocs: List of dicts with keys: type, value, source (optional), verdict (optional), metadata (optional)

        Returns:
            Number of IOCs stored
        """
        if not iocs:
            return 0
        try:
            count = 0
            with self._transaction() as conn:
                for ioc in iocs:
                    ioc_type = ioc.get("type", "unknown")
                    ioc_value = ioc.get("value", "")
                    if not ioc_value:
                        continue
                    conn.execute(
                        "INSERT OR IGNORE INTO ticket_iocs (case_number, ioc_type, ioc_value, source, verdict, metadata) VALUES (?, ?, ?, ?, ?, ?)",
                        (case_number, ioc_type, ioc_value, ioc.get("source", "extraction"), ioc.get("verdict"), json.dumps(ioc.get("metadata")) if ioc.get("metadata") else None)
                    )
                    count += 1
            return count
        except Exception as e:
            logger.error(f"Failed to store IOCs: {e}")
            return 0

    def get_iocs_for_ticket(self, case_number: str) -> list:
        """Get all IOCs for a ticket."""
        try:
            conn = self._get_connection()
            cursor = conn.execute(
                "SELECT * FROM ticket_iocs WHERE case_number = ? ORDER BY first_seen DESC",
                (case_number,)
            )
            return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get IOCs: {e}")
            return []

    def get_tickets_by_ioc(self, ioc_value: str) -> list:
        """Find all tickets containing a specific IOC value."""
        try:
            conn = self._get_connection()
            cursor = conn.execute(
                "SELECT DISTINCT case_number FROM ticket_iocs WHERE ioc_value = ?",
                (ioc_value,)
            )
            return [row["case_number"] for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to find tickets by IOC: {e}")
            return []

    # Alias for spec compatibility
    get_iocs_by_value = get_tickets_by_ioc

    def find_similar_tickets(
        self,
        current_ticket: Dict[str, Any],
        iocs: Optional[Dict[str, List[str]]] = None,
        limit: int = 20,
        days_back: int = 90
    ) -> List[Dict[str, Any]]:
        """Find historically similar tickets based on IOCs, severity, and text similarity.

        Args:
            current_ticket: The current ticket being analyzed
            iocs: Dict of IOC types to values (e.g., {'file_hashes': [...], 'ip_addresses': [...]})
            limit: Maximum number of similar tickets to return
            days_back: How many days back to search

        Returns:
            List of similar tickets with similarity scores
        """
        similar_tickets = []
        current_case = current_ticket.get('case_number', '')
        current_title = (current_ticket.get('title') or '').lower()
        current_details = (current_ticket.get('details') or '').lower()
        current_severity = current_ticket.get('severity', 'medium').lower()

        # Validate days_back to prevent SQL injection
        try:
            days_back = abs(int(days_back))
        except (TypeError, ValueError):
            days_back = 90

        try:
            conn = self._get_connection()
            # Get recent resolved/closed tickets for comparison
            # Fixed SQL injection: use proper parameter binding for days calculation
            cursor = conn.execute('''
                SELECT * FROM tickets
                WHERE case_number != ?
                AND status IN ('resolved', 'closed', 'completed')
                AND datetime(created) >= datetime('now', '-' || ? || ' days')
                ORDER BY created DESC
                LIMIT ?
            ''', (current_case, str(days_back), limit * 5))  # Get more to filter

            historical_tickets = [dict(row) for row in cursor.fetchall()]

            for hist_ticket in historical_tickets:
                similarity_score = 0.0
                match_reasons = []

                hist_title = (hist_ticket.get('title') or '').lower()
                hist_details = (hist_ticket.get('details') or '').lower()
                hist_severity = hist_ticket.get('severity', 'medium').lower()
                hist_combined = f"{hist_title} {hist_details}"

                # 1. Check for IOC matches in historical ticket text (highest weight)
                if iocs:
                    for ioc_type, ioc_values in iocs.items():
                        for ioc in ioc_values:
                            if ioc and len(ioc) > 3 and ioc.lower() in hist_combined:
                                similarity_score += 0.4  # Strong signal
                                match_reasons.append(f"IOC match: {ioc_type}")
                                break  # One match per type is enough

                # 2. Severity match
                if current_severity == hist_severity:
                    similarity_score += 0.1
                    match_reasons.append("severity_match")

                # 3. Title keyword overlap (using simple word intersection)
                current_words = set(current_title.split())
                hist_words = set(hist_title.split())
                # Remove common stopwords
                stopwords = {'the', 'a', 'an', 'is', 'are', 'was', 'were', 'on', 'in', 'at', 'to', 'for', '-', ''}
                current_words = current_words - stopwords
                hist_words = hist_words - stopwords

                if current_words and hist_words:
                    intersection = current_words & hist_words
                    union = current_words | hist_words
                    if union:
                        jaccard = len(intersection) / len(union)
                        similarity_score += jaccard * 0.25
                        if intersection:
                            match_reasons.append(f"title_keywords: {list(intersection)[:3]}")

                # 4. Check for common threat indicators in both
                threat_keywords = [
                    'malware', 'ransomware', 'phishing', 'trojan', 'virus',
                    'unauthorized', 'breach', 'suspicious', 'anomaly',
                    'exfiltration', 'c2', 'command and control', 'lateral',
                    'credential', 'brute force', 'exploit', 'vulnerability'
                ]
                current_threats = [kw for kw in threat_keywords if kw in current_title or kw in current_details]
                hist_threats = [kw for kw in threat_keywords if kw in hist_title or kw in hist_details]

                common_threats = set(current_threats) & set(hist_threats)
                if common_threats:
                    similarity_score += len(common_threats) * 0.1
                    match_reasons.append(f"threat_type: {list(common_threats)}")

                # Only include if there's meaningful similarity
                if similarity_score >= 0.15:
                    similar_tickets.append({
                        'ticket': hist_ticket,
                        'similarity_score': min(1.0, similarity_score),
                        'match_reasons': match_reasons,
                        'resolution': hist_ticket.get('status'),
                        'severity': hist_severity
                    })

            # Sort by similarity score and limit
            similar_tickets.sort(key=lambda x: x['similarity_score'], reverse=True)
            return similar_tickets[:limit]

        except Exception as e:
            logger.error(f"Database error finding similar tickets: {e}")
            return []

    def get_historical_pattern_stats(self, days_back: int = 90) -> Dict[str, Any]:
        """Get statistics on historical ticket patterns for pattern analysis.

        Returns aggregate stats useful for pattern matching.
        """
        # Validate days_back to prevent SQL injection
        try:
            days_back = abs(int(days_back))
        except (TypeError, ValueError):
            days_back = 90

        try:
            conn = self._get_connection()
            stats = {
                'total_tickets': 0,
                'by_severity': {},
                'common_keywords': [],
                'resolution_rates': {}
            }

            # Total resolved tickets in timeframe
            cursor = conn.execute('''
                SELECT COUNT(*) as count FROM tickets
                WHERE datetime(created) >= datetime('now', '-' || ? || ' days')
            ''', (str(days_back),))
            stats['total_tickets'] = cursor.fetchone()['count']

            # By severity
            cursor = conn.execute('''
                SELECT severity, COUNT(*) as count FROM tickets
                WHERE datetime(created) >= datetime('now', '-' || ? || ' days')
                GROUP BY severity
            ''', (str(days_back),))
            stats['by_severity'] = {row['severity']: row['count'] for row in cursor.fetchall()}

            # Resolution rates by severity
            cursor = conn.execute('''
                SELECT severity,
                       COUNT(*) as total,
                       SUM(CASE WHEN status IN ('resolved', 'closed', 'completed') THEN 1 ELSE 0 END) as resolved
                FROM tickets
                WHERE datetime(created) >= datetime('now', '-' || ? || ' days')
                GROUP BY severity
            ''', (str(days_back),))
            for row in cursor.fetchall():
                if row['total'] > 0:
                    stats['resolution_rates'][row['severity']] = round(row['resolved'] / row['total'], 2)

            return stats

        except Exception as e:
            logger.error(f"Database error getting pattern stats: {e}")
            return {}