"""
O365 Email Ingestion Service for DATES.

Polls a shared mailbox via Microsoft Graph API, parses Defendify
alert emails, and upserts tickets into the database.

Defendify email formats:
  NEW CASE:
    Subject: [CAFbp9GcxWxZ] LOW severity case added in MDR for ExampleOrg
    Body <li>: Case number, Severity, Status
  STATUS UPDATE:
    Subject: [CANxDyFiB9fD] HIGH severity case updated to Pending Customer in MDR for ExampleOrg
    Body <li>: From (old status), To (new status)
"""

import asyncio
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx
import msal

logger = logging.getLogger(__name__)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"

# Subject patterns
# [CAFbp9GcxWxZ] LOW severity case added in MDR for ExampleOrg
_RE_SUBJECT = re.compile(
    r"^\[(?P<case>[A-Za-z0-9]{8,16})\]\s+"
    r"(?P<severity>LOW|MEDIUM|HIGH|CRITICAL)\s+severity\s+case\s+"
    r"(?P<action>added|updated)"
)

# Body: extract <li> fields
_RE_LI = re.compile(r"<li>\s*(?P<key>[^:<]+):\s*(?P<value>[^<]+)</li>", re.IGNORECASE)

# Defendify link from raw HTML
_RE_LINK = re.compile(r'href="(https://links\.defendify\.com/[^"]+)"')


class EmailIngestionService:
    """Polls an O365 mailbox for Defendify alert emails and ingests them as tickets."""

    def __init__(self, db_manager, *, audit_logger=None, analysis_queue=None):
        self.db_manager = db_manager
        self.audit_logger = audit_logger
        self.analysis_queue = analysis_queue  # AnalysisQueue instance (optional)

        # Azure AD / Graph config
        self.tenant_id = os.getenv("O365_TENANT_ID", "")
        self.client_id = os.getenv("O365_CLIENT_ID", "")
        self.client_secret = os.getenv("O365_CLIENT_SECRET", "")
        self.mailbox = os.getenv("O365_MAILBOX", "")
        self.poll_interval = int(os.getenv("O365_POLL_INTERVAL", "60"))
        self.folder = os.getenv("O365_FOLDER", "Inbox")

        # MSAL confidential client (lazy init)
        self._msal_app: Optional[msal.ConfidentialClientApplication] = None

        # Background task handle
        self._task: Optional[asyncio.Task] = None
        self._running = False

        # Stats
        self.total_ingested = 0
        self.total_updated = 0
        self.total_skipped = 0
        self.total_errors = 0
        self.last_poll_at: Optional[str] = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def enabled(self) -> bool:
        return all([self.tenant_id, self.client_id, self.client_secret, self.mailbox])

    def start(self) -> None:
        if not self.enabled:
            logger.warning(
                "Email ingestion disabled — missing O365_TENANT_ID, O365_CLIENT_ID, "
                "O365_CLIENT_SECRET, or O365_MAILBOX"
            )
            return
        self._running = True
        self._task = asyncio.create_task(self._poll_loop())
        logger.info(
            f"Email ingestion started — polling {self.mailbox} every {self.poll_interval}s"
        )

    async def stop(self) -> None:
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info("Email ingestion stopped")

    def health(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": self._running,
            "mailbox": self.mailbox,
            "poll_interval_seconds": self.poll_interval,
            "total_ingested": self.total_ingested,
            "total_updated": self.total_updated,
            "total_skipped": self.total_skipped,
            "total_errors": self.total_errors,
            "last_poll_at": self.last_poll_at,
        }

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------
    def _get_msal_app(self) -> msal.ConfidentialClientApplication:
        if self._msal_app is None:
            authority = f"https://login.microsoftonline.com/{self.tenant_id}"
            self._msal_app = msal.ConfidentialClientApplication(
                client_id=self.client_id,
                client_credential=self.client_secret,
                authority=authority,
            )
        return self._msal_app

    def _acquire_token(self) -> str:
        """Acquire or refresh an access token for Graph API."""
        app = self._get_msal_app()
        scopes = ["https://graph.microsoft.com/.default"]

        result = app.acquire_token_silent(scopes, account=None)
        if not result:
            result = app.acquire_token_for_client(scopes=scopes)

        if "access_token" in result:
            return result["access_token"]

        error = result.get("error_description", result.get("error", "unknown"))
        raise RuntimeError(f"Failed to acquire Graph API token: {error}")

    def _auth_headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._acquire_token()}",
            "Content-Type": "application/json",
        }

    # ------------------------------------------------------------------
    # Polling loop
    # ------------------------------------------------------------------
    async def _poll_loop(self) -> None:
        await asyncio.sleep(5)  # let the rest of the app finish starting

        while self._running:
            try:
                new, updated = await self._poll_once()
                if new or updated:
                    logger.info(
                        f"Email ingestion: {new} new, {updated} updated ticket(s)"
                    )
            except (OSError, ConnectionError, TimeoutError, ValueError) as exc:
                self.total_errors += 1
                logger.exception("Email ingestion poll failed: %s", exc)

            self.last_poll_at = datetime.now(timezone.utc).isoformat()
            await asyncio.sleep(self.poll_interval)

    async def _poll_once(self) -> tuple:
        """Fetch unread messages, parse, ingest/update, mark read.

        Returns (new_count, updated_count).
        """
        messages = await self._fetch_unread_messages()
        new_count = 0
        updated_count = 0

        for msg in messages:
            try:
                parsed = self._parse_email(msg)
                if parsed is None:
                    self.total_skipped += 1
                    await self._mark_as_read(msg["id"])
                    continue

                case_number = parsed["case_number"]
                existing = self.db_manager.get_ticket_by_case_number(case_number)

                if existing and parsed["is_update"]:
                    # Status update for existing ticket
                    self.db_manager.update_ticket_status(
                        case_number, parsed["status"]
                    )
                    updated_count += 1
                    self.total_updated += 1
                    await self._audit("email_ticket_updated", parsed)
                elif existing:
                    # Duplicate "added" email — skip
                    self.total_skipped += 1
                elif not parsed["is_update"]:
                    # New ticket — create and queue for analysis
                    self._create_ticket(parsed["ticket_data"])
                    await self._enqueue(case_number)
                    new_count += 1
                    self.total_ingested += 1
                    await self._audit("email_ticket_ingested", parsed)
                else:
                    # Update email for a ticket we don't have — create and queue
                    self._create_ticket(parsed["ticket_data"])
                    await self._enqueue(case_number)
                    new_count += 1
                    self.total_ingested += 1
                    await self._audit("email_ticket_ingested", parsed)

                await self._mark_as_read(msg["id"])

            except (KeyError, ValueError, TypeError, OSError) as exc:
                self.total_errors += 1
                logger.exception(
                    "Failed to process email id=%s: %s",
                    msg.get("id", "?")[:12], exc,
                )

        return new_count, updated_count

    def _create_ticket(self, ticket_data: Dict[str, Any]) -> None:
        """Create a ticket using whichever DB backend is active."""
        if hasattr(self.db_manager, "create_ticket"):
            # DynamoDB manager
            self.db_manager.create_ticket(ticket_data)
        else:
            # SQLite DatabaseManager uses _insert_ticket with CSV-style keys
            row = {
                "Case number": ticket_data.get("case_number", ""),
                "Title": ticket_data.get("title", ""),
                "Severity": ticket_data.get("severity", "medium"),
                "Status": ticket_data.get("status", "New"),
                "Created": ticket_data.get("created", ""),
                "Last updated": ticket_data.get("last_updated", ""),
                "Details": ticket_data.get("details", ""),
                "Defendify link": ticket_data.get("defendify_link", ""),
            }
            self.db_manager._insert_ticket(row)
            self.db_manager._get_connection().commit()

    async def _enqueue(self, case_number: str) -> None:
        """Push a newly ingested ticket to the analysis queue if available."""
        if self.analysis_queue:
            await self.analysis_queue.enqueue_priority(case_number)

    async def _audit(self, action: str, parsed: Dict[str, Any]) -> None:
        if not self.audit_logger:
            return
        await self.audit_logger.record(
            event_type=action,
            ticket_id=parsed["case_number"],
            status="success",
            summary=f"{action}: {parsed['case_number']} ({parsed.get('severity', '')})",
        )

    # ------------------------------------------------------------------
    # Graph API calls
    # ------------------------------------------------------------------
    async def _fetch_unread_messages(self) -> List[Dict[str, Any]]:
        """Fetch unread messages from the configured mailbox folder."""
        headers = self._auth_headers()
        url = (
            f"{GRAPH_BASE}/users/{self.mailbox}/mailFolders/{self.folder}/messages"
            f"?$filter=isRead eq false"
            f"&$top=50"
            f"&$orderby=receivedDateTime asc"
            f"&$select=id,subject,body,receivedDateTime,from"
        )

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            return resp.json().get("value", [])

    async def _mark_as_read(self, message_id: str) -> None:
        """Mark a message as read so it isn't re-processed.

        Requires Mail.ReadWrite permission. Non-fatal if permission is missing —
        emails will be re-fetched but deduped by case_number.
        """
        headers = self._auth_headers()
        url = f"{GRAPH_BASE}/users/{self.mailbox}/messages/{message_id}"

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.patch(url, headers=headers, json={"isRead": True})
                resp.raise_for_status()
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 403:
                logger.warning(
                    "Cannot mark email as read (403) — add Mail.ReadWrite permission. "
                    "Emails will be re-fetched and deduped."
                )
            else:
                raise

    # ------------------------------------------------------------------
    # Email parsing
    # ------------------------------------------------------------------
    def _parse_email(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Parse a Defendify notification email.

        Returns a dict with keys:
          - case_number: str
          - severity: str (low/medium/high/critical)
          - status: str
          - is_update: bool (True if status-change email, False if new case)
          - ticket_data: dict ready for db_manager.create_ticket()
        Or None if this isn't a Defendify alert.
        """
        subject = msg.get("subject", "")
        body_html = msg.get("body", {}).get("content", "")
        received = msg.get("receivedDateTime", "")

        # --- Parse subject line ---
        subj_match = _RE_SUBJECT.search(subject)
        if not subj_match:
            logger.debug(f"Skipping non-Defendify email: {subject[:80]}")
            return None

        case_number = subj_match.group("case")
        severity = subj_match.group("severity").lower()
        is_update = subj_match.group("action") == "updated"

        # --- Parse <li> fields from body ---
        li_fields = {
            m.group("key").strip(): m.group("value").strip()
            for m in _RE_LI.finditer(body_html)
        }

        if is_update:
            # "updated" emails have From/To fields
            status = li_fields.get("To", "Pending Customer")
        else:
            # "added" emails have Status field
            status = li_fields.get("Status", "Pending Customer")

        # --- Extract Defendify link from raw HTML ---
        link_match = _RE_LINK.search(body_html)
        defendify_link = link_match.group(1) if link_match else ""

        # --- Build title (strip the bracket prefix for cleaner display) ---
        # Subject: [CAFbp9GcxWxZ] LOW severity case added in MDR for ExampleOrg
        # Title we want: LOW severity case added in MDR for ExampleOrg
        title_part = re.sub(r"^\[[A-Za-z0-9]+\]\s*", "", subject).strip()

        now_iso = datetime.now(timezone.utc).isoformat()

        return {
            "case_number": case_number,
            "severity": severity,
            "status": status,
            "is_update": is_update,
            "ticket_data": {
                "case_number": case_number,
                "title": title_part,
                "severity": severity,
                "status": status,
                "created": received or now_iso,
                "last_updated": now_iso,
                "details": "",  # detail comes from Defendify API, not the email
                "defendify_link": defendify_link,
                "priority_score": None,
                "source": "o365_email",
            },
        }
