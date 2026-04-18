"""
Campaign Tracker for EVAA.

Clusters related tickets based on shared IOCs (IPs, domains, hashes)
to identify coordinated attacks or campaigns.
"""

import logging
import re
import threading
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class CampaignStatus(Enum):
    """Status of a detected campaign."""
    ACTIVE = "active"
    MONITORING = "monitoring"
    RESOLVED = "resolved"


class IOCType(Enum):
    """Types of Indicators of Compromise."""
    IP_ADDRESS = "ip_address"
    DOMAIN = "domain"
    FILE_HASH = "file_hash"
    EMAIL = "email"
    URL = "url"


@dataclass
class Campaign:
    """Represents a detected campaign (cluster of related tickets)."""
    campaign_id: str
    primary_ioc: str
    ioc_type: IOCType
    status: CampaignStatus = CampaignStatus.ACTIVE
    ticket_ids: List[str] = field(default_factory=list)
    all_iocs: Set[str] = field(default_factory=set)
    clients_affected: Set[str] = field(default_factory=set)
    first_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    severity: str = "medium"
    notes: str = ""

    def __post_init__(self):
        """Ensure sets are properly initialized."""
        if isinstance(self.all_iocs, list):
            self.all_iocs = set(self.all_iocs)
        if isinstance(self.clients_affected, list):
            self.clients_affected = set(self.clients_affected)
        self.all_iocs.add(self.primary_ioc)

    @property
    def ticket_count(self) -> int:
        """Number of tickets in this campaign."""
        return len(self.ticket_ids)

    @property
    def duration_hours(self) -> float:
        """Duration of campaign in hours."""
        # Ensure both timestamps are timezone-aware for comparison
        first = self.first_seen
        last = self.last_seen

        if isinstance(first, datetime) and first.tzinfo is None:
            first = first.replace(tzinfo=timezone.utc)
        if isinstance(last, datetime) and last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)

        delta = last - first
        return delta.total_seconds() / 3600

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage/serialization."""
        return {
            "campaign_id": self.campaign_id,
            "primary_ioc": self.primary_ioc,
            "ioc_type": self.ioc_type.value,
            "status": self.status.value,
            "ticket_ids": self.ticket_ids,
            "ticket_count": self.ticket_count,
            "all_iocs": list(self.all_iocs),
            "clients_affected": list(self.clients_affected),
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "duration_hours": self.duration_hours,
            "severity": self.severity,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Campaign":
        """Create Campaign from dictionary."""
        return cls(
            campaign_id=data["campaign_id"],
            primary_ioc=data["primary_ioc"],
            ioc_type=IOCType(data["ioc_type"]),
            status=CampaignStatus(data.get("status", "active")),
            ticket_ids=data.get("ticket_ids", []),
            all_iocs=set(data.get("all_iocs", [])),
            clients_affected=set(data.get("clients_affected", [])),
            first_seen=datetime.fromisoformat(data["first_seen"]) if isinstance(data.get("first_seen"), str) else data.get("first_seen", datetime.now(timezone.utc)),
            last_seen=datetime.fromisoformat(data["last_seen"]) if isinstance(data.get("last_seen"), str) else data.get("last_seen", datetime.now(timezone.utc)),
            severity=data.get("severity", "medium"),
            notes=data.get("notes", ""),
        )


@dataclass
class CampaignAlert:
    """Alert generated when a campaign is detected or updated."""
    campaign: Campaign
    alert_type: str  # "new_campaign", "campaign_update", "campaign_escalation"
    message: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "campaign_id": self.campaign.campaign_id,
            "alert_type": self.alert_type,
            "message": self.message,
            "created_at": self.created_at.isoformat(),
            "campaign": self.campaign.to_dict(),
        }


class CampaignTracker:
    """
    Tracks and clusters tickets into campaigns based on shared IOCs.

    Processes each ticket individually but identifies when tickets
    share IOCs, grouping them into campaigns for consolidated alerting.
    """

    # Limits to prevent memory exhaustion
    MAX_PENDING_TICKETS = 10000
    MAX_PENDING_IOCS = 5000
    MAX_RESOLVED_CAMPAIGNS = 1000  # Resolved campaigns to keep before archival
    CLEANUP_INTERVAL_HOURS = 1

    def __init__(
        self,
        db_manager=None,
        min_tickets_for_campaign: int = 3,
        campaign_window_hours: int = 24,
        auto_resolve_hours: int = 48,
    ):
        """
        Initialize the campaign tracker.

        Args:
            db_manager: Database manager for persistence.
            min_tickets_for_campaign: Minimum tickets to form a campaign.
            campaign_window_hours: Time window for clustering tickets.
            auto_resolve_hours: Hours of inactivity before auto-resolving.
        """
        self.db_manager = db_manager
        self.min_tickets_for_campaign = min_tickets_for_campaign
        self.campaign_window_hours = campaign_window_hours
        self.auto_resolve_hours = auto_resolve_hours
        self._lock = threading.RLock()  # Use RLock for recursive locking

        # In-memory tracking
        self._campaigns: Dict[str, Campaign] = {}
        self._ioc_to_campaign: Dict[str, str] = {}  # IOC -> campaign_id
        self._ticket_to_campaign: Dict[str, str] = {}  # ticket_id -> campaign_id
        self._pending_alerts: List[CampaignAlert] = []

        # Pending IOC tracking - stores IOCs that don't yet have enough tickets for a campaign
        # Structure: {ioc: [{"ticket_id": ..., "iocs": [...], "severity": ..., "client": ..., "timestamp": ...}, ...]}
        self._pending_iocs: Dict[str, List[Dict[str, Any]]] = {}

        # Track tickets that are pending (processed but not yet in a campaign)
        self._pending_tickets: Set[str] = set()

        # Counter for campaign IDs
        self._campaign_counter = 0

        # Track last cleanup time
        self._last_cleanup = datetime.now(timezone.utc)

        logger.info("CampaignTracker initialized")

    def _generate_campaign_id(self) -> str:
        """Generate a unique campaign ID."""
        self._campaign_counter += 1
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        return f"CAMP-{timestamp}-{self._campaign_counter:04d}"

    def _classify_ioc(self, ioc: str) -> IOCType:
        """Classify an IOC by type using LLM-based intelligent classification.

        Falls back to regex patterns if LLM is unavailable.
        """
        try:
            from utils.llm_extraction import get_extractor
            extractor = get_extractor()

            # Get LLM classification
            llm_type = extractor.classify_ioc(ioc)

            # Map LLM types to IOCType enum
            type_mapping = {
                "ip_address": IOCType.IP_ADDRESS,
                "domain": IOCType.DOMAIN,
                "file_hash": IOCType.FILE_HASH,
                "email": IOCType.EMAIL,
                "url": IOCType.URL,
                "unknown": IOCType.DOMAIN,  # Default fallback
            }

            result = type_mapping.get(llm_type, IOCType.DOMAIN)
            logger.debug(f"[LLM] Classified IOC '{ioc[:50]}...' as {result.value}")
            return result

        except Exception as e:
            logger.warning(f"[LLM] IOC classification failed, using regex fallback: {e}")

        # Legacy regex-based classification (fallback)
        # IP address pattern
        ip_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        if re.match(ip_pattern, ioc):
            return IOCType.IP_ADDRESS

        # Email pattern
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if re.match(email_pattern, ioc):
            return IOCType.EMAIL

        # URL pattern
        if ioc.startswith(('http://', 'https://')):
            return IOCType.URL

        # Hash patterns (MD5, SHA1, SHA256)
        if re.match(r'^[a-fA-F0-9]{32}$', ioc):  # MD5
            return IOCType.FILE_HASH
        if re.match(r'^[a-fA-F0-9]{40}$', ioc):  # SHA1
            return IOCType.FILE_HASH
        if re.match(r'^[a-fA-F0-9]{64}$', ioc):  # SHA256
            return IOCType.FILE_HASH

        # Default to domain
        return IOCType.DOMAIN

    def process_ticket(
        self,
        ticket_id: str,
        iocs: List[str],
        severity: str = "medium",
        client: Optional[str] = None,
        timestamp: Optional[datetime] = None,
    ) -> Optional[CampaignAlert]:
        """
        Process a ticket and check if it belongs to a campaign.

        Args:
            ticket_id: Unique ticket identifier.
            iocs: List of IOCs extracted from ticket.
            severity: Ticket severity level.
            client: Client/organization name.
            timestamp: Ticket timestamp.

        Returns:
            CampaignAlert if campaign was created or updated significantly.
        """
        timestamp = timestamp or datetime.now(timezone.utc)

        if not iocs:
            return None

        with self._lock:
            # Check if ticket already processed (either in a campaign or pending)
            if ticket_id in self._ticket_to_campaign:
                return None
            if ticket_id in self._pending_tickets:
                return None

            # Find matching campaign by IOC (only if campaign is within time window)
            matching_campaign_id = None
            matching_ioc = None

            for ioc in iocs:
                if ioc in self._ioc_to_campaign:
                    candidate_id = self._ioc_to_campaign[ioc]
                    candidate = self._campaigns.get(candidate_id)
                    if candidate:
                        time_since_last = timestamp - candidate.last_seen
                        if time_since_last.total_seconds() / 3600 <= self.campaign_window_hours:
                            matching_campaign_id = candidate_id
                            matching_ioc = ioc
                            break

            if matching_campaign_id:
                # Add ticket to existing campaign
                return self._add_to_campaign(
                    matching_campaign_id,
                    ticket_id,
                    iocs,
                    severity,
                    client,
                    timestamp,
                )
            else:
                # Track IOCs for potential new campaign
                return self._track_for_campaign(
                    ticket_id,
                    iocs,
                    severity,
                    client,
                    timestamp,
                )

    def _track_for_campaign(
        self,
        ticket_id: str,
        iocs: List[str],
        severity: str,
        client: Optional[str],
        timestamp: datetime,
    ) -> Optional[CampaignAlert]:
        """
        Track IOCs for potential campaign formation.

        Creates a campaign when min_tickets_for_campaign threshold is met.
        """
        # Mark ticket as pending (being tracked, not yet in a campaign)
        self._pending_tickets.add(ticket_id)

        # For each IOC, check if we have enough tickets to form a campaign
        for ioc in iocs:
            # Count tickets with this IOC (not yet in a campaign)
            tickets_with_ioc = self._get_tickets_with_ioc(ioc, timestamp)

            # Add current ticket
            tickets_with_ioc.append({
                "ticket_id": ticket_id,
                "iocs": iocs,
                "severity": severity,
                "client": client,
                "timestamp": timestamp,
            })

            if len(tickets_with_ioc) >= self.min_tickets_for_campaign:
                # Create new campaign
                return self._create_campaign(ioc, tickets_with_ioc)

        # Not enough tickets yet - store in pending IOC tracking
        ticket_data = {
            "ticket_id": ticket_id,
            "iocs": iocs,
            "severity": severity,
            "client": client,
            "timestamp": timestamp,
        }

        for ioc in iocs:
            if ioc not in self._ioc_to_campaign:
                # Add to pending tracking for this IOC
                if ioc not in self._pending_iocs:
                    self._pending_iocs[ioc] = []

                # Avoid duplicate ticket entries
                existing_ticket_ids = [t["ticket_id"] for t in self._pending_iocs[ioc]]
                if ticket_id not in existing_ticket_ids:
                    self._pending_iocs[ioc].append(ticket_data)
                    logger.debug(
                        f"Added ticket {ticket_id} to pending IOC tracking for {ioc[:20]}... "
                        f"(now {len(self._pending_iocs[ioc])} tickets)"
                    )

        # Clean up expired pending IOCs periodically
        self._cleanup_expired_pending_iocs(timestamp)

        return None

    def _cleanup_expired_pending_iocs(self, current_time: datetime) -> None:
        """Remove pending IOC entries that are outside the campaign window."""
        cutoff_time = current_time - timedelta(hours=self.campaign_window_hours)
        iocs_to_remove = []
        tickets_to_remove_from_pending: Set[str] = set()

        for ioc, tickets in self._pending_iocs.items():
            # Filter out expired tickets
            valid_tickets = []
            for t in tickets:
                if t["timestamp"] > cutoff_time:
                    valid_tickets.append(t)
                else:
                    tickets_to_remove_from_pending.add(t["ticket_id"])

            if not valid_tickets:
                iocs_to_remove.append(ioc)
            elif len(valid_tickets) < len(tickets):
                self._pending_iocs[ioc] = valid_tickets
                logger.debug(
                    f"Cleaned up {len(tickets) - len(valid_tickets)} expired entries "
                    f"for IOC {ioc[:20]}..."
                )

        # Remove IOCs with no remaining tickets
        for ioc in iocs_to_remove:
            del self._pending_iocs[ioc]
            logger.debug(f"Removed expired pending IOC: {ioc[:20]}...")

        # Clean up pending tickets that were removed
        for ticket_id in tickets_to_remove_from_pending:
            self._pending_tickets.discard(ticket_id)

    def check_pending_iocs_for_campaigns(self) -> List[CampaignAlert]:
        """
        Check all pending IOCs to see if any now meet the campaign threshold.

        This method should be called periodically to catch campaigns that
        form over time as new tickets come in.

        Returns:
            List of CampaignAlerts for any newly formed campaigns.
        """
        alerts = []
        current_time = datetime.now(timezone.utc)

        # First, clean up expired entries
        self._cleanup_expired_pending_iocs(current_time)

        # Check each pending IOC
        iocs_to_process = list(self._pending_iocs.keys())

        for ioc in iocs_to_process:
            if ioc in self._ioc_to_campaign:
                # IOC is now part of a campaign, remove from pending
                if ioc in self._pending_iocs:
                    del self._pending_iocs[ioc]
                continue

            tickets = self._pending_iocs.get(ioc, [])

            if len(tickets) >= self.min_tickets_for_campaign:
                # Create campaign from pending tickets
                alert = self._create_campaign(ioc, tickets)
                if alert:
                    alerts.append(alert)
                    logger.info(
                        f"Campaign created from pending IOC {ioc[:20]}... "
                        f"with {len(tickets)} tickets"
                    )

                    # Remove from pending tracking (use pop for safe removal)
                    self._pending_iocs.pop(ioc, None)

                    # Also remove any other IOCs from these tickets from pending
                    for ticket in tickets:
                        for ticket_ioc in ticket.get("iocs", []):
                            self._pending_iocs.pop(ticket_ioc, None)

        return alerts

    def get_pending_ioc_stats(self) -> Dict[str, Any]:
        """
        Get statistics about pending IOC tracking.

        Returns:
            Dictionary with pending IOC statistics.
        """
        if not self._pending_iocs:
            return {
                "total_pending_iocs": 0,
                "total_pending_tickets": 0,
                "iocs_near_threshold": [],
            }

        total_tickets = sum(len(tickets) for tickets in self._pending_iocs.values())

        # Find IOCs that are close to the campaign threshold
        near_threshold = [
            {
                "ioc": ioc[:50] + "..." if len(ioc) > 50 else ioc,
                "ticket_count": len(tickets),
                "needed": self.min_tickets_for_campaign - len(tickets),
            }
            for ioc, tickets in self._pending_iocs.items()
            if len(tickets) >= self.min_tickets_for_campaign - 1
        ]

        return {
            "total_pending_iocs": len(self._pending_iocs),
            "total_pending_tickets": total_tickets,
            "iocs_near_threshold": near_threshold,
            "campaign_threshold": self.min_tickets_for_campaign,
        }

    def _get_tickets_with_ioc(
        self,
        ioc: str,
        current_timestamp: datetime,
    ) -> List[Dict[str, Any]]:
        """
        Get tickets that contain a specific IOC within the campaign window.

        Uses the pending IOC tracking structure to find tickets that share
        this IOC but haven't yet been grouped into a campaign.

        Args:
            ioc: The IOC to search for.
            current_timestamp: Current time for filtering expired entries.

        Returns:
            List of ticket dictionaries that contain this IOC.
        """
        cutoff_time = current_timestamp - timedelta(hours=self.campaign_window_hours)

        # Get tickets from pending tracking
        if ioc in self._pending_iocs:
            # Filter to only include tickets within the campaign window
            valid_tickets = [
                ticket for ticket in self._pending_iocs[ioc]
                if ticket["timestamp"] > cutoff_time
            ]
            return valid_tickets

        return []

    def _create_campaign(
        self,
        primary_ioc: str,
        tickets: List[Dict[str, Any]],
    ) -> CampaignAlert:
        """Create a new campaign from a cluster of tickets."""
        campaign_id = self._generate_campaign_id()
        ioc_type = self._classify_ioc(primary_ioc)

        # Gather all IOCs and clients
        all_iocs: Set[str] = set()
        clients: Set[str] = set()
        ticket_ids: List[str] = []

        earliest = datetime.now(timezone.utc)
        latest = datetime.min.replace(tzinfo=timezone.utc)

        for ticket in tickets:
            ticket_ids.append(ticket["ticket_id"])
            all_iocs.update(ticket.get("iocs", []))
            if ticket.get("client"):
                clients.add(ticket["client"])
            ts = ticket.get("timestamp", datetime.now(timezone.utc))
            # Ensure timezone-aware for comparison
            if isinstance(ts, datetime) and ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts < earliest:
                earliest = ts
            if ts > latest:
                latest = ts

        # Determine severity based on ticket count and severities
        max_severity = max(
            (t.get("severity", "medium") for t in tickets),
            key=lambda s: {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(s, 1),
        )

        campaign = Campaign(
            campaign_id=campaign_id,
            primary_ioc=primary_ioc,
            ioc_type=ioc_type,
            status=CampaignStatus.ACTIVE,
            ticket_ids=ticket_ids,
            all_iocs=all_iocs,
            clients_affected=clients,
            first_seen=earliest,
            last_seen=latest,
            severity=max_severity,
        )

        # Register campaign
        self._campaigns[campaign_id] = campaign
        for ioc in all_iocs:
            self._ioc_to_campaign[ioc] = campaign_id
        for tid in ticket_ids:
            self._ticket_to_campaign[tid] = campaign_id
            # Remove from pending tickets when added to a campaign
            self._pending_tickets.discard(tid)

        # Create alert
        alert = CampaignAlert(
            campaign=campaign,
            alert_type="new_campaign",
            message=f"New campaign detected: {len(ticket_ids)} related tickets with shared IOC {primary_ioc}",
        )
        self._pending_alerts.append(alert)

        logger.info(f"Campaign created: {campaign_id} with {len(ticket_ids)} tickets")

        return alert

    def _add_to_campaign(
        self,
        campaign_id: str,
        ticket_id: str,
        iocs: List[str],
        severity: str,
        client: Optional[str],
        timestamp: datetime,
    ) -> Optional[CampaignAlert]:
        """Add a ticket to an existing campaign."""
        campaign = self._campaigns.get(campaign_id)
        if not campaign:
            return None

        # Update campaign
        campaign.ticket_ids.append(ticket_id)
        campaign.all_iocs.update(iocs)
        if client:
            campaign.clients_affected.add(client)
        campaign.last_seen = timestamp

        # Update severity if higher
        severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        if severity_order.get(severity, 1) > severity_order.get(campaign.severity, 1):
            campaign.severity = severity

        # Register new IOCs
        for ioc in iocs:
            self._ioc_to_campaign[ioc] = campaign_id
        self._ticket_to_campaign[ticket_id] = campaign_id
        # Remove from pending tickets when added to a campaign
        self._pending_tickets.discard(ticket_id)

        # Generate alert on significant updates
        alert = None
        ticket_count = len(campaign.ticket_ids)

        # Alert on escalation thresholds
        if ticket_count in [5, 10, 20, 50]:
            alert = CampaignAlert(
                campaign=campaign,
                alert_type="campaign_update",
                message=f"Campaign {campaign_id} escalating: now {ticket_count} tickets",
            )
            self._pending_alerts.append(alert)

        logger.debug(f"Ticket {ticket_id} added to campaign {campaign_id}")

        return alert

    def get_campaign(self, campaign_id: str) -> Optional[Campaign]:
        """Get a campaign by ID."""
        return self._campaigns.get(campaign_id)

    def get_campaign_for_ticket(self, ticket_id: str) -> Optional[Campaign]:
        """Get the campaign a ticket belongs to, if any."""
        campaign_id = self._ticket_to_campaign.get(ticket_id)
        if campaign_id:
            return self._campaigns.get(campaign_id)
        return None

    def get_campaign_for_ioc(self, ioc: str) -> Optional[Campaign]:
        """Get the campaign associated with an IOC, if any."""
        campaign_id = self._ioc_to_campaign.get(ioc)
        if campaign_id:
            return self._campaigns.get(campaign_id)
        return None

    def get_active_campaigns(
        self,
        status: Optional[CampaignStatus] = None,
        min_tickets: int = 0,
    ) -> List[Campaign]:
        """
        Get active campaigns, optionally filtered.

        Args:
            status: Filter by status (default: ACTIVE only).
            min_tickets: Minimum ticket count.

        Returns:
            List of matching campaigns.
        """
        if status is None:
            status = CampaignStatus.ACTIVE

        results = []
        for campaign in self._campaigns.values():
            if campaign.status != status:
                continue
            if campaign.ticket_count < min_tickets:
                continue
            results.append(campaign)

        # Sort by ticket count descending
        results.sort(key=lambda c: c.ticket_count, reverse=True)
        return results

    def get_all_campaigns(
        self,
        include_resolved: bool = False,
    ) -> List[Campaign]:
        """
        Get all campaigns.

        Args:
            include_resolved: Include resolved campaigns.

        Returns:
            List of campaigns.
        """
        results = []
        for campaign in self._campaigns.values():
            if not include_resolved and campaign.status == CampaignStatus.RESOLVED:
                continue
            results.append(campaign)

        results.sort(key=lambda c: c.last_seen, reverse=True)
        return results

    def resolve_campaign(self, campaign_id: str, notes: str = "") -> bool:
        """
        Mark a campaign as resolved.

        Args:
            campaign_id: Campaign to resolve.
            notes: Resolution notes.

        Returns:
            True if resolved, False if not found.
        """
        campaign = self._campaigns.get(campaign_id)
        if not campaign:
            return False

        campaign.status = CampaignStatus.RESOLVED
        campaign.notes = notes
        logger.info(f"Campaign {campaign_id} resolved")
        return True

    def auto_resolve_inactive(self) -> int:
        """
        Auto-resolve campaigns that have been inactive.

        Returns:
            Number of campaigns resolved.
        """
        cutoff = datetime.now(timezone.utc) - timedelta(hours=self.auto_resolve_hours)
        resolved_count = 0

        with self._lock:
            for campaign in self._campaigns.values():
                if campaign.status == CampaignStatus.ACTIVE and campaign.last_seen < cutoff:
                    campaign.status = CampaignStatus.RESOLVED
                    campaign.notes = f"Auto-resolved after {self.auto_resolve_hours}h inactivity"
                    resolved_count += 1
                    logger.info(f"Campaign {campaign.campaign_id} auto-resolved")

            # Archive old resolved campaigns to prevent memory leak
            self._archive_old_campaigns()

        return resolved_count

    def _archive_old_campaigns(self) -> int:
        """
        Archive old resolved campaigns to prevent memory leaks.

        Removes campaigns from in-memory tracking after archiving to DB.

        Returns:
            Number of campaigns archived.
        """
        resolved = [
            c for c in self._campaigns.values()
            if c.status == CampaignStatus.RESOLVED
        ]

        if len(resolved) <= self.MAX_RESOLVED_CAMPAIGNS:
            return 0

        # Sort by last_seen (oldest first) and archive excess
        resolved.sort(key=lambda c: c.last_seen)
        to_archive = resolved[:-self.MAX_RESOLVED_CAMPAIGNS]

        archived_count = 0
        for campaign in to_archive:
            # Store to database if available
            if self.db_manager and hasattr(self.db_manager, "archive_campaign"):
                try:
                    self.db_manager.archive_campaign(campaign.to_dict())
                except Exception as e:
                    logger.warning(f"Failed to archive campaign {campaign.campaign_id}: {e}")
                    continue

            # Remove from memory
            campaign_id = campaign.campaign_id

            # Remove IOC mappings for this campaign
            iocs_to_remove = [
                ioc for ioc, cid in self._ioc_to_campaign.items()
                if cid == campaign_id
            ]
            for ioc in iocs_to_remove:
                del self._ioc_to_campaign[ioc]

            # Remove ticket mappings for this campaign
            tickets_to_remove = [
                tid for tid, cid in self._ticket_to_campaign.items()
                if cid == campaign_id
            ]
            for tid in tickets_to_remove:
                del self._ticket_to_campaign[tid]

            # Remove the campaign itself
            del self._campaigns[campaign_id]
            archived_count += 1

        if archived_count > 0:
            logger.info(f"Archived {archived_count} old resolved campaigns")

        return archived_count

    def cleanup(self) -> Dict[str, int]:
        """
        Perform periodic cleanup of all tracking structures.

        Should be called periodically (e.g., every hour) to prevent memory leaks.

        Returns:
            Dict with cleanup statistics.
        """
        current_time = datetime.now(timezone.utc)

        with self._lock:
            # Check if cleanup is needed
            if (current_time - self._last_cleanup).total_seconds() < self.CLEANUP_INTERVAL_HOURS * 3600:
                return {"skipped": True}

            self._last_cleanup = current_time

            # Cleanup pending IOCs
            initial_pending_iocs = len(self._pending_iocs)
            initial_pending_tickets = len(self._pending_tickets)
            self._cleanup_expired_pending_iocs(current_time)

            # Trim pending tickets if over limit
            if len(self._pending_tickets) > self.MAX_PENDING_TICKETS:
                excess = len(self._pending_tickets) - self.MAX_PENDING_TICKETS
                # Remove oldest entries (set has no order, so remove arbitrary excess)
                tickets_list = list(self._pending_tickets)
                for tid in tickets_list[:excess]:
                    self._pending_tickets.discard(tid)
                logger.warning(
                    f"Trimmed pending tickets from {len(tickets_list)} to {len(self._pending_tickets)} "
                    f"(max: {self.MAX_PENDING_TICKETS})"
                )

            # Trim pending IOCs if over limit (keep most recent)
            if len(self._pending_iocs) > self.MAX_PENDING_IOCS:
                # Sort by most recent ticket and keep top MAX_PENDING_IOCS
                sorted_iocs = sorted(
                    self._pending_iocs.items(),
                    key=lambda x: max((t.get("timestamp", datetime.min.replace(tzinfo=timezone.utc)) for t in x[1]), default=datetime.min.replace(tzinfo=timezone.utc)),
                    reverse=True
                )
                self._pending_iocs = dict(sorted_iocs[:self.MAX_PENDING_IOCS])
                logger.warning(f"Trimmed pending IOCs to {self.MAX_PENDING_IOCS}")

            # Archive old campaigns
            archived = self._archive_old_campaigns()

            # Auto-resolve inactive campaigns
            resolved = 0
            cutoff = current_time - timedelta(hours=self.auto_resolve_hours)
            for campaign in self._campaigns.values():
                if campaign.status == CampaignStatus.ACTIVE and campaign.last_seen < cutoff:
                    campaign.status = CampaignStatus.RESOLVED
                    campaign.notes = f"Auto-resolved after {self.auto_resolve_hours}h inactivity"
                    resolved += 1

        return {
            "pending_iocs_cleaned": initial_pending_iocs - len(self._pending_iocs),
            "pending_tickets_cleaned": initial_pending_tickets - len(self._pending_tickets),
            "campaigns_archived": archived,
            "campaigns_resolved": resolved,
        }

    def get_pending_alerts(self, clear: bool = True) -> List[CampaignAlert]:
        """
        Get pending alerts.

        Args:
            clear: Clear alerts after returning.

        Returns:
            List of pending alerts.
        """
        alerts = self._pending_alerts.copy()
        if clear:
            self._pending_alerts = []
        return alerts

    def get_campaign_summary(self) -> Dict[str, Any]:
        """
        Get summary of campaign activity.

        Returns:
            Summary with counts and recent campaigns.
        """
        active = [c for c in self._campaigns.values() if c.status == CampaignStatus.ACTIVE]
        monitoring = [c for c in self._campaigns.values() if c.status == CampaignStatus.MONITORING]

        total_tickets_in_campaigns = sum(c.ticket_count for c in active)
        total_clients_affected = len(set().union(*(c.clients_affected for c in active)) if active else set())

        return {
            "active_campaigns": len(active),
            "monitoring_campaigns": len(monitoring),
            "total_campaigns": len(self._campaigns),
            "total_tickets_in_campaigns": total_tickets_in_campaigns,
            "total_clients_affected": total_clients_affected,
            "recent_campaigns": [c.to_dict() for c in sorted(active, key=lambda c: c.last_seen, reverse=True)[:5]],
            "largest_campaign": max(active, key=lambda c: c.ticket_count).to_dict() if active else None,
        }

    def check_ticket_for_campaign(self, ticket_id: str, iocs: List[str]) -> Dict[str, Any]:
        """
        Check if a ticket matches any existing campaign (for triage enrichment).

        Args:
            ticket_id: Ticket to check.
            iocs: IOCs from the ticket.

        Returns:
            Campaign info if matched, else empty dict.
        """
        for ioc in iocs:
            campaign = self.get_campaign_for_ioc(ioc)
            if campaign:
                return {
                    "is_part_of_campaign": True,
                    "campaign_id": campaign.campaign_id,
                    "campaign_ticket_count": campaign.ticket_count,
                    "matching_ioc": ioc,
                    "campaign_severity": campaign.severity,
                    "clients_affected": list(campaign.clients_affected),
                }

        return {"is_part_of_campaign": False}
