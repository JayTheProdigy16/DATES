"""
Anomaly Detection for EVAA.

Detects unusual patterns in ticket volume, severity distribution,
client concentration, and other metrics that may indicate attacks.
"""

import logging
import threading
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
from collections import defaultdict
import statistics

logger = logging.getLogger(__name__)


class AnomalyType(Enum):
    """Types of anomalies that can be detected."""
    VOLUME_SPIKE = "volume_spike"
    CLIENT_CONCENTRATION = "client_concentration"
    TIME_OF_DAY = "time_of_day_anomaly"
    SEVERITY_ESCALATION = "severity_escalation"
    REPEATED_IOCS = "repeated_iocs"
    NOVEL_THREAT_SURGE = "novel_threat_surge"


class AnomalySeverity(Enum):
    """Severity levels for detected anomalies."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Anomaly:
    """Represents a detected anomaly."""
    anomaly_type: AnomalyType
    severity: AnomalySeverity
    description: str
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metrics: Dict[str, Any] = field(default_factory=dict)
    related_tickets: List[str] = field(default_factory=list)
    related_iocs: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage/serialization."""
        return {
            "anomaly_type": self.anomaly_type.value,
            "severity": self.severity.value,
            "description": self.description,
            "detected_at": self.detected_at.isoformat(),
            "metrics": self.metrics,
            "related_tickets": self.related_tickets,
            "related_iocs": self.related_iocs,
        }


@dataclass
class AnomalyThresholds:
    """Configurable thresholds for anomaly detection."""
    # Volume spike: current volume vs rolling average
    volume_spike_std_devs: float = 2.0
    volume_spike_multiplier: float = 2.0
    volume_rolling_days: int = 7

    # Client concentration: % tickets from single client
    client_concentration_threshold: float = 0.40  # 40%
    client_concentration_window_hours: int = 24

    # Time of day: off-hours ticket rate
    off_hours_multiplier: float = 3.0
    business_hours_start: int = 8  # 8 AM
    business_hours_end: int = 18  # 6 PM

    # Severity escalation: shift in severity distribution
    severity_critical_baseline: float = 0.10  # 10% baseline
    severity_escalation_threshold: float = 0.30  # >30% critical triggers

    # Repeated IOCs: same IOC across tickets
    repeated_ioc_threshold: int = 3
    repeated_ioc_window_hours: int = 24

    # Novel threat surge: high escalation rate
    escalation_rate_threshold: float = 0.25  # >25%


class AnomalyDetector:
    """
    Detects anomalies in ticket patterns and metrics.

    Monitors for:
    - Volume spikes (2+ standard deviations above rolling average)
    - Client concentration (>40% tickets from single client in 24h)
    - Time-of-day anomalies (>3x normal off-hours rate)
    - Severity escalation (shift toward critical severity)
    - Repeated IOCs (same IOC in 3+ tickets in 24h)
    - Novel threat surge (>25% escalation rate)
    """

    def __init__(
        self,
        metrics_collector=None,
        db_manager=None,
        thresholds: Optional[AnomalyThresholds] = None,
    ):
        """
        Initialize the anomaly detector.

        Args:
            metrics_collector: MetricsCollector for accessing metrics data.
            db_manager: Database manager for ticket data.
            thresholds: Custom thresholds (uses defaults if not provided).
        """
        self.metrics_collector = metrics_collector
        self.db_manager = db_manager
        self.thresholds = thresholds or AnomalyThresholds()
        self._lock = threading.Lock()

        # In-memory caches for recent data
        self._recent_tickets: List[Dict[str, Any]] = []
        self._ioc_tracker: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self._hourly_volumes: Dict[str, int] = defaultdict(int)
        self._client_tickets: Dict[str, List[str]] = defaultdict(list)

        # Detected anomalies
        self._active_anomalies: List[Anomaly] = []

        logger.info("AnomalyDetector initialized")

    def record_ticket(
        self,
        ticket_id: str,
        severity: str,
        client: Optional[str] = None,
        iocs: Optional[List[str]] = None,
        escalated: bool = False,
        timestamp: Optional[datetime] = None,
    ) -> List[Anomaly]:
        """
        Record a ticket for anomaly tracking and check for new anomalies.

        Args:
            ticket_id: Unique ticket identifier.
            severity: Ticket severity level.
            client: Client/organization name.
            iocs: List of IOCs (IPs, domains, hashes) from ticket.
            escalated: Whether ticket was escalated to Tier 2+.
            timestamp: Ticket timestamp (defaults to now).

        Returns:
            List of newly detected anomalies.
        """
        # Input validation
        if not ticket_id:
            logger.warning("record_ticket called with empty ticket_id")
            return []

        # Normalize severity
        if not severity:
            severity = "unknown"
        else:
            severity = str(severity).lower()

        # Ensure timestamp is timezone-aware
        if timestamp is None:
            timestamp = datetime.now(timezone.utc)
        elif timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        ticket_data = {
            "ticket_id": ticket_id,
            "severity": severity,
            "client": client,
            "iocs": iocs or [],
            "escalated": escalated,
            "timestamp": timestamp,
        }

        with self._lock:
            # Add to recent tickets
            self._recent_tickets.append(ticket_data)

            # Track by hour
            hour_key = timestamp.strftime("%Y-%m-%d-%H")
            self._hourly_volumes[hour_key] += 1

            # Track by client
            if client:
                self._client_tickets[client].append(ticket_id)

            # Track IOCs
            for ioc in (iocs or []):
                self._ioc_tracker[ioc].append(ticket_data)

            # Clean old data
            self._cleanup_old_data()

            # Run anomaly checks
            new_anomalies = self._check_all_anomalies()

        return new_anomalies

    def _cleanup_old_data(self) -> None:
        """Remove data older than the longest window needed."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=self.thresholds.volume_rolling_days + 1)

        # Clean recent tickets
        self._recent_tickets = [
            t for t in self._recent_tickets
            if t["timestamp"] > cutoff
        ]

        # Clean IOC tracker
        for ioc in list(self._ioc_tracker.keys()):
            self._ioc_tracker[ioc] = [
                t for t in self._ioc_tracker[ioc]
                if t["timestamp"] > cutoff
            ]
            if not self._ioc_tracker[ioc]:
                del self._ioc_tracker[ioc]

        # Clean hourly volumes (keep only rolling window)
        volume_cutoff = (datetime.now(timezone.utc) - timedelta(days=self.thresholds.volume_rolling_days)).strftime("%Y-%m-%d-%H")
        self._hourly_volumes = {
            k: v for k, v in self._hourly_volumes.items()
            if k >= volume_cutoff
        }

        # Clean client tickets (24h window)
        client_cutoff = datetime.now(timezone.utc) - timedelta(hours=self.thresholds.client_concentration_window_hours)
        # Note: We track ticket IDs, not full data, so we need to cross-reference
        # For simplicity, we'll just track recent tickets per client
        for client in list(self._client_tickets.keys()):
            recent_client_tickets = [
                t["ticket_id"] for t in self._recent_tickets
                if t.get("client") == client and t["timestamp"] > client_cutoff
            ]
            self._client_tickets[client] = recent_client_tickets
            if not self._client_tickets[client]:
                del self._client_tickets[client]

    def _check_all_anomalies(self) -> List[Anomaly]:
        """Run all anomaly detection checks."""
        # Auto-clean old anomalies (24h)
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        self._active_anomalies = [a for a in self._active_anomalies if a.detected_at > cutoff]

        new_anomalies = []

        # Check volume spike
        volume_anomaly = self._check_volume_spike()
        if volume_anomaly:
            new_anomalies.append(volume_anomaly)

        # Check client concentration
        client_anomaly = self._check_client_concentration()
        if client_anomaly:
            new_anomalies.append(client_anomaly)

        # Check time of day
        time_anomaly = self._check_time_of_day()
        if time_anomaly:
            new_anomalies.append(time_anomaly)

        # Check severity escalation
        severity_anomaly = self._check_severity_escalation()
        if severity_anomaly:
            new_anomalies.append(severity_anomaly)

        # Check repeated IOCs
        ioc_anomalies = self._check_repeated_iocs()
        new_anomalies.extend(ioc_anomalies)

        # Check novel threat surge
        surge_anomaly = self._check_novel_threat_surge()
        if surge_anomaly:
            new_anomalies.append(surge_anomaly)

        # Add to active anomalies
        self._active_anomalies.extend(new_anomalies)

        return new_anomalies

    def _check_volume_spike(self) -> Optional[Anomaly]:
        """Check for volume spike anomaly."""
        if len(self._hourly_volumes) < 24:
            return None  # Need at least 24 hours of data

        volumes = list(self._hourly_volumes.values())

        # Need at least 2 values to calculate baseline (excluding current)
        if len(volumes) < 2:
            return None

        # Baseline excludes current hour
        baseline_volumes = volumes[:-1]

        # Need at least 1 value in baseline to calculate mean
        if len(baseline_volumes) < 1:
            return None

        mean_volume = statistics.mean(baseline_volumes)

        # Calculate std dev (need at least 2 baseline values for stdev)
        if len(baseline_volumes) >= 2:
            try:
                std_dev = statistics.stdev(baseline_volumes)
            except statistics.StatisticsError:
                std_dev = mean_volume * 0.5  # Fallback
        else:
            std_dev = mean_volume * 0.5  # Default estimate with single value

        current_volume = volumes[-1] if volumes else 0

        # Check if current volume exceeds threshold
        threshold = mean_volume + (self.thresholds.volume_spike_std_devs * std_dev)
        multiplier_threshold = mean_volume * self.thresholds.volume_spike_multiplier

        if current_volume > threshold or current_volume > multiplier_threshold:
            severity = AnomalySeverity.HIGH if current_volume > (mean_volume * 3) else AnomalySeverity.MEDIUM

            return Anomaly(
                anomaly_type=AnomalyType.VOLUME_SPIKE,
                severity=severity,
                description=f"Volume spike detected: {current_volume} tickets vs {mean_volume:.1f} average",
                metrics={
                    "current_volume": current_volume,
                    "mean_volume": mean_volume,
                    "std_dev": std_dev,
                    "threshold": threshold,
                },
            )

        return None

    def _check_client_concentration(self) -> Optional[Anomaly]:
        """Check for client concentration anomaly."""
        if not self._client_tickets:
            return None

        # Get total tickets in window
        window_cutoff = datetime.now(timezone.utc) - timedelta(hours=self.thresholds.client_concentration_window_hours)
        total_tickets = len([
            t for t in self._recent_tickets
            if t["timestamp"] > window_cutoff
        ])

        if total_tickets < 5:
            return None  # Need minimum sample size

        # Find client with highest concentration
        max_client = None
        max_count = 0
        for client, tickets in self._client_tickets.items():
            if len(tickets) > max_count:
                max_count = len(tickets)
                max_client = client

        if not max_client:
            return None

        concentration = max_count / total_tickets

        if concentration > self.thresholds.client_concentration_threshold:
            severity = AnomalySeverity.HIGH if concentration > 0.60 else AnomalySeverity.MEDIUM

            return Anomaly(
                anomaly_type=AnomalyType.CLIENT_CONCENTRATION,
                severity=severity,
                description=f"Client concentration: {max_client} has {concentration:.0%} of tickets ({max_count}/{total_tickets})",
                metrics={
                    "client": max_client,
                    "ticket_count": max_count,
                    "total_tickets": total_tickets,
                    "concentration": concentration,
                },
                related_tickets=self._client_tickets[max_client][:10],
            )

        return None

    def _check_time_of_day(self) -> Optional[Anomaly]:
        """Check for time-of-day anomaly (off-hours activity)."""
        now = datetime.now(timezone.utc)
        current_hour = now.hour

        # Check if currently in off-hours
        is_off_hours = (
            current_hour < self.thresholds.business_hours_start or
            current_hour >= self.thresholds.business_hours_end
        )

        if not is_off_hours:
            return None

        # Calculate off-hours vs business hours ticket rates
        last_24h = datetime.now(timezone.utc) - timedelta(hours=24)
        recent = [t for t in self._recent_tickets if t["timestamp"] > last_24h]

        if len(recent) < 10:
            return None  # Need minimum sample

        off_hours_count = 0
        business_hours_count = 0

        for ticket in recent:
            hour = ticket["timestamp"].hour
            if hour < self.thresholds.business_hours_start or hour >= self.thresholds.business_hours_end:
                off_hours_count += 1
            else:
                business_hours_count += 1

        # Calculate expected off-hours ratio (typically ~1/3 of day)
        off_hours_duration = 24 - (self.thresholds.business_hours_end - self.thresholds.business_hours_start)
        expected_off_hours_ratio = off_hours_duration / 24
        actual_off_hours_ratio = off_hours_count / len(recent) if recent else 0

        if actual_off_hours_ratio > (expected_off_hours_ratio * self.thresholds.off_hours_multiplier):
            return Anomaly(
                anomaly_type=AnomalyType.TIME_OF_DAY,
                severity=AnomalySeverity.MEDIUM,
                description=f"Unusual off-hours activity: {off_hours_count} tickets ({actual_off_hours_ratio:.0%}) vs expected {expected_off_hours_ratio:.0%}",
                metrics={
                    "off_hours_count": off_hours_count,
                    "business_hours_count": business_hours_count,
                    "actual_ratio": actual_off_hours_ratio,
                    "expected_ratio": expected_off_hours_ratio,
                },
            )

        return None

    def _check_severity_escalation(self) -> Optional[Anomaly]:
        """Check for severity distribution shift toward critical."""
        last_24h = datetime.now(timezone.utc) - timedelta(hours=24)
        recent = [t for t in self._recent_tickets if t["timestamp"] > last_24h]

        if len(recent) < 10:
            return None

        # Count severity distribution (with defensive handling for missing/None severity)
        severity_counts = defaultdict(int)
        for ticket in recent:
            severity = ticket.get("severity")
            if severity:
                severity_counts[str(severity).lower()] += 1
            else:
                severity_counts["unknown"] += 1

        total = len(recent)
        critical_ratio = severity_counts.get("critical", 0) / total

        if critical_ratio > self.thresholds.severity_escalation_threshold:
            return Anomaly(
                anomaly_type=AnomalyType.SEVERITY_ESCALATION,
                severity=AnomalySeverity.HIGH,
                description=f"Severity escalation: {critical_ratio:.0%} critical tickets vs {self.thresholds.severity_critical_baseline:.0%} baseline",
                metrics={
                    "critical_ratio": critical_ratio,
                    "baseline": self.thresholds.severity_critical_baseline,
                    "severity_distribution": dict(severity_counts),
                    "total_tickets": total,
                },
            )

        return None

    def _check_repeated_iocs(self) -> List[Anomaly]:
        """Check for repeated IOCs across tickets."""
        anomalies = []
        window_cutoff = datetime.now(timezone.utc) - timedelta(hours=self.thresholds.repeated_ioc_window_hours)

        for ioc, ticket_data_list in self._ioc_tracker.items():
            # Filter to window
            recent = [t for t in ticket_data_list if t["timestamp"] > window_cutoff]

            if len(recent) >= self.thresholds.repeated_ioc_threshold:
                # Check if we already reported this IOC recently
                # Use configured window instead of hardcoded 1 hour
                dedup_window_seconds = self.thresholds.repeated_ioc_window_hours * 3600
                already_reported = any(
                    a.anomaly_type == AnomalyType.REPEATED_IOCS and
                    ioc in a.related_iocs and
                    (datetime.now(timezone.utc) - a.detected_at).total_seconds() < dedup_window_seconds
                    for a in self._active_anomalies
                )

                if not already_reported:
                    ticket_ids = [t["ticket_id"] for t in recent]
                    clients = list(set(t.get("client") for t in recent if t.get("client")))

                    severity = AnomalySeverity.HIGH if len(recent) >= 5 else AnomalySeverity.MEDIUM

                    anomalies.append(Anomaly(
                        anomaly_type=AnomalyType.REPEATED_IOCS,
                        severity=severity,
                        description=f"Repeated IOC detected: {ioc} appears in {len(recent)} tickets",
                        metrics={
                            "ioc": ioc,
                            "occurrence_count": len(recent),
                            "clients_affected": clients,
                        },
                        related_tickets=ticket_ids,
                        related_iocs=[ioc],
                    ))

        return anomalies

    def _check_novel_threat_surge(self) -> Optional[Anomaly]:
        """Check for surge in novel threats (high escalation rate)."""
        last_24h = datetime.now(timezone.utc) - timedelta(hours=24)
        recent = [t for t in self._recent_tickets if t["timestamp"] > last_24h]

        if len(recent) < 10:
            return None

        escalated_count = sum(1 for t in recent if t.get("escalated", False))
        escalation_rate = escalated_count / len(recent)

        if escalation_rate > self.thresholds.escalation_rate_threshold:
            return Anomaly(
                anomaly_type=AnomalyType.NOVEL_THREAT_SURGE,
                severity=AnomalySeverity.HIGH,
                description=f"Novel threat surge: {escalation_rate:.0%} escalation rate ({escalated_count}/{len(recent)} tickets)",
                metrics={
                    "escalation_rate": escalation_rate,
                    "escalated_count": escalated_count,
                    "total_tickets": len(recent),
                    "threshold": self.thresholds.escalation_rate_threshold,
                },
            )

        return None

    def get_active_anomalies(
        self,
        anomaly_type: Optional[AnomalyType] = None,
        min_severity: Optional[AnomalySeverity] = None,
        max_age_hours: int = 24,
    ) -> List[Anomaly]:
        """
        Get active anomalies, optionally filtered.

        Args:
            anomaly_type: Filter by anomaly type.
            min_severity: Minimum severity level.
            max_age_hours: Maximum age of anomalies to return.

        Returns:
            List of matching anomalies.
        """
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)

        severity_order = [
            AnomalySeverity.LOW,
            AnomalySeverity.MEDIUM,
            AnomalySeverity.HIGH,
            AnomalySeverity.CRITICAL,
        ]

        results = []
        for anomaly in self._active_anomalies:
            if anomaly.detected_at < cutoff:
                continue

            if anomaly_type and anomaly.anomaly_type != anomaly_type:
                continue

            if min_severity:
                min_idx = severity_order.index(min_severity)
                anomaly_idx = severity_order.index(anomaly.severity)
                if anomaly_idx < min_idx:
                    continue

            results.append(anomaly)

        return results

    def get_anomaly_summary(self) -> Dict[str, Any]:
        """
        Get a summary of recent anomalies.

        Returns:
            Summary with counts, active anomalies, and trends.
        """
        now = datetime.now(timezone.utc)
        last_24h = now - timedelta(hours=24)
        last_hour = now - timedelta(hours=1)

        recent_24h = [a for a in self._active_anomalies if a.detected_at > last_24h]
        recent_1h = [a for a in self._active_anomalies if a.detected_at > last_hour]

        # Count by type
        by_type = defaultdict(int)
        for anomaly in recent_24h:
            by_type[anomaly.anomaly_type.value] += 1

        # Count by severity
        by_severity = defaultdict(int)
        for anomaly in recent_24h:
            by_severity[anomaly.severity.value] += 1

        return {
            "total_24h": len(recent_24h),
            "total_1h": len(recent_1h),
            "by_type": dict(by_type),
            "by_severity": dict(by_severity),
            "active_anomalies": [a.to_dict() for a in recent_24h[-10:]],  # Last 10
            "has_critical": any(a.severity == AnomalySeverity.CRITICAL for a in recent_24h),
            "has_high": any(a.severity == AnomalySeverity.HIGH for a in recent_24h),
        }

    def clear_old_anomalies(self, max_age_hours: int = 24) -> int:
        """
        Clear anomalies older than specified age.

        Args:
            max_age_hours: Maximum age to keep.

        Returns:
            Number of anomalies cleared.
        """
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
        original_count = len(self._active_anomalies)
        self._active_anomalies = [a for a in self._active_anomalies if a.detected_at > cutoff]
        return original_count - len(self._active_anomalies)
