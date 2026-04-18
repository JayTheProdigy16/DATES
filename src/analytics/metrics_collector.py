"""
Metrics collector for EVAA.

Captures and stores operational metrics for visualization.
"""

import logging
import os
import threading
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class MetricType(Enum):
    """Types of metrics collected."""
    # Operations metrics
    TICKET_PROCESSED = "ticket_processed"
    TICKET_VOLUME = "ticket_volume"
    TRIAGE_TIME = "triage_time"
    ANALYSIS_TIME = "analysis_time"

    # Decision metrics
    RECOMMENDATION_MADE = "recommendation_made"
    AUTO_RECOMMEND = "auto_recommend"
    ESCALATION = "escalation"

    # Communication metrics
    ALERT_SENT = "alert_sent"
    ALERT_FAILED = "alert_failed"

    # Feedback metrics
    FEEDBACK_RECEIVED = "feedback_received"
    FEEDBACK_ACCEPTED = "feedback_accepted"
    FEEDBACK_REJECTED = "feedback_rejected"

    # SLA metrics
    SLA_MET = "sla_met"
    SLA_BREACHED = "sla_breached"

    # Anomaly metrics
    ANOMALY_DETECTED = "anomaly_detected"
    CAMPAIGN_DETECTED = "campaign_detected"


@dataclass
class Metric:
    """A single metric data point."""
    metric_name: str
    metric_value: float
    dimensions: Dict[str, str] = field(default_factory=dict)
    recorded_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    ttl: Optional[int] = None  # TTL as absolute Unix timestamp for DynamoDB auto-expiry

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage."""
        result = asdict(self)
        return result


class MetricsCollector:
    """
    Collects and stores operational metrics.

    Supports:
    - In-memory storage for development
    - DynamoDB storage for production
    - Time-series aggregation
    - TTL-based auto-expiry (90 days default)
    """

    DEFAULT_TTL_DAYS = 90
    MAX_CACHE_SIZE = 10000
    MAX_AGGREGATE_DAYS = 365  # Limit daily aggregates to prevent memory leak

    def __init__(self, db_manager=None):
        """
        Initialize the metrics collector.

        Args:
            db_manager: DynamoDB manager for persistent storage (optional).
        """
        self.db_manager = db_manager
        self._lock = threading.RLock()  # Use RLock to allow recursive locking
        self._metrics_cache: List[Metric] = []
        self._aggregates: Dict[str, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
        self._analysis_time_sum: float = 0.0
        self._analysis_time_count: int = 0
        logger.info("MetricsCollector initialized")

    def record(
        self,
        metric_type: MetricType,
        value: float = 1.0,
        dimensions: Optional[Dict[str, str]] = None,
        ttl_days: Optional[int] = None,
    ) -> Metric:
        """
        Record a metric.

        Args:
            metric_type: The type of metric.
            value: The metric value (default 1.0 for counters).
            dimensions: Optional dimensions (severity, client, threat_type, etc.).
            ttl_days: TTL in days (defaults to 90).

        Returns:
            The recorded Metric object.
        """
        ttl_days = ttl_days or self.DEFAULT_TTL_DAYS
        # Calculate TTL as Unix timestamp (for DynamoDB compatibility)
        ttl_timestamp = int(datetime.now(timezone.utc).timestamp()) + (ttl_days * 24 * 60 * 60)

        dimensions = dimensions or {}

        metric = Metric(
            metric_name=metric_type.value,
            metric_value=value,
            dimensions=dimensions,
            ttl=ttl_timestamp,
        )

        # Store in cache and update aggregates (thread-safe)
        with self._lock:
            self._metrics_cache.append(metric)

            # Trim cache if too large
            if len(self._metrics_cache) > self.MAX_CACHE_SIZE:
                self._metrics_cache = self._metrics_cache[-self.MAX_CACHE_SIZE:]

            self._update_aggregates(metric)

        # Store in database if available
        if self.db_manager:
            try:
                self._store_metric_db(metric)
            except Exception as e:
                logger.warning(f"Failed to store metric in DB: {e}")

        logger.debug(f"Recorded metric: {metric_type.value}={value}")
        return metric

    def _update_aggregates(self, metric: Metric) -> None:
        """Update in-memory aggregates for quick access.

        Note: This method assumes the caller holds the lock.
        """
        name = metric.metric_name
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        # Daily totals
        daily_key = f"{name}_daily"
        self._aggregates[daily_key][today] += metric.metric_value

        # Cleanup old daily aggregates to prevent memory leak
        self._cleanup_old_daily_aggregates(daily_key)

        # Total count
        self._aggregates[name]["total"] += metric.metric_value

        # Track running analysis time aggregate for O(1) average
        if name == MetricType.ANALYSIS_TIME.value:
            self._analysis_time_sum += metric.metric_value
            self._analysis_time_count += 1

        # By dimension aggregates
        for dim_key, dim_value in metric.dimensions.items():
            agg_key = f"{name}_by_{dim_key}"
            self._aggregates[agg_key][dim_value] += metric.metric_value

    def _cleanup_old_daily_aggregates(self, daily_key: str) -> None:
        """Remove daily aggregates older than MAX_AGGREGATE_DAYS to prevent memory leak."""
        daily_data = self._aggregates.get(daily_key)
        if not daily_data or len(daily_data) <= self.MAX_AGGREGATE_DAYS:
            return

        # Sort dates and keep only the most recent MAX_AGGREGATE_DAYS
        cutoff_date = (
            datetime.now(timezone.utc) - timedelta(days=self.MAX_AGGREGATE_DAYS)
        ).strftime("%Y-%m-%d")

        keys_to_remove = [date for date in daily_data.keys() if date < cutoff_date]
        for key in keys_to_remove:
            del daily_data[key]

    def _store_metric_db(self, metric: Metric) -> bool:
        """Store metric in DynamoDB."""
        if not self.db_manager:
            return False

        try:
            if hasattr(self.db_manager, "store_metric"):
                return self.db_manager.store_metric(metric.to_dict())
            return False
        except Exception as e:
            logger.error(f"DB metric storage error: {e}")
            return False

    def record_ticket_processed(
        self,
        ticket_id: str,
        severity: str,
        analysis_time_seconds: float,
        escalation_tier: Optional[str] = None,
        client: Optional[str] = None,
    ) -> None:
        """
        Record a ticket processing event with all related metrics.

        Args:
            ticket_id: The ticket case number.
            severity: Ticket severity.
            analysis_time_seconds: Time taken to analyze.
            escalation_tier: Escalation tier if applicable.
            client: Client/organization name if available.
        """
        dimensions = {"severity": severity}
        if client:
            dimensions["client"] = client
        if escalation_tier:
            dimensions["escalation_tier"] = escalation_tier

        # Record ticket processed
        self.record(MetricType.TICKET_PROCESSED, 1.0, dimensions)

        # Record analysis time
        self.record(MetricType.ANALYSIS_TIME, analysis_time_seconds, dimensions)

        # Record by severity
        self.record(MetricType.TICKET_VOLUME, 1.0, {"severity": severity})

        # Record escalation if applicable
        if escalation_tier and escalation_tier != "tier_1":
            self.record(MetricType.ESCALATION, 1.0, dimensions)

    def record_recommendation(
        self,
        ticket_id: str,
        tier: str,
        action: str,
        threat_type: str,
        confidence: float,
    ) -> None:
        """
        Record a recommendation event.

        Args:
            ticket_id: The ticket case number.
            tier: Recommendation tier.
            action: Recommended action.
            threat_type: Type of threat.
            confidence: Confidence score.
        """
        dimensions = {
            "tier": tier,
            "action": action,
            "threat_type": threat_type,
        }

        self.record(MetricType.RECOMMENDATION_MADE, 1.0, dimensions)

        # Record specific tier metrics for cost tracking
        if tier == "auto_recommend":
            self.record(MetricType.AUTO_RECOMMEND, 1.0, dimensions)
        elif tier in ["escalate", "escalate_to_human", "strong_recommend", "suggest"]:
            self.record(MetricType.ESCALATION, 1.0, dimensions)

    def record_alert(
        self,
        ticket_id: str,
        channel: str,
        success: bool,
        severity: str,
    ) -> None:
        """
        Record an alert sending event.

        Args:
            ticket_id: The ticket case number.
            channel: Communication channel used.
            success: Whether the alert was sent successfully.
            severity: Alert severity.
        """
        dimensions = {"channel": channel, "severity": severity}

        if success:
            self.record(MetricType.ALERT_SENT, 1.0, dimensions)
        else:
            self.record(MetricType.ALERT_FAILED, 1.0, dimensions)

    def record_feedback(
        self,
        ticket_id: str,
        feedback_type: str,
        response_time_seconds: Optional[float] = None,
    ) -> None:
        """
        Record a feedback event.

        Args:
            ticket_id: The ticket case number.
            feedback_type: Type of feedback (accepted, rejected, modified).
            response_time_seconds: Time from recommendation to feedback.
        """
        self.record(MetricType.FEEDBACK_RECEIVED, 1.0, {"feedback_type": feedback_type})

        if feedback_type == "accepted":
            self.record(MetricType.FEEDBACK_ACCEPTED, 1.0)
        elif feedback_type == "rejected":
            self.record(MetricType.FEEDBACK_REJECTED, 1.0)

    def get_daily_totals(
        self,
        metric_type: MetricType,
        days: int = 7,
    ) -> Dict[str, float]:
        """
        Get daily totals for a metric.

        Args:
            metric_type: The metric type.
            days: Number of days to look back.

        Returns:
            Dict mapping date strings to totals.
        """
        # Validate days parameter
        if not isinstance(days, int) or days < 1:
            days = 7

        agg_key = f"{metric_type.value}_daily"
        results = {}

        # Thread-safe read
        with self._lock:
            # Generate date range
            today = datetime.now(timezone.utc).date()
            for i in range(days):
                date = (today - timedelta(days=i)).strftime("%Y-%m-%d")
                results[date] = self._aggregates[agg_key].get(date, 0.0)

        return results

    def get_total(self, metric_type: MetricType) -> float:
        """
        Get total for a metric.

        Args:
            metric_type: The metric type.

        Returns:
            Total value.
        """
        with self._lock:
            return self._aggregates[metric_type.value].get("total", 0.0)

    def get_by_dimension(
        self,
        metric_type: MetricType,
        dimension: str,
    ) -> Dict[str, float]:
        """
        Get metric breakdown by dimension.

        Args:
            metric_type: The metric type.
            dimension: The dimension to group by.

        Returns:
            Dict mapping dimension values to totals.
        """
        agg_key = f"{metric_type.value}_by_{dimension}"
        with self._lock:
            return dict(self._aggregates[agg_key])

    def get_operations_summary(self) -> Dict[str, Any]:
        """
        Get operations summary.

        Returns:
            Dict with key operational metrics.
        """
        with self._lock:
            tickets_today = self._aggregates["ticket_processed_daily"].get(
                datetime.now(timezone.utc).strftime("%Y-%m-%d"), 0
            )

            total_tickets = self._aggregates[MetricType.TICKET_PROCESSED.value].get("total", 0.0)
            total_escalations = self._aggregates[MetricType.ESCALATION.value].get("total", 0.0)
            total_alerts = self._aggregates[MetricType.ALERT_SENT.value].get("total", 0.0)
            failed_alerts = self._aggregates[MetricType.ALERT_FAILED.value].get("total", 0.0)

            # O(1) average from running aggregates
            avg_analysis_time = (
                self._analysis_time_sum / self._analysis_time_count
                if self._analysis_time_count > 0 else 0.0
            )

            by_severity = dict(self._aggregates.get(
                f"{MetricType.TICKET_VOLUME.value}_by_severity", {}
            ))

        return {
            "tickets_today": tickets_today,
            "total_tickets_processed": total_tickets,
            "escalation_rate": total_escalations / total_tickets if total_tickets > 0 else 0.0,
            "avg_analysis_time_seconds": avg_analysis_time,
            "alert_success_rate": total_alerts / (total_alerts + failed_alerts) if (total_alerts + failed_alerts) > 0 else 1.0,
            "by_severity": by_severity,
        }

    def get_accuracy_summary(self) -> Dict[str, Any]:
        """
        Get accuracy summary.

        Returns:
            Dict with feedback and accuracy metrics.
        """
        with self._lock:
            total_feedback = self._aggregates[MetricType.FEEDBACK_RECEIVED.value].get("total", 0.0)
            accepted = self._aggregates[MetricType.FEEDBACK_ACCEPTED.value].get("total", 0.0)
            rejected = self._aggregates[MetricType.FEEDBACK_REJECTED.value].get("total", 0.0)
            auto_recommend = self._aggregates[MetricType.AUTO_RECOMMEND.value].get("total", 0.0)
            total_recommendations = self._aggregates[MetricType.RECOMMENDATION_MADE.value].get("total", 0.0)

            by_feedback_type = dict(self._aggregates.get(
                f"{MetricType.FEEDBACK_RECEIVED.value}_by_feedback_type", {}
            ))
            by_threat_type = dict(self._aggregates.get(
                f"{MetricType.RECOMMENDATION_MADE.value}_by_threat_type", {}
            ))

        return {
            "total_feedback": total_feedback,
            "acceptance_rate": accepted / total_feedback if total_feedback > 0 else 0.0,
            "rejection_rate": rejected / total_feedback if total_feedback > 0 else 0.0,
            "auto_recommend_rate": auto_recommend / total_recommendations if total_recommendations > 0 else 0.0,
            "by_feedback_type": by_feedback_type,
            "by_threat_type": by_threat_type,
        }

    def get_efficiency_summary(self) -> Dict[str, Any]:
        """
        Get efficiency summary.

        Returns:
            Dict with efficiency metrics.
        """
        # Get daily totals (already thread-safe)
        days = 7
        daily_tickets = self.get_daily_totals(MetricType.TICKET_PROCESSED, days=days)

        with self._lock:
            total_tickets = self._aggregates[MetricType.TICKET_PROCESSED.value].get("total", 0.0)
            auto_recommend = self._aggregates[MetricType.AUTO_RECOMMEND.value].get("total", 0.0)
            total_escalations = self._aggregates[MetricType.ESCALATION.value].get("total", 0.0)

        # Calculate averages over days that actually have data
        days_with_data = len([v for v in daily_tickets.values() if v > 0])
        tickets_per_day = sum(daily_tickets.values()) / days_with_data if days_with_data > 0 else 0.0

        # Estimate human hours saved (assuming 15 min per manual analysis)
        hours_saved = (auto_recommend * 15) / 60

        return {
            "tickets_per_day": tickets_per_day,
            "daily_trend": daily_tickets,
            "auto_recommend_count": auto_recommend,
            "escalation_count": total_escalations,
            "auto_vs_escalate_ratio": auto_recommend / total_escalations if total_escalations > 0 else 0.0,
            "estimated_hours_saved": hours_saved,
        }

    def clear_cache(self) -> None:
        """Clear in-memory cache (useful for testing)."""
        with self._lock:
            self._metrics_cache.clear()
            self._aggregates.clear()
            self._analysis_time_sum = 0.0
            self._analysis_time_count = 0
        logger.info("Metrics cache cleared")
