"""
Weekly digest scheduler.

Aggregates ticket metrics and sends a periodic summary via configured channels.
"""

import asyncio
import logging
from typing import Any, Callable, Dict, List, Optional

from communication.notification_formatters import format_digest_summary

logger = logging.getLogger(__name__)


class DigestScheduler:
    def __init__(
        self,
        send_fn: Callable,
        audit_logger=None,
        dashboard_service=None,
        cost_tracker=None,
        channels: Optional[List[str]] = None,
        interval_seconds: int = 7 * 24 * 3600,
    ):
        self._send_fn = send_fn
        self._audit = audit_logger
        self._dashboard_service = dashboard_service
        self._cost_tracker = cost_tracker
        self._channels = channels or ["email"]
        self._interval = interval_seconds
        self._task: Optional[asyncio.Task] = None

    def _build_digest_metrics(self, days: int = 7) -> Dict[str, Any]:
        metrics: Dict[str, Any] = {"period_days": days}
        if self._dashboard_service:
            stats = self._dashboard_service.get_summary_stats(days=days)
            metrics["tickets_processed"] = stats.get("tickets_processed", 0)
            metrics["avg_confidence"] = stats.get("avg_confidence", 0)
            metrics["sla_compliance"] = stats.get("sla_compliance", 0)
            metrics["top_threats"] = self._dashboard_service.get_top_threats(days=days)
        if self._cost_tracker:
            tickets = metrics.get("tickets_processed", 0)
            metrics["hours_saved"] = self._cost_tracker.estimate_time_saved(tickets)
        return metrics

    async def send_digest(self, days: int = 7) -> None:
        try:
            metrics = self._build_digest_metrics(days)
            msg = format_digest_summary(metrics)
            await self._send_fn(msg, self._channels)
            if self._audit:
                await self._audit.record(
                    event_type="digest.weekly",
                    status="success",
                    summary=f"Weekly digest sent ({metrics.get('tickets_processed', 0)} tickets)",
                    details=metrics,
                )
            logger.info(f"Weekly digest sent via {self._channels}")
        except Exception as e:
            logger.error(f"Digest send failed: {e}")
            if self._audit:
                await self._audit.record(
                    event_type="digest.weekly",
                    status="failure",
                    summary=f"Digest send failed: {e}",
                )

    async def run_loop(self) -> None:
        logger.info(f"Digest scheduler started (interval={self._interval}s)")
        while True:
            await asyncio.sleep(self._interval)
            await self.send_digest()

    def start(self) -> None:
        self._task = asyncio.create_task(self.run_loop())

    def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None
