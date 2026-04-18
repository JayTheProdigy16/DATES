"""
Escalation service for unacknowledged alerts.

Tracks CRITICAL/HIGH alerts and escalates through configured tiers
when no acknowledgment is received within the timeout window.
"""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from communication.notification_formatters import format_escalation_alert

logger = logging.getLogger(__name__)


class EscalationService:
    def __init__(self, config: Dict[str, Any], send_fn: Callable, audit_logger=None):
        self._enabled = config.get("enabled", False)
        self._timeout_minutes = config.get("timeout_minutes", 15)
        self._tiers: List[Dict[str, Any]] = config.get("tiers", [])
        self._send_fn = send_fn
        self._audit = audit_logger
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._task: Optional[asyncio.Task] = None

    def track_alert(self, ticket_id: str, ticket: Dict[str, Any]) -> None:
        if not self._enabled:
            return
        self._pending[ticket_id] = {
            "ticket": ticket,
            "sent_at": datetime.now(timezone.utc),
            "current_tier": 0,
        }
        logger.info(f"Escalation tracking started for {ticket_id}")

    def acknowledge(self, ticket_id: str) -> None:
        removed = self._pending.pop(ticket_id, None)
        if removed:
            logger.info(f"Escalation acknowledged for {ticket_id}")

    async def check_timeouts(self) -> None:
        now = datetime.now(timezone.utc)
        to_escalate = []
        for ticket_id, info in list(self._pending.items()):
            elapsed = (now - info["sent_at"]).total_seconds() / 60
            current_tier = info["current_tier"]
            if elapsed >= self._timeout_minutes and current_tier < len(self._tiers):
                to_escalate.append(ticket_id)
        for ticket_id in to_escalate:
            await self._escalate(ticket_id)

    async def _escalate(self, ticket_id: str) -> None:
        info = self._pending.get(ticket_id)
        if not info:
            return
        current_tier = info["current_tier"]
        if current_tier >= len(self._tiers):
            return
        tier_config = self._tiers[current_tier]
        channels = tier_config.get("channels", ["teams"])
        ticket = info["ticket"]

        msg = format_escalation_alert(ticket=ticket, tier=current_tier + 1, timeout_minutes=self._timeout_minutes)

        try:
            await self._send_fn(msg, channels)
            logger.warning(f"Escalated {ticket_id} to tier {current_tier + 1} (channels={channels})")
            if self._audit:
                await self._audit.record(
                    event_type="escalation.tier_changed",
                    ticket_id=ticket_id,
                    status="success",
                    summary=f"Escalated to tier {current_tier + 1}",
                    details={"tier": current_tier + 1, "channels": channels},
                )
        except Exception as e:
            logger.error(f"Escalation send failed for {ticket_id}: {e}")

        info["current_tier"] = current_tier + 1
        info["sent_at"] = datetime.now(timezone.utc)

    async def run_loop(self, check_interval_seconds: int = 60) -> None:
        logger.info(f"Escalation service started (timeout={self._timeout_minutes}m, tiers={len(self._tiers)}, interval={check_interval_seconds}s)")
        while True:
            try:
                await self.check_timeouts()
            except Exception as e:
                logger.error(f"Escalation check error: {e}")
            await asyncio.sleep(check_interval_seconds)

    def start(self) -> None:
        if not self._enabled:
            logger.info("Escalation service disabled")
            return
        self._task = asyncio.create_task(self.run_loop())

    def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None
