"""
PagerDuty communication adapter for EVAA.

Creates PagerDuty incidents via Events API v2.
Disabled by default — activate by setting PAGERDUTY_ROUTING_KEY.
"""

import logging
import os
from typing import Any, Dict, Optional

import httpx

from communication.base_adapter import (
    BaseAdapter,
    CommunicationChannel,
    CommunicationResult,
    Message,
    MessagePriority,
)

logger = logging.getLogger(__name__)

_PD_SEVERITY = {
    MessagePriority.CRITICAL: "critical",
    MessagePriority.HIGH: "error",
    MessagePriority.MEDIUM: "warning",
    MessagePriority.LOW: "info",
}


class PagerDutyAdapter(BaseAdapter):
    EVENTS_URL = "https://events.pagerduty.com/v2/enqueue"

    def __init__(self, routing_key: Optional[str] = None):
        super().__init__(CommunicationChannel.TICKET)
        self.routing_key = routing_key or os.getenv("PAGERDUTY_ROUTING_KEY", "")
        if not self.routing_key:
            logger.info("PagerDuty adapter disabled (no PAGERDUTY_ROUTING_KEY)")
            self._enabled = False
        else:
            logger.info("PagerDuty adapter configured")

    async def send(self, message: Message) -> CommunicationResult:
        if not self._enabled:
            return CommunicationResult(success=False, channel=self.channel, error="PagerDuty adapter not configured")

        try:
            payload = {
                "routing_key": self.routing_key,
                "event_action": "trigger",
                "payload": {
                    "summary": message.subject,
                    "severity": _PD_SEVERITY.get(message.priority, "warning"),
                    "source": "EVAA",
                    "component": "DATES",
                    "custom_details": {
                        "ticket_id": message.ticket_id,
                        "body": message.body[:1000],
                        **(message.metadata or {}),
                    },
                },
            }

            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(self.EVENTS_URL, json=payload)
                if response.status_code == 202:
                    dedup_key = response.json().get("dedup_key", "")
                    logger.info(f"PagerDuty incident created: {dedup_key}")
                    return CommunicationResult(success=True, channel=self.channel, message_id=dedup_key, metadata={"dedup_key": dedup_key})
                else:
                    error_msg = f"PagerDuty API error: {response.status_code} - {response.text}"
                    logger.error(error_msg)
                    return CommunicationResult(success=False, channel=self.channel, error=error_msg)

        except Exception as e:
            error_msg = f"PagerDuty adapter error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            return CommunicationResult(success=False, channel=self.channel, error=error_msg)

    async def health_check(self) -> bool:
        return self._enabled and bool(self.routing_key)
