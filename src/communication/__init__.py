"""
Communication adapters for EVAA / DATES.

Provides unified interfaces for sending recommendations via:
- Defendify (ticket updates)
- Email (SMTP/SendGrid)
- Microsoft Teams (webhooks)
- Jira (ticket creation)
- PagerDuty (incident creation, disabled by default)
"""

from communication.base_adapter import BaseAdapter, CommunicationResult, CommunicationManager, RetryableAdapter
from communication.defendify_adapter import DefendifyAdapter
from communication.email_adapter import EmailAdapter
from communication.teams_adapter import TeamsAdapter
from communication.pagerduty_adapter import PagerDutyAdapter
from communication.notification_router import NotificationRouter
from communication.notification_formatters import NotificationType
from communication.escalation_service import EscalationService
from communication.digest_scheduler import DigestScheduler

__all__ = [
    "BaseAdapter",
    "CommunicationResult",
    "CommunicationManager",
    "RetryableAdapter",
    "DefendifyAdapter",
    "EmailAdapter",
    "TeamsAdapter",
    "PagerDutyAdapter",
    "NotificationRouter",
    "NotificationType",
    "EscalationService",
    "DigestScheduler",
]
