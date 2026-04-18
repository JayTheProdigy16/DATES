"""
Message formatters for different notification types.

Each formatter takes structured data and returns a Message object
ready to be sent via any adapter.
"""

import logging
from enum import Enum
from typing import Any, Dict, List

from communication.base_adapter import Message, MessagePriority

logger = logging.getLogger(__name__)


class NotificationType(Enum):
    RECOMMENDATION = "recommendation"
    TICKET_LIFECYCLE = "ticket_lifecycle"
    BATCH_SUMMARY = "batch_summary"
    WEEKLY_DIGEST = "weekly_digest"
    ESCALATION_ALERT = "escalation_alert"


def format_batch_summary(results: Dict[str, Any]) -> Message:
    total = results.get("total", 0)
    succeeded = results.get("succeeded", 0)
    failed = results.get("failed", 0)
    threats = results.get("top_threats", [])
    duration = results.get("duration_seconds", 0)

    priority = MessagePriority.HIGH if succeeded == 0 and total > 0 else MessagePriority.MEDIUM

    body_parts = [
        f"Batch analysis completed: {succeeded}/{total} tickets analyzed successfully.",
        f"Failed: {failed}",
        f"Duration: {duration}s",
        "",
    ]
    if threats:
        body_parts.append("Top threats detected:")
        for t in threats[:5]:
            body_parts.append(f"  - {t}")

    return Message(
        ticket_id="batch",
        subject=f"EVAA Batch Analysis Complete: {succeeded}/{total} succeeded",
        body="\n".join(body_parts),
        priority=priority,
        metadata={"notification_type": NotificationType.BATCH_SUMMARY.value, **results},
    )


def format_escalation_alert(ticket: Dict[str, Any], tier: int, timeout_minutes: int) -> Message:
    case = ticket.get("case_number", "Unknown")
    title = ticket.get("title", "Security Incident")
    severity = ticket.get("severity", "UNKNOWN")

    body_parts = [
        f"ESCALATION — Tier {tier}",
        f"No acknowledgment received after {timeout_minutes} minutes.",
        "",
        f"Ticket: {case}",
        f"Title: {title}",
        f"Severity: {severity}",
        "",
        "This alert requires immediate attention.",
    ]

    return Message(
        ticket_id=case,
        subject=f"[ESCALATION Tier {tier}] {severity}: {case} — {title}",
        body="\n".join(body_parts),
        priority=MessagePriority.CRITICAL,
        metadata={"notification_type": NotificationType.ESCALATION_ALERT.value, "tier": tier, "timeout_minutes": timeout_minutes},
    )


def format_ticket_lifecycle(ticket: Dict[str, Any], event: str) -> Message:
    case = ticket.get("case_number", "Unknown")
    title = ticket.get("title", "Security Incident")
    severity = ticket.get("severity", "UNKNOWN")

    body = f"Ticket {case} ({title}) has been {event}.\nSeverity: {severity}"

    return Message(
        ticket_id=case,
        subject=f"Ticket {event}: {case} — {title}",
        body=body,
        priority=MessagePriority.MEDIUM,
        metadata={"notification_type": NotificationType.TICKET_LIFECYCLE.value, "event": event},
    )


def format_digest_summary(metrics: Dict[str, Any]) -> Message:
    period = metrics.get("period_days", 7)
    tickets = metrics.get("tickets_processed", 0)
    confidence = metrics.get("avg_confidence", 0)
    threats = metrics.get("top_threats", [])
    sla = metrics.get("sla_compliance", 0)
    hours = metrics.get("hours_saved", 0)

    body_parts = [
        f"EVAA Weekly Digest — Last {period} Days",
        "=" * 40,
        "",
        f"Tickets Processed: {tickets}",
        f"Average Confidence: {confidence:.1f}%",
        f"SLA Compliance: {sla:.1f}%",
        f"Hours Saved: {hours:.1f}",
        "",
    ]
    if threats:
        body_parts.append("Top Threats:")
        for t in threats[:5]:
            body_parts.append(f"  - {t}")

    return Message(
        ticket_id="digest",
        subject=f"EVAA Weekly Digest: {tickets} tickets, {sla:.0f}% SLA",
        body="\n".join(body_parts),
        priority=MessagePriority.LOW,
        metadata={"notification_type": NotificationType.WEEKLY_DIGEST.value, **metrics},
    )
