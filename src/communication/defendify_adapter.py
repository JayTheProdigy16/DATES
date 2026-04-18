"""
Defendify communication adapter for EVAA.

Updates tickets in Defendify with EVAA recommendations.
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


class DefendifyAdapter(BaseAdapter):
    """
    Adapter for updating Defendify tickets with EVAA recommendations.

    Supports:
    - Adding comments/notes to tickets
    - Updating ticket status
    - Adding internal analysis data
    """

    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
    ):
        """
        Initialize the Defendify adapter.

        Args:
            api_url: Defendify API base URL.
            api_key: Defendify API key.
        """
        super().__init__(CommunicationChannel.TICKET)

        self.api_url = api_url or os.getenv("DEFENDIFY_API_URL", "")
        self.api_key = api_key or os.getenv("DEFENDIFY_API_KEY", "")

        # Disable if no credentials configured
        if not self.api_url or not self.api_key:
            logger.warning(
                "Defendify adapter initialized without credentials. "
                "Set DEFENDIFY_API_URL and DEFENDIFY_API_KEY to enable."
            )
            self._enabled = False
        else:
            logger.info(f"Defendify adapter configured for: {self.api_url}")

    async def send(self, message: Message) -> CommunicationResult:
        """
        Send a recommendation to Defendify as a ticket comment.

        Args:
            message: The message to send.

        Returns:
            CommunicationResult indicating success/failure.
        """
        if not self._enabled:
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error="Defendify adapter not configured",
            )

        try:
            # Format the comment for Defendify
            comment_body = self._format_ticket_comment(message)

            # Build API request
            ticket_id = message.ticket_id
            endpoint = f"{self.api_url}/tickets/{ticket_id}/comments"

            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            }

            payload = {
                "body": comment_body,
                "internal": True,  # Internal note, not visible to end customer
                "metadata": {
                    "source": "evaa",
                    "recommendation_id": message.metadata.get("recommendation_id"),
                    "priority": message.priority.value,
                },
            }

            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(endpoint, json=payload, headers=headers)

                if response.status_code in [200, 201]:
                    result_data = response.json()
                    comment_id = result_data.get("id") or result_data.get("comment_id")

                    if not comment_id:
                        logger.warning(
                            f"Defendify returned {response.status_code} but no comment ID for ticket {ticket_id}"
                        )
                        return CommunicationResult(
                            success=False,
                            channel=self.channel,
                            error=f"Defendify returned {response.status_code} but no comment ID",
                        )

                    logger.info(
                        f"Defendify comment added to ticket {ticket_id}: {comment_id}"
                    )

                    return CommunicationResult(
                        success=True,
                        channel=self.channel,
                        message_id=str(comment_id),
                        metadata={
                            "ticket_id": ticket_id,
                            "defendify_response": result_data,
                        },
                    )
                else:
                    error_msg = f"Defendify API error: {response.status_code} - {response.text}"
                    logger.error(error_msg)

                    return CommunicationResult(
                        success=False,
                        channel=self.channel,
                        error=error_msg,
                        metadata={"status_code": response.status_code},
                    )

        except httpx.TimeoutException:
            error_msg = f"Defendify API timeout for ticket {message.ticket_id}"
            logger.error(error_msg)
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )
        except Exception as e:
            error_msg = f"Defendify adapter error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )

    async def health_check(self) -> bool:
        """
        Check if Defendify API is accessible.

        Returns:
            True if healthy, False otherwise.
        """
        if not self._enabled:
            return False

        try:
            endpoint = f"{self.api_url}/health"
            headers = {"Authorization": f"Bearer {self.api_key}"}

            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.get(endpoint, headers=headers)
                return response.status_code == 200

        except Exception as e:
            logger.error(f"Defendify health check failed: {e}")
            return False

    def format_message(
        self,
        recommendation: Any,
        include_actions: bool = True,
    ) -> Message:
        """
        Format a recommendation into a Defendify ticket message.

        Args:
            recommendation: The Recommendation object.
            include_actions: Whether to include action buttons (not applicable for Defendify).

        Returns:
            Formatted Message object.
        """
        from agents.decision_engine import Recommendation, RecommendationTier

        if isinstance(recommendation, Recommendation):
            priority_map = {
                "critical": MessagePriority.CRITICAL,
                "high": MessagePriority.HIGH,
                "medium": MessagePriority.MEDIUM,
                "low": MessagePriority.LOW,
            }
            urgency = recommendation.routing.get("urgency", "medium")
            priority = priority_map.get(urgency, MessagePriority.MEDIUM)

            # Build the message body
            tier_label = {
                RecommendationTier.AUTO_RECOMMEND: "AUTO-RECOMMENDED",
                RecommendationTier.STRONG_RECOMMEND: "STRONGLY RECOMMENDED",
                RecommendationTier.SUGGEST: "SUGGESTED",
                RecommendationTier.ESCALATE: "ESCALATION REQUIRED",
            }

            action_display = recommendation.action.value.replace("_", " ").title()

            body_parts = [
                f"## EVAA Analysis Complete",
                "",
                f"**Recommended Action:** {action_display}",
                f"**Target:** {recommendation.target}",
                f"**Confidence:** {recommendation.confidence:.0f}%",
                f"**Risk Score:** {recommendation.risk_score:.0f}",
                f"**Status:** {tier_label.get(recommendation.tier, 'REVIEW REQUIRED')}",
                "",
                "### Reasoning",
                recommendation.reasoning,
                "",
            ]

            if recommendation.mitre_techniques:
                body_parts.append(f"**MITRE ATT&CK:** {', '.join(recommendation.mitre_techniques)}")
                body_parts.append("")

            if recommendation.evidence_links:
                body_parts.append("### Evidence Links")
                for link in recommendation.evidence_links:
                    body_parts.append(f"- [{link['title']}]({link['url']})")
                body_parts.append("")

            if recommendation.alternative_actions:
                alt_actions = ", ".join(
                    a.value.replace("_", " ").title()
                    for a in recommendation.alternative_actions
                )
                body_parts.append(f"**Alternative Actions:** {alt_actions}")

            return Message(
                ticket_id=recommendation.ticket_id,
                subject=f"EVAA Recommendation: {action_display}",
                body="\n".join(body_parts),
                priority=priority,
                metadata={
                    "recommendation_id": recommendation.recommendation_id,
                    "action": recommendation.action.value,
                    "confidence": recommendation.confidence,
                    "risk_score": recommendation.risk_score,
                    "tier": recommendation.tier.value,
                    "threat_type": recommendation.threat_type.value,
                },
            )

        # Fallback
        return super().format_message(recommendation, include_actions)

    def _format_ticket_comment(self, message: Message) -> str:
        """
        Format a message as a Defendify ticket comment.

        Args:
            message: The message to format.

        Returns:
            Formatted comment string.
        """
        priority_emoji = {
            MessagePriority.CRITICAL: "\U0001F534",  # Red circle
            MessagePriority.HIGH: "\U0001F7E0",  # Orange circle
            MessagePriority.MEDIUM: "\U0001F7E1",  # Yellow circle
            MessagePriority.LOW: "\U0001F7E2",  # Green circle
        }

        emoji = priority_emoji.get(message.priority, "\u2139\uFE0F")

        header = f"{emoji} **{message.subject}**"

        return f"{header}\n\n{message.body}"

    async def update_ticket_status(
        self,
        ticket_id: str,
        status: str,
        reason: Optional[str] = None,
    ) -> CommunicationResult:
        """
        Update a ticket's status in Defendify.

        Args:
            ticket_id: The ticket case number.
            status: New status value.
            reason: Optional reason for status change.

        Returns:
            CommunicationResult indicating success/failure.
        """
        if not self._enabled:
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error="Defendify adapter not configured",
            )

        try:
            endpoint = f"{self.api_url}/tickets/{ticket_id}"
            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            }

            payload: Dict[str, Any] = {"status": status}
            if reason:
                payload["status_reason"] = reason

            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.patch(endpoint, json=payload, headers=headers)

                if response.status_code in [200, 204]:
                    logger.info(f"Defendify ticket {ticket_id} status updated to: {status}")
                    return CommunicationResult(
                        success=True,
                        channel=self.channel,
                        metadata={"ticket_id": ticket_id, "new_status": status},
                    )
                else:
                    error_msg = f"Defendify status update failed: {response.status_code}"
                    logger.error(error_msg)
                    return CommunicationResult(
                        success=False,
                        channel=self.channel,
                        error=error_msg,
                    )

        except Exception as e:
            error_msg = f"Defendify status update error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )
