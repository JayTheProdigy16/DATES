"""
Microsoft Teams communication adapter for EVAA.

Sends alerts to Teams channels via webhooks with Adaptive Cards.
"""

import logging
import os
from typing import Any, Dict, List, Optional

import httpx

from communication.base_adapter import (
    BaseAdapter,
    CommunicationChannel,
    CommunicationResult,
    Message,
    MessagePriority,
)

logger = logging.getLogger(__name__)


class TeamsAdapter(BaseAdapter):
    """
    Adapter for sending alerts to Microsoft Teams via webhooks.

    Supports:
    - Adaptive Card messages with rich formatting
    - Interactive buttons for feedback
    - @mention support for critical alerts
    - Retry logic with email fallback
    """

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        oncall_mention: Optional[str] = None,
        fallback_adapter: Optional[BaseAdapter] = None,
    ):
        """
        Initialize the Teams adapter.

        Args:
            webhook_url: Teams incoming webhook URL.
            oncall_mention: Email of on-call person to @mention for critical alerts.
            fallback_adapter: Fallback adapter (e.g., email) if Teams fails.
        """
        super().__init__(CommunicationChannel.TEAMS)

        self.webhook_url = webhook_url or os.getenv("TEAMS_WEBHOOK_URL", "")
        self.oncall_mention = oncall_mention or os.getenv("TEAMS_ONCALL_MENTION", "")
        self.fallback_adapter = fallback_adapter
        self.feedback_callback_url = os.getenv("FEEDBACK_CALLBACK_URL", "")

        if not self.webhook_url:
            logger.warning(
                "Teams adapter initialized without webhook URL. "
                "Set TEAMS_WEBHOOK_URL to enable."
            )
            self._enabled = False
        else:
            logger.info("Teams adapter configured")

    async def send(self, message: Message) -> CommunicationResult:
        """
        Send a message to Teams via webhook.

        Args:
            message: The message to send.

        Returns:
            CommunicationResult indicating success/failure.
        """
        if not self._enabled:
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error="Teams adapter not configured",
            )

        try:
            # Build Adaptive Card
            card = self._build_adaptive_card(message)

            # Build webhook payload
            payload = {
                "type": "message",
                "attachments": [
                    {
                        "contentType": "application/vnd.microsoft.card.adaptive",
                        "content": card,
                    }
                ],
            }

            # Add @mention if critical
            if message.priority == MessagePriority.CRITICAL and self.oncall_mention:
                payload["msteams"] = {
                    "entities": [
                        {
                            "type": "mention",
                            "text": f"<at>{self.oncall_mention}</at>",
                            "mentioned": {
                                "id": self.oncall_mention,
                                "name": self.oncall_mention,
                            },
                        }
                    ]
                }

            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(self.webhook_url, json=payload)

                # Teams webhooks return 200 OK on success
                if response.status_code == 200:
                    logger.info(f"Teams message sent for ticket {message.ticket_id}")
                    return CommunicationResult(
                        success=True,
                        channel=self.channel,
                        message_id=f"teams_{message.ticket_id}",
                        metadata={"ticket_id": message.ticket_id},
                    )
                else:
                    error_msg = f"Teams webhook error: {response.status_code} - {response.text}"
                    logger.error(error_msg)

                    # Try fallback if available
                    if self.fallback_adapter:
                        logger.info("Attempting fallback to email")
                        return await self.fallback_adapter.send(message)

                    return CommunicationResult(
                        success=False,
                        channel=self.channel,
                        error=error_msg,
                    )

        except httpx.TimeoutException:
            error_msg = f"Teams webhook timeout for ticket {message.ticket_id}"
            logger.error(error_msg)

            # Try fallback
            if self.fallback_adapter:
                logger.info("Attempting fallback to email after timeout")
                return await self.fallback_adapter.send(message)

            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )
        except Exception as e:
            error_msg = f"Teams adapter error: {str(e)}"
            logger.error(error_msg, exc_info=True)

            # Try fallback
            if self.fallback_adapter:
                return await self.fallback_adapter.send(message)

            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )

    async def health_check(self) -> bool:
        """
        Check if Teams webhook is reachable.

        Note: Teams webhooks don't have a dedicated health endpoint,
        so we just verify the URL is configured.

        Returns:
            True if configured, False otherwise.
        """
        return self._enabled and bool(self.webhook_url)

    def format_message(
        self,
        recommendation: Any,
        include_actions: bool = True,
    ) -> Message:
        """
        Format a recommendation into a Teams message.

        Args:
            recommendation: The Recommendation object.
            include_actions: Whether to include action buttons.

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

            # Build subject
            threat_display = recommendation.threat_type.value.replace("_", " ").title()
            subject = f"{threat_display} - {recommendation.ticket_id}"

            # Build body (used for fallback)
            body = recommendation.reasoning

            # Build actions for buttons
            actions = None
            if include_actions and self.feedback_callback_url:
                actions = [
                    {
                        "type": "accept",
                        "label": "Accept",
                        "url": f"{self.feedback_callback_url}?ticket_id={recommendation.ticket_id}&recommendation_id={recommendation.recommendation_id}&feedback=accepted",
                    },
                    {
                        "type": "reject",
                        "label": "Reject",
                        "url": f"{self.feedback_callback_url}?ticket_id={recommendation.ticket_id}&recommendation_id={recommendation.recommendation_id}&feedback=rejected",
                    },
                    {
                        "type": "view",
                        "label": "View Details",
                        "url": f"{self.feedback_callback_url.rsplit('/', 1)[0]}/tickets/{recommendation.ticket_id}",
                    },
                ]

            return Message(
                ticket_id=recommendation.ticket_id,
                subject=subject,
                body=body,
                priority=priority,
                actions=actions,
                callback_url=self.feedback_callback_url,
                metadata={
                    "recommendation_id": recommendation.recommendation_id,
                    "action": recommendation.action.value,
                    "confidence": recommendation.confidence,
                    "risk_score": recommendation.risk_score,
                    "tier": recommendation.tier.value,
                    "threat_type": recommendation.threat_type.value,
                    "target": recommendation.target,
                    "alternative_actions": [a.value for a in recommendation.alternative_actions],
                    "evidence_links": recommendation.evidence_links,
                    "mitre_techniques": recommendation.mitre_techniques,
                    "teams_mention": recommendation.routing.get("teams_mention", False),
                },
            )

        return super().format_message(recommendation, include_actions)

    def _build_adaptive_card(self, message: Message) -> Dict[str, Any]:
        """
        Build an Adaptive Card for Teams.

        Args:
            message: The message to format.

        Returns:
            Adaptive Card JSON structure.
        """
        # Color mapping
        color_map = {
            MessagePriority.CRITICAL: "attention",  # Red
            MessagePriority.HIGH: "warning",  # Orange/Yellow
            MessagePriority.MEDIUM: "accent",  # Blue
            MessagePriority.LOW: "good",  # Green
        }
        container_style = color_map.get(message.priority, "default")

        # Emoji mapping
        emoji_map = {
            MessagePriority.CRITICAL: "\U0001F534",  # Red circle
            MessagePriority.HIGH: "\U0001F7E0",  # Orange circle
            MessagePriority.MEDIUM: "\U0001F7E1",  # Yellow circle
            MessagePriority.LOW: "\U0001F7E2",  # Green circle
        }
        emoji = emoji_map.get(message.priority, "\u26A0\uFE0F")

        # Extract metadata
        metadata = message.metadata or {}
        action_display = metadata.get("action", "unknown").replace("_", " ").title()
        target = metadata.get("target", "Unknown")
        confidence = metadata.get("confidence", 0)
        risk_score = metadata.get("risk_score", 0)
        tier = metadata.get("tier", "unknown").replace("_", " ").title()
        mitre = metadata.get("mitre_techniques", [])
        evidence_links = metadata.get("evidence_links", [])
        alternatives = metadata.get("alternative_actions", [])

        # Build card body
        body: List[Dict[str, Any]] = [
            # Header
            {
                "type": "TextBlock",
                "size": "Large",
                "weight": "Bolder",
                "text": f"{emoji} {message.priority.value.upper()}: {message.subject}",
                "wrap": True,
            },
            # Divider
            {
                "type": "TextBlock",
                "text": "---",
                "spacing": "Small",
            },
            # Key metrics in columns
            {
                "type": "ColumnSet",
                "columns": [
                    {
                        "type": "Column",
                        "width": "auto",
                        "items": [
                            {"type": "TextBlock", "text": "**Action:**", "wrap": True},
                            {"type": "TextBlock", "text": "**Target:**", "wrap": True},
                            {"type": "TextBlock", "text": "**Confidence:**", "wrap": True},
                            {"type": "TextBlock", "text": "**Risk:**", "wrap": True},
                            {"type": "TextBlock", "text": "**Status:**", "wrap": True},
                        ],
                    },
                    {
                        "type": "Column",
                        "width": "stretch",
                        "items": [
                            {"type": "TextBlock", "text": action_display, "wrap": True},
                            {"type": "TextBlock", "text": target, "wrap": True},
                            {"type": "TextBlock", "text": f"{confidence:.0f}%", "wrap": True},
                            {"type": "TextBlock", "text": f"{risk_score:.0f}", "wrap": True},
                            {"type": "TextBlock", "text": tier, "wrap": True, "color": container_style},
                        ],
                    },
                ],
            },
            # Reasoning
            {
                "type": "TextBlock",
                "text": "**Reasoning:**",
                "spacing": "Medium",
            },
            {
                "type": "TextBlock",
                "text": message.body,
                "wrap": True,
            },
        ]

        # Add MITRE techniques if present
        if mitre:
            body.append({
                "type": "TextBlock",
                "text": f"**MITRE ATT&CK:** {', '.join(mitre[:3])}",
                "spacing": "Small",
                "wrap": True,
            })

        # Add evidence links if present
        if evidence_links:
            body.append({
                "type": "TextBlock",
                "text": "**Quick Links:**",
                "spacing": "Medium",
            })
            for link in evidence_links[:3]:
                body.append({
                    "type": "TextBlock",
                    "text": f"- [{link.get('title', 'Link')}]({link.get('url', '#')})",
                    "wrap": True,
                })

        # Add alternatives if present
        if alternatives:
            alt_text = ", ".join(a.replace("_", " ").title() for a in alternatives[:3])
            body.append({
                "type": "TextBlock",
                "text": f"**Alternatives:** {alt_text}",
                "spacing": "Small",
                "wrap": True,
            })

        # Build actions
        card_actions: List[Dict[str, Any]] = []
        if message.actions:
            for action in message.actions:
                if action["type"] == "accept":
                    card_actions.append({
                        "type": "Action.OpenUrl",
                        "title": "\U0001F44D Accept",
                        "url": action["url"],
                    })
                elif action["type"] == "reject":
                    card_actions.append({
                        "type": "Action.OpenUrl",
                        "title": "\U0001F44E Reject",
                        "url": action["url"],
                    })
                elif action["type"] == "view":
                    card_actions.append({
                        "type": "Action.OpenUrl",
                        "title": "\U0001F4CB View Details",
                        "url": action["url"],
                    })

        # Build the card
        card = {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "body": body,
        }

        if card_actions:
            card["actions"] = card_actions

        return card

    def set_fallback(self, adapter: BaseAdapter) -> None:
        """
        Set a fallback adapter for when Teams fails.

        Args:
            adapter: The fallback adapter (typically email).
        """
        self.fallback_adapter = adapter
        logger.info(f"Set fallback adapter: {adapter.__class__.__name__}")
