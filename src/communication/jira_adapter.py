"""
Jira integration adapter for EVAA.

Creates and updates Jira tickets from EVAA security incident analysis.
Integrates with existing ticketing workflow to provide issue tracking in Jira/ServiceNow.
"""

import asyncio
import logging
import os
from functools import partial
from typing import Any, Dict, Optional

from communication.base_adapter import (
    BaseAdapter,
    CommunicationChannel,
    CommunicationResult,
    Message,
    MessagePriority,
)

logger = logging.getLogger(__name__)


class JiraAdapter(BaseAdapter):
    """
    Jira/ServiceNow integration adapter.

    Creates tickets from EVAA findings and links them to Defendify tickets.
    Uses Jira REST API for ticket management operations.
    """

    def __init__(self):
        """Initialize Jira adapter."""
        super().__init__(CommunicationChannel.TICKET)

        self.jira_url = os.getenv("JIRA_API_URL", "").rstrip("/")
        self.jira_token = os.getenv("JIRA_API_TOKEN", "")
        self.jira_user = os.getenv("JIRA_USER_EMAIL", "")
        self.project_key = os.getenv("JIRA_PROJECT_KEY", "SEC")

        # Issue type for security incidents
        self.issue_type = os.getenv("JIRA_ISSUE_TYPE", "Task")

        # Custom field IDs (must match your Jira instance)
        self.custom_fields = {
            "evaa_ticket_id": os.getenv("JIRA_CUSTOM_FIELD_EVAA_ID", "customfield_10100"),
            "defendify_link": os.getenv("JIRA_CUSTOM_FIELD_DEFENDIFY", "customfield_10101"),
            "severity": os.getenv("JIRA_CUSTOM_FIELD_SEVERITY", "customfield_10102"),
            "iocs": os.getenv("JIRA_CUSTOM_FIELD_IOCS", "customfield_10103"),
        }

        # Validate configuration
        if not self.jira_url or not self.jira_token:
            logger.warning("Jira adapter not configured (JIRA_API_URL or JIRA_API_TOKEN missing)")
            self._enabled = False

    async def send(self, message: Message) -> CommunicationResult:
        """
        Create or update a Jira ticket.

        Args:
            message: The message to send (creates new ticket).

        Returns:
            CommunicationResult with ticket URL.
        """
        try:
            import requests
            from requests.auth import HTTPBasicAuth

            # Build Jira issue payload
            issue_data = self._build_issue_payload(message)

            # Create issue
            url = f"{self.jira_url}/rest/api/2/issue"
            auth = HTTPBasicAuth(self.jira_user, self.jira_token)
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
            }

            # Run blocking HTTP call in executor to avoid blocking the event loop
            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                partial(
                    requests.post,
                    url,
                    json=issue_data,
                    headers=headers,
                    auth=auth,
                    timeout=30,
                ),
            )

            if response.status_code not in [200, 201]:
                error_msg = f"Jira API error: {response.status_code} - {response.text[:500]}"
                logger.error(error_msg)
                return CommunicationResult(
                    success=False,
                    channel=self.channel,
                    error=error_msg,
                )

            result = response.json()
            issue_key = result.get("key")
            issue_id = result.get("id")

            # Build ticket URL
            ticket_url = f"{self.jira_url}/browse/{issue_key}"

            logger.info(f"Created Jira ticket: {issue_key} ({ticket_url})")

            return CommunicationResult(
                success=True,
                channel=self.channel,
                message_id=issue_key,
                metadata={
                    "issue_key": issue_key,
                    "issue_id": issue_id,
                    "ticket_url": ticket_url,
                },
            )

        except ImportError:
            error_msg = "requests library not available for Jira integration"
            logger.error(error_msg)
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )
        except Exception as e:
            error_msg = f"Failed to create Jira ticket: {str(e)}"
            logger.exception(error_msg)
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )

    async def health_check(self) -> bool:
        """
        Check if Jira is accessible.

        Returns:
            True if Jira API is reachable, False otherwise.
        """
        if not self._enabled:
            return False

        try:
            import requests
            from requests.auth import HTTPBasicAuth

            url = f"{self.jira_url}/rest/api/2/myself"
            auth = HTTPBasicAuth(self.jira_user, self.jira_token)

            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                partial(requests.get, url, auth=auth, timeout=10),
            )
            return response.status_code == 200

        except Exception as e:
            logger.warning(f"Jira health check failed: {e}")
            return False

    def add_comment(self, issue_key: str, comment_text: str) -> bool:
        """
        Add a comment to an existing Jira ticket.

        Args:
            issue_key: Jira issue key (e.g., "SEC-123").
            comment_text: Comment text to add.

        Returns:
            True if successful, False otherwise.
        """
        try:
            import requests
            from requests.auth import HTTPBasicAuth

            url = f"{self.jira_url}/rest/api/2/issue/{issue_key}/comment"
            auth = HTTPBasicAuth(self.jira_user, self.jira_token)
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
            }

            payload = {"body": comment_text}

            response = requests.post(
                url,
                json=payload,
                headers=headers,
                auth=auth,
                timeout=30,
            )

            if response.status_code not in [200, 201]:
                logger.error(f"Failed to add Jira comment: {response.status_code} - {response.text[:200]}")
                return False

            logger.info(f"Added comment to Jira ticket: {issue_key}")
            return True

        except Exception as e:
            logger.error(f"Error adding Jira comment: {e}")
            return False

    def update_ticket_status(self, issue_key: str, status: str) -> bool:
        """
        Update Jira ticket status via transition.

        Args:
            issue_key: Jira issue key (e.g., "SEC-123").
            status: Target status name (e.g., "In Progress", "Resolved").

        Returns:
            True if successful, False otherwise.
        """
        try:
            import requests
            from requests.auth import HTTPBasicAuth

            # First, get available transitions
            url = f"{self.jira_url}/rest/api/2/issue/{issue_key}/transitions"
            auth = HTTPBasicAuth(self.jira_user, self.jira_token)

            response = requests.get(url, auth=auth, timeout=30)

            if response.status_code != 200:
                logger.error(f"Failed to get transitions: {response.status_code}")
                return False

            transitions = response.json().get("transitions", [])

            # Find transition ID for target status
            transition_id = None
            for transition in transitions:
                if transition.get("to", {}).get("name", "").lower() == status.lower():
                    transition_id = transition.get("id")
                    break

            if not transition_id:
                logger.warning(f"No transition found for status '{status}' on {issue_key}")
                return False

            # Execute transition
            payload = {
                "transition": {
                    "id": transition_id
                }
            }

            response = requests.post(
                url,
                json=payload,
                auth=auth,
                headers={"Content-Type": "application/json"},
                timeout=30,
            )

            if response.status_code not in [200, 204]:
                logger.error(f"Failed to transition ticket: {response.status_code}")
                return False

            logger.info(f"Updated Jira ticket {issue_key} to status '{status}'")
            return True

        except Exception as e:
            logger.error(f"Error updating Jira ticket status: {e}")
            return False

    def link_to_defendify(self, issue_key: str, defendify_url: str) -> bool:
        """
        Link Jira ticket to Defendify ticket via custom field.

        Args:
            issue_key: Jira issue key.
            defendify_url: Defendify ticket URL.

        Returns:
            True if successful, False otherwise.
        """
        try:
            import requests
            from requests.auth import HTTPBasicAuth

            url = f"{self.jira_url}/rest/api/2/issue/{issue_key}"
            auth = HTTPBasicAuth(self.jira_user, self.jira_token)
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
            }

            payload = {
                "fields": {
                    self.custom_fields["defendify_link"]: defendify_url
                }
            }

            response = requests.put(
                url,
                json=payload,
                headers=headers,
                auth=auth,
                timeout=30,
            )

            if response.status_code not in [200, 204]:
                logger.error(f"Failed to link Defendify: {response.status_code}")
                return False

            logger.info(f"Linked Jira ticket {issue_key} to Defendify: {defendify_url}")
            return True

        except Exception as e:
            logger.error(f"Error linking to Defendify: {e}")
            return False

    def _build_issue_payload(self, message: Message) -> Dict[str, Any]:
        """
        Build Jira issue creation payload from EVAA message.

        Args:
            message: Message object with ticket details.

        Returns:
            Jira API payload dict.
        """
        # Map EVAA priority to Jira priority
        priority_map = {
            MessagePriority.CRITICAL: "Highest",
            MessagePriority.HIGH: "High",
            MessagePriority.MEDIUM: "Medium",
            MessagePriority.LOW: "Low",
        }
        jira_priority = priority_map.get(message.priority, "Medium")

        # Build description with metadata
        description_parts = [
            message.body,
            "",
            "---",
            f"*EVAA Ticket ID:* {message.ticket_id}",
        ]

        if message.metadata.get("risk_score"):
            description_parts.append(f"*Risk Score:* {message.metadata['risk_score']}")

        if message.metadata.get("confidence"):
            description_parts.append(f"*Confidence:* {message.metadata['confidence']}")

        description = "\n".join(description_parts)

        # Build payload
        payload = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": message.subject,
                "description": description,
                "issuetype": {"name": self.issue_type},
                "priority": {"name": jira_priority},
            }
        }

        # Add custom fields
        if message.metadata:
            if message.ticket_id:
                payload["fields"][self.custom_fields["evaa_ticket_id"]] = message.ticket_id

            if message.metadata.get("severity"):
                payload["fields"][self.custom_fields["severity"]] = message.metadata["severity"]

            # Add IOCs if available (assumes multi-line text field)
            if message.metadata.get("iocs"):
                iocs = message.metadata["iocs"]
                if isinstance(iocs, list):
                    payload["fields"][self.custom_fields["iocs"]] = "\n".join(iocs)
                else:
                    payload["fields"][self.custom_fields["iocs"]] = str(iocs)

        return payload

    def format_message(
        self,
        recommendation: Any,
        include_actions: bool = True,
    ) -> Message:
        """
        Format a recommendation into a Jira ticket message.

        Args:
            recommendation: The Recommendation object.
            include_actions: Whether to include action items (not used for Jira).

        Returns:
            Formatted Message object.
        """
        from agents.decision_engine import Recommendation

        if isinstance(recommendation, Recommendation):
            priority_map = {
                "critical": MessagePriority.CRITICAL,
                "high": MessagePriority.HIGH,
                "medium": MessagePriority.MEDIUM,
                "low": MessagePriority.LOW,
            }
            urgency = recommendation.routing.get("urgency", "medium")
            priority = priority_map.get(urgency, MessagePriority.MEDIUM)

            # Build detailed body for Jira
            body_parts = [
                f"*Threat Type:* {recommendation.threat_type.value}",
                f"*Action:* {recommendation.action.value}",
                "",
                "*Analysis:*",
                recommendation.reasoning,
                "",
            ]

            # Add evidence if available
            if hasattr(recommendation, "evidence") and recommendation.evidence:
                body_parts.append("*Evidence:*")
                for idx, evidence in enumerate(recommendation.evidence[:5], 1):
                    body_parts.append(f"{idx}. {evidence}")
                body_parts.append("")

            body = "\n".join(body_parts)

            # Extract IOCs from metadata if available
            iocs = []
            if hasattr(recommendation, "iocs") and recommendation.iocs:
                iocs = recommendation.iocs

            return Message(
                ticket_id=recommendation.ticket_id,
                subject=f"[{urgency.upper()}] {recommendation.threat_type.value} - {recommendation.ticket_id}",
                body=body,
                priority=priority,
                metadata={
                    "recommendation_id": recommendation.recommendation_id,
                    "action": recommendation.action.value,
                    "confidence": recommendation.confidence,
                    "risk_score": recommendation.risk_score,
                    "severity": urgency,
                    "iocs": iocs,
                },
            )

        # Fallback for dict-like objects
        return super().format_message(recommendation, include_actions)
