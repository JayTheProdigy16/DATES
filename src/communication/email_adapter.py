"""
Email communication adapter for EVAA.

Sends email alerts for recommendations via SMTP or SendGrid.
"""

import logging
import os
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, List, Optional

import httpx

from communication.base_adapter import (
    BaseAdapter,
    CommunicationChannel,
    CommunicationResult,
    Message,
    MessagePriority,
)

logger = logging.getLogger(__name__)


class EmailAdapter(BaseAdapter):
    """
    Adapter for sending email alerts with EVAA recommendations.

    Supports:
    - SMTP (standard email servers)
    - SendGrid API
    """

    def __init__(
        self,
        smtp_host: Optional[str] = None,
        smtp_port: Optional[int] = None,
        smtp_user: Optional[str] = None,
        smtp_password: Optional[str] = None,
        sendgrid_api_key: Optional[str] = None,
        from_address: Optional[str] = None,
        default_recipients: Optional[List[str]] = None,
    ):
        """
        Initialize the Email adapter.

        Prefers SendGrid if API key is provided, falls back to SMTP.

        Args:
            smtp_host: SMTP server hostname.
            smtp_port: SMTP server port.
            smtp_user: SMTP username.
            smtp_password: SMTP password.
            sendgrid_api_key: SendGrid API key.
            from_address: Email from address.
            default_recipients: Default recipient list for alerts.
        """
        super().__init__(CommunicationChannel.EMAIL)

        # SMTP configuration
        self.smtp_host = smtp_host or os.getenv("SMTP_HOST", "")
        try:
            self.smtp_port = smtp_port or int(os.getenv("SMTP_PORT", "587"))
        except (ValueError, TypeError):
            logger.warning("Invalid SMTP_PORT value, defaulting to 587")
            self.smtp_port = 587
        self.smtp_user = smtp_user or os.getenv("SMTP_USER", "")
        self.smtp_password = smtp_password or os.getenv("SMTP_PASSWORD", "")

        # SendGrid configuration
        self.sendgrid_api_key = sendgrid_api_key or os.getenv("SENDGRID_API_KEY", "")

        # Common configuration
        self.from_address = from_address or os.getenv("EMAIL_FROM_ADDRESS", "evaa@company.com")
        self.default_recipients = default_recipients or self._parse_recipients(
            os.getenv("EMAIL_DEFAULT_RECIPIENTS", "")
        )

        # Determine which backend to use
        self._use_sendgrid = bool(self.sendgrid_api_key)
        self._use_smtp = bool(self.smtp_host and self.smtp_user)

        if not self._use_sendgrid and not self._use_smtp:
            logger.warning(
                "Email adapter initialized without credentials. "
                "Set SENDGRID_API_KEY or SMTP_HOST/SMTP_USER to enable."
            )
            self._enabled = False
        else:
            backend = "SendGrid" if self._use_sendgrid else "SMTP"
            logger.info(f"Email adapter configured with {backend}")

    def _parse_recipients(self, recipients_str: str) -> List[str]:
        """Parse comma-separated recipients string."""
        if not recipients_str:
            return []
        return [r.strip() for r in recipients_str.split(",") if r.strip()]

    async def send(self, message: Message) -> CommunicationResult:
        """
        Send an email alert.

        Args:
            message: The message to send.

        Returns:
            CommunicationResult indicating success/failure.
        """
        if not self._enabled:
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error="Email adapter not configured",
            )

        # Determine recipients
        recipients = [message.recipient] if message.recipient else self.default_recipients
        if message.cc:
            recipients.extend(message.cc)

        if not recipients:
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error="No recipients specified",
            )

        # Use appropriate backend
        if self._use_sendgrid:
            return await self._send_sendgrid(message, recipients)
        else:
            return await self._send_smtp(message, recipients)

    async def _send_sendgrid(
        self, message: Message, recipients: List[str]
    ) -> CommunicationResult:
        """Send email via SendGrid API."""
        try:
            # Build email content
            html_body = self._format_html_email(message)
            text_body = message.body

            # Build SendGrid payload
            payload = {
                "personalizations": [
                    {
                        "to": [{"email": r} for r in recipients],
                        "subject": message.subject,
                    }
                ],
                "from": {"email": self.from_address, "name": "EVAA Security Analyst"},
                "content": [
                    {"type": "text/plain", "value": text_body},
                    {"type": "text/html", "value": html_body},
                ],
                "categories": ["evaa", "security-alert"],
                "custom_args": {
                    "ticket_id": message.ticket_id,
                    "priority": message.priority.value,
                },
            }

            # Set priority headers for high/critical
            if message.priority in [MessagePriority.CRITICAL, MessagePriority.HIGH]:
                payload["headers"] = {
                    "X-Priority": "1",
                    "Importance": "high",
                }

            headers = {
                "Authorization": f"Bearer {self.sendgrid_api_key}",
                "Content-Type": "application/json",
            }

            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(
                    "https://api.sendgrid.com/v3/mail/send",
                    json=payload,
                    headers=headers,
                )

                if response.status_code in [200, 202]:
                    message_id = response.headers.get("X-Message-Id", "")
                    logger.info(
                        f"Email sent via SendGrid to {len(recipients)} recipients: {message_id}"
                    )
                    return CommunicationResult(
                        success=True,
                        channel=self.channel,
                        message_id=message_id,
                        metadata={"recipients": recipients, "backend": "sendgrid"},
                    )
                else:
                    error_msg = f"SendGrid API error: {response.status_code} - {response.text}"
                    logger.error(error_msg)
                    return CommunicationResult(
                        success=False,
                        channel=self.channel,
                        error=error_msg,
                    )

        except Exception as e:
            error_msg = f"SendGrid error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )

    async def _send_smtp(
        self, message: Message, recipients: List[str]
    ) -> CommunicationResult:
        """Send email via SMTP."""
        try:
            # Build MIME message
            msg = MIMEMultipart("alternative")
            msg["Subject"] = message.subject
            msg["From"] = self.from_address
            msg["To"] = ", ".join(recipients)

            # Set priority headers
            if message.priority == MessagePriority.CRITICAL:
                msg["X-Priority"] = "1"
                msg["Importance"] = "high"
            elif message.priority == MessagePriority.HIGH:
                msg["X-Priority"] = "2"
                msg["Importance"] = "high"

            # Attach plain text and HTML versions
            text_part = MIMEText(message.body, "plain")
            html_part = MIMEText(self._format_html_email(message), "html")

            msg.attach(text_part)
            msg.attach(html_part)

            # Send via SMTP
            # Run in thread to not block async
            import asyncio

            loop = asyncio.get_event_loop()
            message_id = await loop.run_in_executor(
                None, self._smtp_send_sync, msg, recipients
            )

            logger.info(f"Email sent via SMTP to {len(recipients)} recipients")
            return CommunicationResult(
                success=True,
                channel=self.channel,
                message_id=message_id,
                metadata={"recipients": recipients, "backend": "smtp"},
            )

        except Exception as e:
            error_msg = f"SMTP error: {str(e)}"
            logger.error(error_msg, exc_info=True)
            return CommunicationResult(
                success=False,
                channel=self.channel,
                error=error_msg,
            )

    def _smtp_send_sync(self, msg: MIMEMultipart, recipients: List[str]) -> str:
        """Synchronous SMTP send (for thread executor)."""
        context = ssl.create_default_context()

        with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(self.smtp_user, self.smtp_password)
            server.sendmail(self.from_address, recipients, msg.as_string())

        return msg.get("Message-ID", "")

    async def health_check(self) -> bool:
        """
        Check if email can be sent.

        Returns:
            True if healthy, False otherwise.
        """
        if not self._enabled:
            return False

        if self._use_sendgrid:
            try:
                headers = {"Authorization": f"Bearer {self.sendgrid_api_key}"}
                async with httpx.AsyncClient(timeout=10.0) as client:
                    response = await client.get(
                        "https://api.sendgrid.com/v3/user/credits",
                        headers=headers,
                    )
                    return response.status_code == 200
            except Exception as e:
                logger.error(f"SendGrid health check failed: {e}")
                return False
        else:
            # Try SMTP connection
            try:
                import asyncio

                loop = asyncio.get_event_loop()
                result = await loop.run_in_executor(None, self._smtp_health_check_sync)
                return result
            except Exception as e:
                logger.error(f"SMTP health check failed: {e}")
                return False

    def _smtp_health_check_sync(self) -> bool:
        """Synchronous SMTP health check."""
        try:
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as server:
                server.ehlo()
                return True
        except (smtplib.SMTPException, OSError, TimeoutError):
            return False

    def format_message(
        self,
        recommendation: Any,
        include_actions: bool = True,
    ) -> Message:
        """
        Format a recommendation into an email message.

        Args:
            recommendation: The Recommendation object.
            include_actions: Whether to include action links.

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
            subject = f"[{urgency.upper()}] {threat_display} - {recommendation.ticket_id}"

            # Build body
            tier_label = {
                RecommendationTier.AUTO_RECOMMEND: "AUTO-RECOMMENDED",
                RecommendationTier.STRONG_RECOMMEND: "STRONGLY RECOMMENDED",
                RecommendationTier.SUGGEST: "SUGGESTED",
                RecommendationTier.ESCALATE: "ESCALATION REQUIRED",
            }

            action_display = recommendation.action.value.replace("_", " ").title()

            body_parts = [
                f"EVAA Security Alert",
                f"=" * 40,
                "",
                f"Ticket: {recommendation.ticket_id}",
                f"Threat Type: {threat_display}",
                f"Status: {tier_label.get(recommendation.tier, 'REVIEW REQUIRED')}",
                "",
                f"RECOMMENDED ACTION: {action_display}",
                f"Target: {recommendation.target}",
                f"Confidence: {recommendation.confidence:.0f}%",
                f"Risk Score: {recommendation.risk_score:.0f}",
                "",
                "REASONING",
                "-" * 40,
                recommendation.reasoning,
                "",
            ]

            if recommendation.mitre_techniques:
                body_parts.append(f"MITRE ATT&CK: {', '.join(recommendation.mitre_techniques)}")
                body_parts.append("")

            if recommendation.evidence_links:
                body_parts.append("EVIDENCE LINKS")
                body_parts.append("-" * 40)
                for link in recommendation.evidence_links:
                    body_parts.append(f"  {link['title']}: {link['url']}")
                body_parts.append("")

            if recommendation.alternative_actions:
                alt_actions = ", ".join(
                    a.value.replace("_", " ").title()
                    for a in recommendation.alternative_actions
                )
                body_parts.append(f"Alternative Actions: {alt_actions}")

            return Message(
                ticket_id=recommendation.ticket_id,
                subject=subject,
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

        return super().format_message(recommendation, include_actions)

    def _format_html_email(self, message: Message) -> str:
        """
        Format message as HTML email.

        Args:
            message: The message to format.

        Returns:
            HTML string.
        """
        priority_colors = {
            MessagePriority.CRITICAL: "#dc3545",  # Red
            MessagePriority.HIGH: "#fd7e14",  # Orange
            MessagePriority.MEDIUM: "#ffc107",  # Yellow
            MessagePriority.LOW: "#28a745",  # Green
        }

        color = priority_colors.get(message.priority, "#6c757d")

        # Convert body to HTML
        body_html = message.body.replace("\n", "<br>")

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 600px;
            margin: 0 auto;
            padding: 20px;
        }}
        .header {{
            background-color: {color};
            color: white;
            padding: 15px 20px;
            border-radius: 5px 5px 0 0;
            margin-bottom: 0;
        }}
        .content {{
            background-color: #f8f9fa;
            padding: 20px;
            border: 1px solid #dee2e6;
            border-top: none;
            border-radius: 0 0 5px 5px;
        }}
        .footer {{
            margin-top: 20px;
            padding-top: 20px;
            border-top: 1px solid #dee2e6;
            font-size: 12px;
            color: #6c757d;
        }}
        a {{
            color: #007bff;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h2 style="margin: 0;">{message.subject}</h2>
    </div>
    <div class="content">
        <p><strong>Ticket ID:</strong> {message.ticket_id}</p>
        <hr>
        {body_html}
    </div>
    <div class="footer">
        <p>This is an automated alert from EVAA - Tier 1 Security Analyst</p>
        <p>Recommendation ID: {message.metadata.get('recommendation_id', 'N/A')}</p>
    </div>
</body>
</html>
"""
        return html
