"""
Base communication adapter interface for EVAA.

All communication adapters (Defendify, Email, Teams) implement this interface.
"""

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class CommunicationChannel(Enum):
    """Available communication channels."""
    TICKET = "ticket"
    EMAIL = "email"
    TEAMS = "teams"


class MessagePriority(Enum):
    """Message priority levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class CommunicationResult:
    """Result of a communication attempt."""
    success: bool
    channel: CommunicationChannel
    message_id: Optional[str] = None
    error: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "success": self.success,
            "channel": self.channel.value,
            "message_id": self.message_id,
            "error": self.error,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }


@dataclass
class Message:
    """A message to be sent via a communication adapter."""
    ticket_id: str
    subject: str
    body: str
    priority: MessagePriority
    recipient: Optional[str] = None
    cc: Optional[List[str]] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    # For interactive messages (Teams buttons, etc.)
    actions: Optional[List[Dict[str, str]]] = None
    callback_url: Optional[str] = None


class BaseAdapter(ABC):
    """
    Abstract base class for communication adapters.

    All adapters must implement send() and health_check().
    """

    def __init__(self, channel: CommunicationChannel):
        """
        Initialize the adapter.

        Args:
            channel: The communication channel this adapter handles.
        """
        self.channel = channel
        self._enabled = True
        logger.info(f"{self.__class__.__name__} initialized for channel: {channel.value}")

    @property
    def enabled(self) -> bool:
        """Check if adapter is enabled."""
        return self._enabled

    def disable(self) -> None:
        """Disable the adapter."""
        self._enabled = False
        logger.warning(f"{self.__class__.__name__} disabled")

    def enable(self) -> None:
        """Enable the adapter."""
        self._enabled = True
        logger.info(f"{self.__class__.__name__} enabled")

    @abstractmethod
    async def send(self, message: Message) -> CommunicationResult:
        """
        Send a message via this adapter.

        Args:
            message: The message to send.

        Returns:
            CommunicationResult indicating success/failure.
        """
        pass

    @abstractmethod
    async def health_check(self) -> bool:
        """
        Check if the adapter is healthy and can send messages.

        Returns:
            True if healthy, False otherwise.
        """
        pass

    def format_message(
        self,
        recommendation: Any,
        include_actions: bool = True,
    ) -> Message:
        """
        Format a recommendation into a message for this channel.

        Override in subclasses for channel-specific formatting.

        Args:
            recommendation: The Recommendation object.
            include_actions: Whether to include interactive actions.

        Returns:
            Formatted Message object.
        """
        # Default implementation - subclasses should override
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

            return Message(
                ticket_id=recommendation.ticket_id,
                subject=f"[{urgency.upper()}] {recommendation.threat_type.value} - {recommendation.ticket_id}",
                body=recommendation.reasoning,
                priority=priority,
                metadata={
                    "recommendation_id": recommendation.recommendation_id,
                    "action": recommendation.action.value,
                    "confidence": recommendation.confidence,
                    "risk_score": recommendation.risk_score,
                },
            )

        # Fallback for dict-like objects
        return Message(
            ticket_id=str(recommendation.get("ticket_id", "unknown")),
            subject=str(recommendation.get("subject", "EVAA Recommendation")),
            body=str(recommendation.get("body", "")),
            priority=MessagePriority.MEDIUM,
        )


class CommunicationManager:
    """
    Manages multiple communication adapters and routes messages.

    Provides unified interface for sending recommendations to MDR team.
    """

    def __init__(self):
        """Initialize the communication manager."""
        self._adapters: Dict[CommunicationChannel, BaseAdapter] = {}
        logger.info("CommunicationManager initialized")

    def register_adapter(self, adapter: BaseAdapter) -> None:
        """
        Register a communication adapter.

        Args:
            adapter: The adapter to register.
        """
        self._adapters[adapter.channel] = adapter
        logger.info(f"Registered adapter for channel: {adapter.channel.value}")

    def get_adapter(self, channel: CommunicationChannel) -> Optional[BaseAdapter]:
        """
        Get an adapter by channel.

        Args:
            channel: The channel to get adapter for.

        Returns:
            The adapter if registered, None otherwise.
        """
        return self._adapters.get(channel)

    async def send_recommendation(
        self,
        recommendation: Any,
        channels: Optional[List[str]] = None,
    ) -> List[CommunicationResult]:
        """
        Send a recommendation via specified channels.

        Args:
            recommendation: The Recommendation object to send.
            channels: List of channel names to use. If None, uses recommendation routing.

        Returns:
            List of CommunicationResults for each channel.
        """
        results = []

        # Determine channels from recommendation routing if not specified
        if channels is None:
            routing = getattr(recommendation, "routing", {})
            channels = routing.get("channels", ["ticket"])

        for channel_name in channels:
            try:
                channel = CommunicationChannel(channel_name)
                adapter = self._adapters.get(channel)

                if adapter is None:
                    logger.warning(f"No adapter registered for channel: {channel_name}")
                    results.append(CommunicationResult(
                        success=False,
                        channel=channel,
                        error=f"No adapter registered for channel: {channel_name}",
                    ))
                    continue

                if not adapter.enabled:
                    logger.warning(f"Adapter disabled for channel: {channel_name}")
                    results.append(CommunicationResult(
                        success=False,
                        channel=channel,
                        error="Adapter disabled",
                    ))
                    continue

                message = adapter.format_message(recommendation)
                result = await adapter.send(message)
                results.append(result)

            except ValueError:
                logger.error(f"Unknown channel: {channel_name}")
                results.append(CommunicationResult(
                    success=False,
                    channel=CommunicationChannel.TICKET,
                    error=f"Unknown channel: {channel_name}",
                ))
            except Exception as e:
                logger.error(f"Error sending to {channel_name}: {e}")
                results.append(CommunicationResult(
                    success=False,
                    channel=CommunicationChannel(channel_name) if channel_name in ["ticket", "email", "teams"] else CommunicationChannel.TICKET,
                    error=str(e),
                ))

        return results

    async def health_check_all(self) -> Dict[str, bool]:
        """
        Check health of all registered adapters.

        Returns:
            Dict mapping channel name to health status.
        """
        results = {}
        for channel, adapter in self._adapters.items():
            try:
                results[channel.value] = await adapter.health_check()
            except Exception as e:
                logger.error(f"Health check failed for {channel.value}: {e}")
                results[channel.value] = False
        return results


class RetryableAdapter(BaseAdapter):
    """
    Wraps any BaseAdapter with retry-once + optional fallback logic.

    On failure: retry the same adapter once, then try fallback adapter if provided.
    All attempts are logged to audit_logger if set.
    """

    def __init__(
        self,
        inner: BaseAdapter,
        fallback: Optional[BaseAdapter] = None,
        audit_logger=None,
        max_retries: int = 1,
    ):
        super().__init__(inner.channel)
        self._inner = inner
        self._fallback = fallback
        self._audit_logger = audit_logger
        self._max_retries = max_retries

    @property
    def enabled(self) -> bool:
        return self._inner.enabled

    async def send(self, message: Message) -> CommunicationResult:
        """Send with retry + fallback."""
        last_result = None

        for attempt in range(1 + self._max_retries):
            result = await self._inner.send(message)
            if result.success:
                await self._audit(message, result, "notification.sent", "success")
                return result
            last_result = result
            if attempt < self._max_retries:
                await self._audit(message, result, "notification.retried", "retry")

        # All retries exhausted
        await self._audit(message, last_result, "notification.failed", "failure")

        if self._fallback:
            await self._audit(message, last_result, "notification.fallback", "retry",
                              details={"fallback_channel": self._fallback.channel.value})
            return await self._fallback.send(message)

        return last_result

    async def health_check(self) -> bool:
        return await self._inner.health_check()

    async def _audit(
        self, message: Message, result: CommunicationResult,
        event_type: str, status: str, details: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not self._audit_logger:
            return
        try:
            await self._audit_logger.record(
                event_type=event_type,
                ticket_id=message.ticket_id,
                channel=self._inner.channel.value,
                status=status,
                summary=f"{event_type} via {self._inner.channel.value}: {result.error or 'ok'}",
                details=details or {
                    "message_id": result.message_id,
                    "error": result.error,
                },
            )
        except (RuntimeError, OSError, ValueError):
            pass
