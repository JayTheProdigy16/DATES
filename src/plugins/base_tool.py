"""
Base plugin interface for EVAA tool system.

Provides abstract base class for all security tools (VirusTotal, CrowdStrike, etc).
Enables dynamic tool discovery, health monitoring, and future auto-remediation framework.
"""

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class ToolCapability(Enum):
    """Tool capabilities that can be exposed."""
    # Query capabilities (READ-ONLY)
    QUERY_DETECTIONS = "query_detections"
    QUERY_HOST_INFO = "query_host_info"
    QUERY_IOC = "query_ioc"
    QUERY_VULNERABILITIES = "query_vulnerabilities"
    QUERY_THREAT_INTEL = "query_threat_intel"

    # Analysis capabilities (READ-ONLY)
    ANALYZE_FILE_HASH = "analyze_file_hash"
    ANALYZE_NETWORK_TRAFFIC = "analyze_network_traffic"
    ANALYZE_BEHAVIOR = "analyze_behavior"

    # Device management capabilities (READ-ONLY for now)
    GET_DEVICE_INFO = "get_device_info"
    GET_PATCH_STATUS = "get_patch_status"
    GET_SOFTWARE_INVENTORY = "get_software_inventory"

    # Future remediation capabilities (NOT IMPLEMENTED)
    # These are placeholders for future auto-remediation framework
    ISOLATE_HOST = "isolate_host"  # Network isolation
    QUARANTINE_FILE = "quarantine_file"  # File quarantine
    BLOCK_IOC = "block_ioc"  # IOC blocking
    REMEDIATE_VULNERABILITY = "remediate_vulnerability"  # Patch deployment


class ToolExecutionMode(Enum):
    """Tool execution modes."""
    READ_ONLY = "read_only"  # Query only, no changes
    DRY_RUN = "dry_run"  # Simulate actions, log but don't execute
    EXECUTE = "execute"  # Execute actions (future auto-remediation)


@dataclass
class ToolResult:
    """Result of a tool operation."""
    success: bool
    action: str
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    execution_mode: ToolExecutionMode = ToolExecutionMode.READ_ONLY
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "success": self.success,
            "action": self.action,
            "data": self.data,
            "error": self.error,
            "execution_mode": self.execution_mode.value,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }


@dataclass
class ToolHealthStatus:
    """Health status of a tool."""
    healthy: bool
    message: str
    configured: bool = False
    last_check: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: Dict[str, Any] = field(default_factory=dict)


class BaseTool(ABC):
    """
    Abstract base class for EVAA security tools.

    All tools (VirusTotal, CrowdStrike, Endpoint Central, etc.) should implement this interface.
    This enables:
    - Dynamic tool discovery and registration
    - Standardized execution interface
    - Health monitoring and circuit breaker patterns
    - Future auto-remediation framework
    """

    def __init__(self, execution_mode: ToolExecutionMode = ToolExecutionMode.READ_ONLY):
        """
        Initialize the tool.

        Args:
            execution_mode: Execution mode (read_only, dry_run, execute).
        """
        self._execution_mode = execution_mode
        self._enabled = True
        logger.info(f"{self.__class__.__name__} initialized in {execution_mode.value} mode")

    @property
    @abstractmethod
    def name(self) -> str:
        """
        Get the tool name.

        Returns:
            Tool name (e.g., "virustotal", "crowdstrike").
        """
        pass

    @property
    @abstractmethod
    def capabilities(self) -> List[ToolCapability]:
        """
        Get list of capabilities this tool provides.

        Returns:
            List of ToolCapability enum values.
        """
        pass

    @property
    def execution_mode(self) -> ToolExecutionMode:
        """Get current execution mode."""
        return self._execution_mode

    @execution_mode.setter
    def execution_mode(self, mode: ToolExecutionMode):
        """Set execution mode."""
        self._execution_mode = mode
        logger.info(f"{self.name} execution mode changed to {mode.value}")

    @property
    def enabled(self) -> bool:
        """Check if tool is enabled."""
        return self._enabled

    def enable(self) -> None:
        """Enable the tool."""
        self._enabled = True
        logger.info(f"{self.name} enabled")

    def disable(self) -> None:
        """Disable the tool."""
        self._enabled = False
        logger.warning(f"{self.name} disabled")

    @abstractmethod
    async def execute(self, action: str, params: Dict[str, Any]) -> ToolResult:
        """
        Execute a tool action.

        Args:
            action: Action to execute (e.g., "query_detections", "get_device_info").
            params: Action parameters.

        Returns:
            ToolResult with success status and data.

        Raises:
            ValueError: If action is not supported.
            RuntimeError: If tool is not enabled or configured.
        """
        pass

    @abstractmethod
    async def health_check(self) -> ToolHealthStatus:
        """
        Check if the tool is healthy and can execute actions.

        Returns:
            ToolHealthStatus with health information.
        """
        pass

    def validate_action(self, action: str) -> bool:
        """
        Validate if action is supported by this tool.

        Args:
            action: Action name to validate.

        Returns:
            True if action is supported, False otherwise.
        """
        # Map action strings to capabilities
        action_capability_map = {
            "query_detections": ToolCapability.QUERY_DETECTIONS,
            "query_host_info": ToolCapability.QUERY_HOST_INFO,
            "query_ioc": ToolCapability.QUERY_IOC,
            "query_vulnerabilities": ToolCapability.QUERY_VULNERABILITIES,
            "query_threat_intel": ToolCapability.QUERY_THREAT_INTEL,
            "analyze_file_hash": ToolCapability.ANALYZE_FILE_HASH,
            "analyze_network_traffic": ToolCapability.ANALYZE_NETWORK_TRAFFIC,
            "analyze_behavior": ToolCapability.ANALYZE_BEHAVIOR,
            "get_device_info": ToolCapability.GET_DEVICE_INFO,
            "get_patch_status": ToolCapability.GET_PATCH_STATUS,
            "get_software_inventory": ToolCapability.GET_SOFTWARE_INVENTORY,
            # Remediation actions (not implemented)
            "isolate_host": ToolCapability.ISOLATE_HOST,
            "quarantine_file": ToolCapability.QUARANTINE_FILE,
            "block_ioc": ToolCapability.BLOCK_IOC,
            "remediate_vulnerability": ToolCapability.REMEDIATE_VULNERABILITY,
        }

        capability = action_capability_map.get(action)
        if capability is None:
            logger.warning(f"Unknown action '{action}' for {self.name}")
            return False

        supported = capability in self.capabilities
        if not supported:
            logger.warning(f"Action '{action}' not supported by {self.name}")

        return supported

    def require_enabled(self):
        """
        Check if tool is enabled, raise error if not.

        Raises:
            RuntimeError: If tool is disabled.
        """
        if not self._enabled:
            raise RuntimeError(f"Tool '{self.name}' is disabled")

    def log_action(self, action: str, params: Dict[str, Any], result: ToolResult):
        """
        Log tool action for audit trail.

        Args:
            action: Action executed.
            params: Action parameters.
            result: Action result.
        """
        logger.info(
            f"Tool action: {self.name}.{action} | "
            f"mode={self._execution_mode.value} | "
            f"success={result.success} | "
            f"params={list(params.keys())}"
        )

        # Additional audit logging could go here
        # (e.g., write to audit database, send to SIEM)


class CircuitBreaker:
    """
    Circuit breaker for tool execution to prevent cascading failures.

    Tracks failures and temporarily disables tool if failure threshold is exceeded.
    """

    def __init__(self, failure_threshold: int = 5, timeout_seconds: int = 60):
        """
        Initialize circuit breaker.

        Args:
            failure_threshold: Number of failures before opening circuit.
            timeout_seconds: Seconds to wait before trying again after opening.
        """
        self.failure_threshold = failure_threshold
        self.timeout_seconds = timeout_seconds
        self.failure_count = 0
        self.last_failure_time: Optional[datetime] = None
        self.is_open = False

    def record_success(self):
        """Record successful execution."""
        self.failure_count = 0
        self.is_open = False

    def record_failure(self):
        """Record failed execution."""
        self.failure_count += 1
        self.last_failure_time = datetime.now(timezone.utc)

        if self.failure_count >= self.failure_threshold:
            self.is_open = True
            logger.warning(
                f"Circuit breaker opened after {self.failure_count} failures. "
                f"Will retry after {self.timeout_seconds} seconds."
            )

    def can_execute(self) -> bool:
        """
        Check if execution is allowed.

        Returns:
            True if circuit is closed or timeout has passed, False otherwise.
        """
        if not self.is_open:
            return True

        # Check if timeout has passed
        if self.last_failure_time:
            elapsed = (datetime.now(timezone.utc) - self.last_failure_time).total_seconds()
            if elapsed > self.timeout_seconds:
                logger.info("Circuit breaker timeout expired, allowing retry")
                self.is_open = False
                # Keep failure_count — only reset on successful execution via record_success()
                return True

        return False

    def reset(self):
        """Reset circuit breaker."""
        self.failure_count = 0
        self.is_open = False
        self.last_failure_time = None
