"""
Endpoint Central plugin wrapper for EVAA plugin system.

Wraps the existing EndpointCentralTool in the BaseTool interface for unified
registry management, health monitoring, and circuit breaker support.
"""

import logging
from typing import Any, Dict, List

from plugins.base_tool import (
    BaseTool,
    ToolCapability,
    ToolExecutionMode,
    ToolHealthStatus,
    ToolResult,
)
from tools.endpoint_central_tool import EndpointCentralTool

logger = logging.getLogger(__name__)

SUPPORTED_ACTIONS = frozenset({"lookup_device"})


class EndpointCentralPlugin(BaseTool):
    """Plugin wrapper around EndpointCentralTool."""

    @property
    def name(self) -> str:
        return "endpoint_central"

    @property
    def capabilities(self) -> List[ToolCapability]:
        return [
            ToolCapability.GET_DEVICE_INFO,
            ToolCapability.GET_PATCH_STATUS,
            ToolCapability.GET_SOFTWARE_INVENTORY,
        ]

    def __init__(self) -> None:
        super().__init__(execution_mode=ToolExecutionMode.READ_ONLY)
        self._tool = EndpointCentralTool()

    async def execute(self, action: str, params: Dict[str, Any]) -> ToolResult:
        """Execute an Endpoint Central action.

        Supported actions:
            lookup_device -- params: {"hostname": str, "include_software"?: bool}
        """
        if action not in SUPPORTED_ACTIONS:
            return ToolResult(
                success=False,
                action=action,
                error=f"Unknown action: {action}. Supported: {', '.join(sorted(SUPPORTED_ACTIONS))}",
            )

        try:
            data = self._tool.lookup_device(
                hostname=params["hostname"],
                include_software=params.get("include_software", False),
            )
            return ToolResult(success=True, action=action, data=data)

        except Exception as exc:
            logger.error("EndpointCentral plugin error on %s: %s", action, exc)
            return ToolResult(success=False, action=action, error=str(exc))

    async def health_check(self) -> ToolHealthStatus:
        """Return health status based on proxy configuration."""
        configured = bool(self._tool.proxy_base_url and self._tool.internal_token)
        return ToolHealthStatus(
            healthy=configured,
            message="Proxy configured" if configured else "Proxy not configured",
            configured=configured,
        )
