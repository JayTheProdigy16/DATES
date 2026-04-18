"""
CrowdStrike plugin wrapper for EVAA plugin system.

Wraps the existing CrowdStrikeTool in the BaseTool interface for unified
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
from tools.crowdstrike_tool import CrowdStrikeTool

logger = logging.getLogger(__name__)

SUPPORTED_ACTIONS = frozenset({"search_detections", "get_host_info", "check_ioc"})


class CrowdStrikePlugin(BaseTool):
    """Plugin wrapper around CrowdStrikeTool."""

    @property
    def name(self) -> str:
        return "crowdstrike"

    @property
    def capabilities(self) -> List[ToolCapability]:
        return [
            ToolCapability.QUERY_DETECTIONS,
            ToolCapability.QUERY_HOST_INFO,
            ToolCapability.QUERY_IOC,
        ]

    def __init__(self) -> None:
        super().__init__(execution_mode=ToolExecutionMode.READ_ONLY)
        self._tool = CrowdStrikeTool()

    async def execute(self, action: str, params: Dict[str, Any]) -> ToolResult:
        """Execute a CrowdStrike action.

        Supported actions:
            search_detections -- params: {"ioc"?: str, "hostname"?: str}
            get_host_info     -- params: {"hostname": str}
            check_ioc         -- params: {"ioc": str, "ioc_type"?: str}
        """
        if action not in SUPPORTED_ACTIONS:
            return ToolResult(
                success=False,
                action=action,
                error=f"Unknown action: {action}. Supported: {', '.join(sorted(SUPPORTED_ACTIONS))}",
            )

        try:
            if action == "search_detections":
                data = self._tool.search_detections(
                    ioc=params.get("ioc"),
                    hostname=params.get("hostname"),
                )
            elif action == "get_host_info":
                data = self._tool.get_host_info(params["hostname"])
            else:
                data = self._tool.check_ioc(
                    ioc=params["ioc"],
                    ioc_type=params.get("ioc_type"),
                )

            return ToolResult(success=True, action=action, data=data)

        except Exception as exc:
            logger.error("CrowdStrike plugin error on %s: %s", action, exc)
            return ToolResult(success=False, action=action, error=str(exc))

    async def health_check(self) -> ToolHealthStatus:
        """Return health status based on proxy configuration."""
        configured = bool(self._tool.proxy_base_url and self._tool.internal_token)
        return ToolHealthStatus(
            healthy=configured,
            message="Proxy configured" if configured else "Proxy not configured",
            configured=configured,
        )
