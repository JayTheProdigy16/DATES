"""
VirusTotal plugin wrapper for EVAA plugin system.

Wraps the existing VirusTotalTool in the BaseTool interface for unified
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
from tools.virustotal_tool import VirusTotalTool

logger = logging.getLogger(__name__)

SUPPORTED_ACTIONS = frozenset({"check_hash", "check_ip", "check_domain"})


class VirusTotalPlugin(BaseTool):
    """Plugin wrapper around VirusTotalTool."""

    @property
    def name(self) -> str:
        return "virustotal"

    @property
    def capabilities(self) -> List[ToolCapability]:
        return [ToolCapability.QUERY_IOC, ToolCapability.ANALYZE_FILE_HASH]

    def __init__(self) -> None:
        super().__init__(execution_mode=ToolExecutionMode.READ_ONLY)
        self._tool = VirusTotalTool()

    async def execute(self, action: str, params: Dict[str, Any]) -> ToolResult:
        """Execute a VirusTotal action.

        Supported actions:
            check_hash  -- params: {"hash_value": str}
            check_ip    -- params: {"ip_address": str}
            check_domain -- params: {"domain": str}
        """
        if action not in SUPPORTED_ACTIONS:
            return ToolResult(
                success=False,
                action=action,
                error=f"Unknown action: {action}. Supported: {', '.join(sorted(SUPPORTED_ACTIONS))}",
            )

        try:
            if action == "check_hash":
                data = self._tool.check_file_hash(params["hash_value"])
            elif action == "check_ip":
                data = self._tool.check_ip(params["ip_address"])
            else:
                data = self._tool.check_domain(params["domain"])

            return ToolResult(success=True, action=action, data=data)

        except Exception as exc:
            logger.error("VirusTotal plugin error on %s: %s", action, exc)
            return ToolResult(success=False, action=action, error=str(exc))

    async def health_check(self) -> ToolHealthStatus:
        """Return health status based on proxy configuration."""
        configured = bool(self._tool.proxy_base_url and self._tool.internal_token)
        return ToolHealthStatus(
            healthy=configured,
            message="Proxy configured" if configured else "Proxy not configured",
            configured=configured,
        )
