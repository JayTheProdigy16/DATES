"""
Web search plugin wrapper for EVAA plugin system.

Wraps the existing WebSearchTool in the BaseTool interface for unified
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
from tools.web_search_tool import WebSearchTool

logger = logging.getLogger(__name__)

SUPPORTED_ACTIONS = frozenset({"search"})


class WebSearchPlugin(BaseTool):
    """Plugin wrapper around WebSearchTool."""

    @property
    def name(self) -> str:
        return "web_search"

    @property
    def capabilities(self) -> List[ToolCapability]:
        return [ToolCapability.QUERY_THREAT_INTEL]

    def __init__(self) -> None:
        super().__init__(execution_mode=ToolExecutionMode.READ_ONLY)
        self._tool = WebSearchTool()

    async def execute(self, action: str, params: Dict[str, Any]) -> ToolResult:
        """Execute a web search action.

        Supported actions:
            search -- params: {"query": str, "search_type"?: str, "max_results"?: int}
        """
        if action not in SUPPORTED_ACTIONS:
            return ToolResult(
                success=False,
                action=action,
                error=f"Unknown action: {action}. Supported: {', '.join(sorted(SUPPORTED_ACTIONS))}",
            )

        try:
            data = self._tool.search_threat_intelligence(
                query=params["query"],
                search_type=params.get("search_type", "general_threat"),
                max_results=params.get("max_results", 10),
            )
            return ToolResult(success=True, action=action, data=data)

        except Exception as exc:
            logger.error("WebSearch plugin error on %s: %s", action, exc)
            return ToolResult(success=False, action=action, error=str(exc))

    async def health_check(self) -> ToolHealthStatus:
        """Return health status based on proxy configuration."""
        configured = bool(self._tool.proxy_base_url and self._tool.internal_token)
        return ToolHealthStatus(
            healthy=configured,
            message="Proxy configured" if configured else "Proxy not configured",
            configured=configured,
        )
