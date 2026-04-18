"""
EVAA Plugin System.

Provides plugin architecture for security tools with:
- Dynamic tool discovery and registration
- Standardized execution interface
- Health monitoring and circuit breakers
- Future auto-remediation framework

Current deployment: READ-ONLY analysis mode only.
"""

from plugins.base_tool import (
    BaseTool,
    ToolCapability,
    ToolExecutionMode,
    ToolResult,
    ToolHealthStatus,
    CircuitBreaker,
)
from plugins.tool_registry import (
    ToolRegistry,
    get_registry,
    register_tool,
    get_tool,
)

__all__ = [
    "BaseTool",
    "ToolCapability",
    "ToolExecutionMode",
    "ToolResult",
    "ToolHealthStatus",
    "CircuitBreaker",
    "ToolRegistry",
    "get_registry",
    "register_tool",
    "get_tool",
]
