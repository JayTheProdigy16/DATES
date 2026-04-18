"""
Tool registry for EVAA plugin system.

Provides centralized registry for security tools with dynamic discovery,
health monitoring, and circuit breaker patterns.
"""

import logging
from typing import Dict, List, Optional, Any

from plugins.base_tool import BaseTool, ToolCapability, ToolResult, ToolHealthStatus, CircuitBreaker

logger = logging.getLogger(__name__)


class ToolRegistry:
    """
    Central registry for EVAA security tools.

    Manages tool lifecycle:
    - Registration and discovery
    - Health monitoring
    - Circuit breaker management
    - Execution routing
    """

    def __init__(self):
        """Initialize the tool registry."""
        self._tools: Dict[str, BaseTool] = {}
        self._circuit_breakers: Dict[str, CircuitBreaker] = {}
        logger.info("ToolRegistry initialized")

    def register(self, tool: BaseTool) -> None:
        """
        Register a tool in the registry.

        Args:
            tool: The tool to register.

        Raises:
            ValueError: If tool with same name already registered.
        """
        if tool.name in self._tools:
            raise ValueError(f"Tool '{tool.name}' is already registered")

        self._tools[tool.name] = tool
        self._circuit_breakers[tool.name] = CircuitBreaker(
            failure_threshold=5,
            timeout_seconds=60,
        )

        logger.info(
            f"Registered tool: {tool.name} | "
            f"capabilities={[c.value for c in tool.capabilities]} | "
            f"mode={tool.execution_mode.value}"
        )

    def unregister(self, tool_name: str) -> bool:
        """
        Unregister a tool from the registry.

        Args:
            tool_name: Name of tool to unregister.

        Returns:
            True if tool was unregistered, False if not found.
        """
        if tool_name not in self._tools:
            logger.warning(f"Cannot unregister unknown tool: {tool_name}")
            return False

        del self._tools[tool_name]
        del self._circuit_breakers[tool_name]

        logger.info(f"Unregistered tool: {tool_name}")
        return True

    def get_tool(self, tool_name: str) -> Optional[BaseTool]:
        """
        Get a registered tool by name.

        Args:
            tool_name: Name of tool to retrieve.

        Returns:
            The tool if registered, None otherwise.
        """
        return self._tools.get(tool_name)

    def list_tools(self) -> List[str]:
        """
        Get list of all registered tool names.

        Returns:
            List of tool names.
        """
        return list(self._tools.keys())

    def find_tools_by_capability(self, capability: ToolCapability) -> List[BaseTool]:
        """
        Find all tools that support a specific capability.

        Args:
            capability: The capability to search for.

        Returns:
            List of tools that support the capability.
        """
        matching_tools = []
        for tool in self._tools.values():
            if capability in tool.capabilities:
                matching_tools.append(tool)

        return matching_tools

    async def execute(
        self,
        tool_name: str,
        action: str,
        params: Dict[str, Any],
    ) -> ToolResult:
        """
        Execute an action on a registered tool.

        Includes circuit breaker protection and error handling.

        Args:
            tool_name: Name of tool to execute action on.
            action: Action to execute.
            params: Action parameters.

        Returns:
            ToolResult with execution result.

        Raises:
            ValueError: If tool not found or not enabled.
            RuntimeError: If circuit breaker is open.
        """
        # Get tool
        tool = self._tools.get(tool_name)
        if not tool:
            raise ValueError(f"Tool '{tool_name}' not registered")

        if not tool.enabled:
            raise ValueError(f"Tool '{tool_name}' is disabled")

        # Check circuit breaker
        circuit_breaker = self._circuit_breakers[tool_name]
        if not circuit_breaker.can_execute():
            raise RuntimeError(
                f"Circuit breaker is open for '{tool_name}'. "
                f"Too many recent failures. Please try again later."
            )

        # Execute action
        try:
            result = await tool.execute(action, params)

            # Update circuit breaker on success
            if result.success:
                circuit_breaker.record_success()
            else:
                circuit_breaker.record_failure()

            # Log action for audit
            tool.log_action(action, params, result)

            return result

        except Exception as e:
            # Record failure in circuit breaker
            circuit_breaker.record_failure()

            logger.exception(f"Error executing {tool_name}.{action}: {e}")
            raise

    async def health_check_all(self) -> Dict[str, ToolHealthStatus]:
        """
        Check health of all registered tools.

        Returns:
            Dict mapping tool name to health status.
        """
        health_status = {}

        for tool_name, tool in self._tools.items():
            try:
                status = await tool.health_check()
                health_status[tool_name] = status
            except Exception as e:
                logger.error(f"Health check failed for {tool_name}: {e}")
                health_status[tool_name] = ToolHealthStatus(
                    healthy=False,
                    message=f"Health check error: {str(e)}",
                    configured=False,
                )

        return health_status

    def get_circuit_breaker_status(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """
        Get circuit breaker status for a tool.

        Args:
            tool_name: Name of tool.

        Returns:
            Circuit breaker status dict, or None if tool not found.
        """
        circuit_breaker = self._circuit_breakers.get(tool_name)
        if not circuit_breaker:
            return None

        return {
            "is_open": circuit_breaker.is_open,
            "failure_count": circuit_breaker.failure_count,
            "failure_threshold": circuit_breaker.failure_threshold,
            "last_failure_time": circuit_breaker.last_failure_time.isoformat() if circuit_breaker.last_failure_time else None,
        }

    def reset_circuit_breaker(self, tool_name: str) -> bool:
        """
        Manually reset circuit breaker for a tool.

        Args:
            tool_name: Name of tool.

        Returns:
            True if reset, False if tool not found.
        """
        circuit_breaker = self._circuit_breakers.get(tool_name)
        if not circuit_breaker:
            return False

        circuit_breaker.reset()
        logger.info(f"Reset circuit breaker for {tool_name}")
        return True

    def get_tool_info(self, tool_name: str) -> Optional[Dict[str, Any]]:
        """
        Get detailed information about a tool.

        Args:
            tool_name: Name of tool.

        Returns:
            Tool info dict, or None if not found.
        """
        tool = self._tools.get(tool_name)
        if not tool:
            return None

        circuit_breaker = self._circuit_breakers.get(tool_name)
        circuit_status = {
            "is_open": circuit_breaker.is_open if circuit_breaker else False,
            "failure_count": circuit_breaker.failure_count if circuit_breaker else 0,
        }

        return {
            "name": tool.name,
            "enabled": tool.enabled,
            "execution_mode": tool.execution_mode.value,
            "capabilities": [c.value for c in tool.capabilities],
            "circuit_breaker": circuit_status,
        }

    def get_registry_summary(self) -> Dict[str, Any]:
        """
        Get summary of all registered tools.

        Returns:
            Registry summary with tool counts and capabilities.
        """
        total_tools = len(self._tools)
        enabled_tools = sum(1 for t in self._tools.values() if t.enabled)
        disabled_tools = total_tools - enabled_tools

        # Count capabilities across all tools
        capability_counts: Dict[str, int] = {}
        for tool in self._tools.values():
            for capability in tool.capabilities:
                cap_name = capability.value
                capability_counts[cap_name] = capability_counts.get(cap_name, 0) + 1

        return {
            "total_tools": total_tools,
            "enabled_tools": enabled_tools,
            "disabled_tools": disabled_tools,
            "tools": [self.get_tool_info(name) for name in self._tools.keys()],
            "capability_coverage": capability_counts,
        }


# Global registry instance
_registry = ToolRegistry()


def get_registry() -> ToolRegistry:
    """
    Get the global tool registry instance.

    Returns:
        The global ToolRegistry instance.
    """
    return _registry


def register_tool(tool: BaseTool) -> None:
    """
    Register a tool in the global registry.

    Args:
        tool: The tool to register.
    """
    _registry.register(tool)


def get_tool(tool_name: str) -> Optional[BaseTool]:
    """
    Get a tool from the global registry.

    Args:
        tool_name: Name of tool to retrieve.

    Returns:
        The tool if registered, None otherwise.
    """
    return _registry.get_tool(tool_name)
