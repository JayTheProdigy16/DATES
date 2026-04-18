"""Tests for plugin wrappers around existing EVAA tools.

Validates that each plugin:
- Has the correct name and capabilities
- Routes actions to the underlying tool correctly
- Returns ToolResult on both success and unknown action
- Reports healthy status via health_check()
- Can be registered in the ToolRegistry
"""

import asyncio
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

# Ensure src/ is on the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from plugins.base_tool import ToolCapability, ToolExecutionMode, ToolResult, ToolHealthStatus


def _run(coro):
    """Run an async coroutine synchronously."""
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Helpers -- each builds a plugin with a mocked underlying tool
# ---------------------------------------------------------------------------

def _make_vt_plugin():
    """Create a VirusTotalPlugin with mocked inner tool."""
    with patch("plugins.vt_plugin.VirusTotalTool") as mock_cls:
        mock_tool = MagicMock()
        mock_tool.proxy_base_url = "http://localhost:9000"
        mock_tool.internal_token = "test-token"
        mock_cls.return_value = mock_tool

        from plugins.vt_plugin import VirusTotalPlugin
        plugin = VirusTotalPlugin()
    return plugin, mock_tool


def _make_ws_plugin():
    with patch("plugins.websearch_plugin.WebSearchTool") as mock_cls:
        mock_tool = MagicMock()
        mock_tool.proxy_base_url = "http://localhost:9000"
        mock_tool.internal_token = "test-token"
        mock_cls.return_value = mock_tool

        from plugins.websearch_plugin import WebSearchPlugin
        plugin = WebSearchPlugin()
    return plugin, mock_tool


def _make_ec_plugin():
    with patch("plugins.endpoint_central_plugin.EndpointCentralTool") as mock_cls:
        mock_tool = MagicMock()
        mock_tool.proxy_base_url = "http://localhost:9000"
        mock_tool.internal_token = "test-token"
        mock_cls.return_value = mock_tool

        from plugins.endpoint_central_plugin import EndpointCentralPlugin
        plugin = EndpointCentralPlugin()
    return plugin, mock_tool


def _make_cs_plugin():
    with patch("plugins.crowdstrike_plugin.CrowdStrikeTool") as mock_cls:
        mock_tool = MagicMock()
        mock_tool.proxy_base_url = "http://localhost:9000"
        mock_tool.internal_token = "test-token"
        mock_cls.return_value = mock_tool

        from plugins.crowdstrike_plugin import CrowdStrikePlugin
        plugin = CrowdStrikePlugin()
    return plugin, mock_tool


# ---------------------------------------------------------------------------
# VirusTotal Plugin
# ---------------------------------------------------------------------------

class TestVirusTotalPlugin:

    def test_name(self):
        plugin, _ = _make_vt_plugin()
        assert plugin.name == "virustotal"

    def test_capabilities(self):
        plugin, _ = _make_vt_plugin()
        assert ToolCapability.QUERY_IOC in plugin.capabilities
        assert ToolCapability.ANALYZE_FILE_HASH in plugin.capabilities

    def test_execution_mode(self):
        plugin, _ = _make_vt_plugin()
        assert plugin.execution_mode == ToolExecutionMode.READ_ONLY

    def test_execute_check_hash(self):
        plugin, mock_tool = _make_vt_plugin()
        mock_tool.check_file_hash.return_value = {"success": True, "hash": "abc"}
        result = _run(plugin.execute("check_hash", {"hash_value": "abc123"}))
        assert isinstance(result, ToolResult)
        assert result.success is True
        assert result.action == "check_hash"
        mock_tool.check_file_hash.assert_called_once_with("abc123")

    def test_execute_check_ip(self):
        plugin, mock_tool = _make_vt_plugin()
        mock_tool.check_ip.return_value = {"success": True, "ip": "1.2.3.4"}
        result = _run(plugin.execute("check_ip", {"ip_address": "1.2.3.4"}))
        assert result.success is True
        mock_tool.check_ip.assert_called_once_with("1.2.3.4")

    def test_execute_check_domain(self):
        plugin, mock_tool = _make_vt_plugin()
        mock_tool.check_domain.return_value = {"success": True, "domain": "evil.com"}
        result = _run(plugin.execute("check_domain", {"domain": "evil.com"}))
        assert result.success is True
        mock_tool.check_domain.assert_called_once_with("evil.com")

    def test_execute_unknown_action(self):
        plugin, _ = _make_vt_plugin()
        result = _run(plugin.execute("unknown_action", {}))
        assert isinstance(result, ToolResult)
        assert result.success is False
        assert "Unknown action" in result.error

    def test_execute_error_handling(self):
        plugin, mock_tool = _make_vt_plugin()
        mock_tool.check_file_hash.side_effect = RuntimeError("connection failed")
        result = _run(plugin.execute("check_hash", {"hash_value": "abc"}))
        assert result.success is False
        assert "connection failed" in result.error

    def test_health_check_configured(self):
        plugin, _ = _make_vt_plugin()
        status = _run(plugin.health_check())
        assert isinstance(status, ToolHealthStatus)
        assert status.healthy is True
        assert status.configured is True

    def test_health_check_not_configured(self):
        plugin, mock_tool = _make_vt_plugin()
        mock_tool.proxy_base_url = ""
        mock_tool.internal_token = ""
        status = _run(plugin.health_check())
        assert status.healthy is False
        assert status.configured is False


# ---------------------------------------------------------------------------
# WebSearch Plugin
# ---------------------------------------------------------------------------

class TestWebSearchPlugin:

    def test_name(self):
        plugin, _ = _make_ws_plugin()
        assert plugin.name == "web_search"

    def test_capabilities(self):
        plugin, _ = _make_ws_plugin()
        assert ToolCapability.QUERY_THREAT_INTEL in plugin.capabilities

    def test_execute_search(self):
        plugin, mock_tool = _make_ws_plugin()
        mock_tool.search_threat_intelligence.return_value = {
            "success": True, "results": [], "total_results": 0
        }
        result = _run(plugin.execute("search", {"query": "ransomware 2026"}))
        assert result.success is True
        assert result.action == "search"
        mock_tool.search_threat_intelligence.assert_called_once_with(
            query="ransomware 2026",
            search_type="general_threat",
            max_results=10,
        )

    def test_execute_search_with_params(self):
        plugin, mock_tool = _make_ws_plugin()
        mock_tool.search_threat_intelligence.return_value = {"success": True}
        result = _run(plugin.execute("search", {
            "query": "CVE-2025-1234",
            "search_type": "ioc",
            "max_results": 5,
        }))
        assert result.success is True
        mock_tool.search_threat_intelligence.assert_called_once_with(
            query="CVE-2025-1234",
            search_type="ioc",
            max_results=5,
        )

    def test_execute_unknown_action(self):
        plugin, _ = _make_ws_plugin()
        result = _run(plugin.execute("nope", {}))
        assert result.success is False
        assert "Unknown action" in result.error

    def test_health_check(self):
        plugin, _ = _make_ws_plugin()
        status = _run(plugin.health_check())
        assert isinstance(status, ToolHealthStatus)
        assert status.healthy is True


# ---------------------------------------------------------------------------
# Endpoint Central Plugin
# ---------------------------------------------------------------------------

class TestEndpointCentralPlugin:

    def test_name(self):
        plugin, _ = _make_ec_plugin()
        assert plugin.name == "endpoint_central"

    def test_capabilities(self):
        plugin, _ = _make_ec_plugin()
        caps = plugin.capabilities
        assert ToolCapability.GET_DEVICE_INFO in caps
        assert ToolCapability.GET_PATCH_STATUS in caps
        assert ToolCapability.GET_SOFTWARE_INVENTORY in caps

    def test_execute_lookup_device(self):
        plugin, mock_tool = _make_ec_plugin()
        mock_tool.lookup_device.return_value = {"success": True, "hostname": "WS-001"}
        result = _run(plugin.execute("lookup_device", {"hostname": "WS-001"}))
        assert result.success is True
        mock_tool.lookup_device.assert_called_once_with(
            hostname="WS-001",
            include_software=False,
        )

    def test_execute_unknown_action(self):
        plugin, _ = _make_ec_plugin()
        result = _run(plugin.execute("reboot_device", {}))
        assert result.success is False
        assert "Unknown action" in result.error

    def test_health_check(self):
        plugin, _ = _make_ec_plugin()
        status = _run(plugin.health_check())
        assert status.healthy is True


# ---------------------------------------------------------------------------
# CrowdStrike Plugin
# ---------------------------------------------------------------------------

class TestCrowdStrikePlugin:

    def test_name(self):
        plugin, _ = _make_cs_plugin()
        assert plugin.name == "crowdstrike"

    def test_capabilities(self):
        plugin, _ = _make_cs_plugin()
        caps = plugin.capabilities
        assert ToolCapability.QUERY_DETECTIONS in caps
        assert ToolCapability.QUERY_HOST_INFO in caps
        assert ToolCapability.QUERY_IOC in caps

    def test_execute_search_detections(self):
        plugin, mock_tool = _make_cs_plugin()
        mock_tool.search_detections.return_value = {"success": True, "total_count": 3}
        result = _run(plugin.execute("search_detections", {"hostname": "WS-001"}))
        assert result.success is True
        mock_tool.search_detections.assert_called_once_with(
            ioc=None, hostname="WS-001"
        )

    def test_execute_get_host_info(self):
        plugin, mock_tool = _make_cs_plugin()
        mock_tool.get_host_info.return_value = {"success": True}
        result = _run(plugin.execute("get_host_info", {"hostname": "WS-001"}))
        assert result.success is True
        mock_tool.get_host_info.assert_called_once_with("WS-001")

    def test_execute_check_ioc(self):
        plugin, mock_tool = _make_cs_plugin()
        mock_tool.check_ioc.return_value = {"success": True, "found": True}
        result = _run(plugin.execute("check_ioc", {"ioc": "1.2.3.4", "ioc_type": "ipv4"}))
        assert result.success is True
        mock_tool.check_ioc.assert_called_once_with(ioc="1.2.3.4", ioc_type="ipv4")

    def test_execute_unknown_action(self):
        plugin, _ = _make_cs_plugin()
        result = _run(plugin.execute("isolate_host", {}))
        assert result.success is False
        assert "Unknown action" in result.error

    def test_health_check(self):
        plugin, _ = _make_cs_plugin()
        status = _run(plugin.health_check())
        assert status.healthy is True


# ---------------------------------------------------------------------------
# Registry Integration
# ---------------------------------------------------------------------------

class TestPluginRegistryIntegration:

    def _make_all_plugins(self):
        """Create all four plugins with mocked inner tools."""
        vt_plugin, _ = _make_vt_plugin()
        ws_plugin, _ = _make_ws_plugin()
        ec_plugin, _ = _make_ec_plugin()
        cs_plugin, _ = _make_cs_plugin()
        return vt_plugin, ws_plugin, ec_plugin, cs_plugin

    def test_register_all_plugins(self):
        """All four plugins can be registered without conflict."""
        from plugins.tool_registry import ToolRegistry

        vt, ws, ec, cs = self._make_all_plugins()
        registry = ToolRegistry()
        registry.register(vt)
        registry.register(ws)
        registry.register(ec)
        registry.register(cs)

        tools = registry.list_tools()
        assert len(tools) == 4
        assert "virustotal" in tools
        assert "web_search" in tools
        assert "endpoint_central" in tools
        assert "crowdstrike" in tools

    def test_find_tools_by_capability(self):
        """Registry can locate tools by capability."""
        from plugins.tool_registry import ToolRegistry

        vt, ws, ec, cs = self._make_all_plugins()
        registry = ToolRegistry()
        registry.register(vt)
        registry.register(ws)
        registry.register(ec)
        registry.register(cs)

        ioc_tools = registry.find_tools_by_capability(ToolCapability.QUERY_IOC)
        assert len(ioc_tools) == 2  # VT + CrowdStrike

        device_tools = registry.find_tools_by_capability(ToolCapability.GET_DEVICE_INFO)
        assert len(device_tools) == 1  # Endpoint Central only

    def test_registry_execute(self):
        """Registry execute() routes to the correct plugin."""
        from plugins.tool_registry import ToolRegistry

        plugin, mock_tool = _make_vt_plugin()
        mock_tool.check_file_hash.return_value = {"success": True}

        registry = ToolRegistry()
        registry.register(plugin)

        result = _run(registry.execute("virustotal", "check_hash", {"hash_value": "abc"}))
        assert isinstance(result, ToolResult)
        assert result.success is True

    def test_registry_summary(self):
        """Registry summary includes all registered tools."""
        from plugins.tool_registry import ToolRegistry

        vt, ws, ec, cs = self._make_all_plugins()
        registry = ToolRegistry()
        registry.register(vt)
        registry.register(ws)
        registry.register(ec)
        registry.register(cs)

        summary = registry.get_registry_summary()
        assert summary["total_tools"] == 4
        assert summary["enabled_tools"] == 4
