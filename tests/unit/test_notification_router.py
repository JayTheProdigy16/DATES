"""Tests for YAML-driven notification router."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


SAMPLE_CONFIG = """
routing_rules:
  - event: "analysis.completed"
    conditions:
      severity: ["CRITICAL"]
    channels: ["teams", "email"]

  - event: "analysis.completed"
    conditions:
      severity: ["HIGH"]
    channels: ["teams"]

  - event: "analysis.completed"
    conditions:
      severity: ["MEDIUM", "LOW"]
    channels: ["email"]

  - event: "escalation.timeout"
    channels: ["teams", "email"]

  - event: "batch.completed"
    channels: ["email"]

  - event: "digest.weekly"
    channels: ["email"]

defaults:
  channels: ["email"]

escalation:
  enabled: true
  timeout_minutes: 15
  tiers:
    - channels: ["teams"]
      mention: true
    - channels: ["teams", "email"]
      recipients: ["cs-manager@company.com"]
"""


@pytest.fixture
def config_path(tmp_path):
    p = tmp_path / "notifications.yaml"
    p.write_text(SAMPLE_CONFIG)
    return str(p)


class TestNotificationRouter:
    def test_load_config(self, config_path):
        from communication.notification_router import NotificationRouter
        router = NotificationRouter(config_path)
        assert len(router._rules) == 6

    def test_route_critical_analysis(self, config_path):
        from communication.notification_router import NotificationRouter
        router = NotificationRouter(config_path)
        channels = router.route("analysis.completed", {"severity": "CRITICAL"})
        assert channels == ["teams", "email"]

    def test_route_high_analysis(self, config_path):
        from communication.notification_router import NotificationRouter
        router = NotificationRouter(config_path)
        channels = router.route("analysis.completed", {"severity": "HIGH"})
        assert channels == ["teams"]

    def test_route_medium_analysis(self, config_path):
        from communication.notification_router import NotificationRouter
        router = NotificationRouter(config_path)
        channels = router.route("analysis.completed", {"severity": "MEDIUM"})
        assert channels == ["email"]

    def test_route_unknown_event_uses_default(self, config_path):
        from communication.notification_router import NotificationRouter
        router = NotificationRouter(config_path)
        channels = router.route("some.unknown.event", {})
        assert channels == ["email"]

    def test_route_batch_completed(self, config_path):
        from communication.notification_router import NotificationRouter
        router = NotificationRouter(config_path)
        channels = router.route("batch.completed", {})
        assert channels == ["email"]

    def test_escalation_config(self, config_path):
        from communication.notification_router import NotificationRouter
        router = NotificationRouter(config_path)
        esc = router.escalation_config
        assert esc["enabled"] is True
        assert esc["timeout_minutes"] == 15
        assert len(esc["tiers"]) == 2

    def test_missing_config_uses_defaults(self, tmp_path):
        from communication.notification_router import NotificationRouter
        missing = str(tmp_path / "nonexistent.yaml")
        router = NotificationRouter(missing)
        channels = router.route("any.event", {})
        assert channels == ["email"]

    def test_conditions_match_multiple_fields(self, tmp_path):
        config = tmp_path / "multi.yaml"
        config.write_text("""
routing_rules:
  - event: "analysis.completed"
    conditions:
      severity: ["CRITICAL"]
      verdict: ["real_threat"]
    channels: ["teams", "email"]
defaults:
  channels: ["email"]
escalation:
  enabled: false
""")
        from communication.notification_router import NotificationRouter
        router = NotificationRouter(str(config))
        channels = router.route("analysis.completed", {"severity": "CRITICAL", "verdict": "real_threat"})
        assert channels == ["teams", "email"]
        channels = router.route("analysis.completed", {"severity": "CRITICAL", "verdict": "false_positive"})
        assert channels == ["email"]
