"""Tests for communication adapters (Teams, Email, Jira).

All external HTTP calls are mocked to keep tests fast and offline.
"""

import os
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from communication.base_adapter import (
    CommunicationChannel,
    CommunicationResult,
    Message,
    MessagePriority,
    RetryableAdapter,
)
from communication.teams_adapter import TeamsAdapter
from communication.email_adapter import EmailAdapter
from communication.jira_adapter import JiraAdapter
from communication.pagerduty_adapter import PagerDutyAdapter


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_message(**overrides):
    defaults = dict(
        ticket_id="INC-001",
        subject="Ransomware Alert",
        body="Critical ransomware detected.",
        priority=MessagePriority.HIGH,
        metadata={"recommendation_id": "REC-001", "action": "isolate_host", "confidence": 85, "risk_score": 90},
    )
    defaults.update(overrides)
    return Message(**defaults)


# ===========================================================================
# Teams Adapter
# ===========================================================================

class TestTeamsAdapter:
    def test_init_disabled_without_webhook(self):
        adapter = TeamsAdapter(webhook_url="")
        assert adapter.enabled is False

    def test_init_enabled_with_webhook(self):
        adapter = TeamsAdapter(webhook_url="https://hooks.example.com/webhook")
        assert adapter.enabled is True

    def test_build_adaptive_card_structure(self):
        adapter = TeamsAdapter(webhook_url="https://hooks.example.com/webhook")
        msg = _make_message()
        card = adapter._build_adaptive_card(msg)
        assert card["type"] == "AdaptiveCard"
        assert card["version"] == "1.4"
        assert isinstance(card["body"], list)
        assert len(card["body"]) > 0

    def test_build_adaptive_card_with_actions(self):
        adapter = TeamsAdapter(webhook_url="https://hooks.example.com/webhook")
        msg = _make_message(
            actions=[
                {"type": "accept", "label": "Accept", "url": "https://evaa/accept"},
                {"type": "reject", "label": "Reject", "url": "https://evaa/reject"},
                {"type": "view", "label": "View", "url": "https://evaa/view"},
            ]
        )
        card = adapter._build_adaptive_card(msg)
        assert "actions" in card
        assert len(card["actions"]) == 3

    @pytest.mark.asyncio
    async def test_send_disabled_returns_failure(self):
        adapter = TeamsAdapter(webhook_url="")
        result = await adapter.send(_make_message())
        assert result.success is False
        assert "not configured" in result.error

    @pytest.mark.asyncio
    async def test_send_success(self):
        adapter = TeamsAdapter(webhook_url="https://hooks.example.com/webhook")
        mock_response = MagicMock()
        mock_response.status_code = 200

        with patch("communication.teams_adapter.httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            client_instance.__aenter__ = AsyncMock(return_value=client_instance)
            client_instance.__aexit__ = AsyncMock(return_value=False)
            MockClient.return_value = client_instance

            result = await adapter.send(_make_message())

        assert result.success is True
        assert result.message_id == "teams_INC-001"

    @pytest.mark.asyncio
    async def test_send_webhook_error(self):
        adapter = TeamsAdapter(webhook_url="https://hooks.example.com/webhook")
        mock_response = MagicMock()
        mock_response.status_code = 429
        mock_response.text = "Rate limited"

        with patch("communication.teams_adapter.httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            client_instance.__aenter__ = AsyncMock(return_value=client_instance)
            client_instance.__aexit__ = AsyncMock(return_value=False)
            MockClient.return_value = client_instance

            result = await adapter.send(_make_message())

        assert result.success is False
        assert "429" in result.error

    @pytest.mark.asyncio
    async def test_health_check(self):
        adapter = TeamsAdapter(webhook_url="https://hooks.example.com/webhook")
        assert await adapter.health_check() is True

        adapter_disabled = TeamsAdapter(webhook_url="")
        assert await adapter_disabled.health_check() is False


# ===========================================================================
# Email Adapter
# ===========================================================================

class TestEmailAdapter:
    def test_init_disabled_without_creds(self):
        adapter = EmailAdapter()
        assert adapter.enabled is False

    def test_init_enabled_with_sendgrid(self):
        adapter = EmailAdapter(sendgrid_api_key="sg-key-123")
        assert adapter.enabled is True
        assert adapter._use_sendgrid is True

    def test_init_enabled_with_smtp(self):
        adapter = EmailAdapter(smtp_host="smtp.example.com", smtp_user="user", smtp_password="pass")
        assert adapter.enabled is True
        assert adapter._use_smtp is True
        assert adapter._use_sendgrid is False

    def test_format_html_email(self):
        adapter = EmailAdapter(sendgrid_api_key="sg-key-123")
        msg = _make_message()
        html = adapter._format_html_email(msg)
        assert "INC-001" in html
        assert "Ransomware Alert" in html
        assert "REC-001" in html

    @pytest.mark.asyncio
    async def test_send_disabled_returns_failure(self):
        adapter = EmailAdapter()
        result = await adapter.send(_make_message())
        assert result.success is False
        assert "not configured" in result.error

    @pytest.mark.asyncio
    async def test_send_no_recipients(self):
        adapter = EmailAdapter(sendgrid_api_key="sg-key-123", default_recipients=[])
        msg = _make_message()  # no recipient set
        result = await adapter.send(msg)
        assert result.success is False
        assert "No recipients" in result.error

    @pytest.mark.asyncio
    async def test_sendgrid_success(self):
        adapter = EmailAdapter(sendgrid_api_key="sg-key-123", default_recipients=["admin@example.com"])
        mock_response = MagicMock()
        mock_response.status_code = 202
        mock_response.headers = {"X-Message-Id": "msg-abc"}

        with patch("communication.email_adapter.httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            client_instance.__aenter__ = AsyncMock(return_value=client_instance)
            client_instance.__aexit__ = AsyncMock(return_value=False)
            MockClient.return_value = client_instance

            result = await adapter.send(_make_message())

        assert result.success is True
        assert result.metadata["backend"] == "sendgrid"

    @pytest.mark.asyncio
    async def test_sendgrid_api_error(self):
        adapter = EmailAdapter(sendgrid_api_key="sg-key-123", default_recipients=["admin@example.com"])
        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.text = "Bad request"

        with patch("communication.email_adapter.httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            client_instance.__aenter__ = AsyncMock(return_value=client_instance)
            client_instance.__aexit__ = AsyncMock(return_value=False)
            MockClient.return_value = client_instance

            result = await adapter.send(_make_message())

        assert result.success is False
        assert "400" in result.error

    def test_parse_recipients(self):
        adapter = EmailAdapter(sendgrid_api_key="sg-key-123")
        assert adapter._parse_recipients("") == []
        assert adapter._parse_recipients("a@b.com, c@d.com") == ["a@b.com", "c@d.com"]


# ===========================================================================
# Jira Adapter
# ===========================================================================

class TestJiraAdapter:
    def test_init_disabled_without_config(self):
        with patch.dict(os.environ, {"JIRA_API_URL": "", "JIRA_API_TOKEN": ""}, clear=False):
            adapter = JiraAdapter()
            assert adapter.enabled is False

    def test_build_issue_payload_structure(self):
        with patch.dict(os.environ, {"JIRA_API_URL": "https://jira.example.com", "JIRA_API_TOKEN": "token"}, clear=False):
            adapter = JiraAdapter()
            msg = _make_message(
                metadata={
                    "recommendation_id": "REC-001",
                    "action": "isolate_host",
                    "confidence": 85,
                    "risk_score": 90,
                    "severity": "high",
                    "iocs": ["1.2.3.4", "evil.com"],
                },
            )
            payload = adapter._build_issue_payload(msg)

        fields = payload["fields"]
        assert fields["project"]["key"] == "SEC"
        assert fields["issuetype"]["name"] == "Task"
        assert fields["priority"]["name"] == "High"
        assert "Ransomware Alert" in fields["summary"]
        assert "INC-001" in fields.get(adapter.custom_fields["evaa_ticket_id"], "")

    def test_build_issue_payload_maps_critical_priority(self):
        with patch.dict(os.environ, {"JIRA_API_URL": "https://jira.example.com", "JIRA_API_TOKEN": "token"}, clear=False):
            adapter = JiraAdapter()
            msg = _make_message(priority=MessagePriority.CRITICAL)
            payload = adapter._build_issue_payload(msg)
            assert payload["fields"]["priority"]["name"] == "Highest"

    @pytest.mark.asyncio
    async def test_send_creates_ticket(self):
        with patch.dict(os.environ, {"JIRA_API_URL": "https://jira.example.com", "JIRA_API_TOKEN": "token", "JIRA_USER_EMAIL": "user@x.com"}, clear=False):
            adapter = JiraAdapter()

        mock_response = MagicMock()
        mock_response.status_code = 201
        mock_response.json.return_value = {"key": "SEC-42", "id": "10042"}

        import requests as requests_mod
        with patch.object(requests_mod, "post", return_value=mock_response):
            result = await adapter.send(_make_message())

        assert result.success is True
        assert result.message_id == "SEC-42"
        assert "ticket_url" in result.metadata

    @pytest.mark.asyncio
    async def test_send_api_error(self):
        with patch.dict(os.environ, {"JIRA_API_URL": "https://jira.example.com", "JIRA_API_TOKEN": "token", "JIRA_USER_EMAIL": "user@x.com"}, clear=False):
            adapter = JiraAdapter()

        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.text = "Validation error"

        import requests as requests_mod
        with patch.object(requests_mod, "post", return_value=mock_response):
            result = await adapter.send(_make_message())

        assert result.success is False
        assert "400" in result.error

    def test_add_comment_success(self):
        with patch.dict(os.environ, {"JIRA_API_URL": "https://jira.example.com", "JIRA_API_TOKEN": "token", "JIRA_USER_EMAIL": "user@x.com"}, clear=False):
            adapter = JiraAdapter()

        mock_response = MagicMock()
        mock_response.status_code = 201

        import requests as requests_mod
        with patch.object(requests_mod, "post", return_value=mock_response):
            result = adapter.add_comment("SEC-42", "EVAA update: host isolated")

        assert result is True

    def test_add_comment_failure(self):
        with patch.dict(os.environ, {"JIRA_API_URL": "https://jira.example.com", "JIRA_API_TOKEN": "token", "JIRA_USER_EMAIL": "user@x.com"}, clear=False):
            adapter = JiraAdapter()

        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_response.text = "Forbidden"

        import requests as requests_mod
        with patch.object(requests_mod, "post", return_value=mock_response):
            result = adapter.add_comment("SEC-42", "text")

        assert result is False


# ===========================================================================
# Retryable Adapter
# ===========================================================================

class TestRetryableAdapter:
    @pytest.mark.asyncio
    async def test_success_on_first_try(self):
        inner = AsyncMock(spec=TeamsAdapter)
        inner.channel = CommunicationChannel.TEAMS
        inner.send.return_value = CommunicationResult(
            success=True, channel=CommunicationChannel.TEAMS, message_id="t1"
        )
        adapter = RetryableAdapter(inner)
        result = await adapter.send(_make_message())
        assert result.success is True
        assert inner.send.call_count == 1

    @pytest.mark.asyncio
    async def test_retry_once_on_failure(self):
        inner = AsyncMock(spec=TeamsAdapter)
        inner.channel = CommunicationChannel.TEAMS
        inner.send.side_effect = [
            CommunicationResult(success=False, channel=CommunicationChannel.TEAMS, error="timeout"),
            CommunicationResult(success=True, channel=CommunicationChannel.TEAMS, message_id="t2"),
        ]
        adapter = RetryableAdapter(inner)
        result = await adapter.send(_make_message())
        assert result.success is True
        assert inner.send.call_count == 2

    @pytest.mark.asyncio
    async def test_fallback_after_retry_exhausted(self):
        inner = AsyncMock(spec=TeamsAdapter)
        inner.channel = CommunicationChannel.TEAMS
        inner.send.return_value = CommunicationResult(
            success=False, channel=CommunicationChannel.TEAMS, error="down"
        )

        fallback = AsyncMock(spec=EmailAdapter)
        fallback.channel = CommunicationChannel.EMAIL
        fallback.send.return_value = CommunicationResult(
            success=True, channel=CommunicationChannel.EMAIL, message_id="e1"
        )

        adapter = RetryableAdapter(inner, fallback=fallback)
        result = await adapter.send(_make_message())
        assert result.success is True
        assert result.channel == CommunicationChannel.EMAIL
        assert inner.send.call_count == 2
        assert fallback.send.call_count == 1

    @pytest.mark.asyncio
    async def test_no_fallback_returns_failure(self):
        inner = AsyncMock(spec=TeamsAdapter)
        inner.channel = CommunicationChannel.TEAMS
        inner.send.return_value = CommunicationResult(
            success=False, channel=CommunicationChannel.TEAMS, error="down"
        )
        adapter = RetryableAdapter(inner, fallback=None)
        result = await adapter.send(_make_message())
        assert result.success is False
        assert inner.send.call_count == 2

    @pytest.mark.asyncio
    async def test_health_check_delegates(self):
        inner = AsyncMock(spec=TeamsAdapter)
        inner.channel = CommunicationChannel.TEAMS
        inner.health_check.return_value = True
        adapter = RetryableAdapter(inner)
        assert await adapter.health_check() is True

    @pytest.mark.asyncio
    async def test_audit_logger_called(self):
        inner = AsyncMock(spec=TeamsAdapter)
        inner.channel = CommunicationChannel.TEAMS
        inner.send.return_value = CommunicationResult(
            success=True, channel=CommunicationChannel.TEAMS, message_id="t1"
        )
        mock_audit = AsyncMock()
        adapter = RetryableAdapter(inner, audit_logger=mock_audit)
        await adapter.send(_make_message())
        mock_audit.record.assert_called_once()
        call_kwargs = mock_audit.record.call_args.kwargs
        assert call_kwargs["event_type"] == "notification.sent"
        assert call_kwargs["status"] == "success"


# ===========================================================================
# PagerDuty Adapter
# ===========================================================================

class TestPagerDutyAdapter:
    def test_init_disabled_without_key(self):
        adapter = PagerDutyAdapter(routing_key="")
        assert adapter.enabled is False

    def test_init_enabled_with_key(self):
        adapter = PagerDutyAdapter(routing_key="R0123456789")
        assert adapter.enabled is True

    @pytest.mark.asyncio
    async def test_send_disabled_returns_failure(self):
        adapter = PagerDutyAdapter(routing_key="")
        result = await adapter.send(_make_message())
        assert result.success is False
        assert "not configured" in result.error

    @pytest.mark.asyncio
    async def test_send_success(self):
        adapter = PagerDutyAdapter(routing_key="R0123456789")
        mock_response = MagicMock()
        mock_response.status_code = 202
        mock_response.json.return_value = {"dedup_key": "dk-123"}

        with patch("communication.pagerduty_adapter.httpx.AsyncClient") as MockClient:
            client_instance = AsyncMock()
            client_instance.post.return_value = mock_response
            client_instance.__aenter__ = AsyncMock(return_value=client_instance)
            client_instance.__aexit__ = AsyncMock(return_value=False)
            MockClient.return_value = client_instance

            result = await adapter.send(_make_message())

        assert result.success is True
        assert result.message_id == "dk-123"

    @pytest.mark.asyncio
    async def test_health_check(self):
        adapter = PagerDutyAdapter(routing_key="R0123456789")
        assert await adapter.health_check() is True

        adapter_disabled = PagerDutyAdapter(routing_key="")
        assert await adapter_disabled.health_check() is False
