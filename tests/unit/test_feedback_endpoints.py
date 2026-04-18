"""
Tests for the /accept and /reject convenience feedback endpoints.

Validates:
- /accept endpoint returns HTML confirmation with 'Accepted'
- /reject endpoint returns HTML confirmation with 'Rejected'
- Both endpoints delegate to feedback_callback internally
- Both endpoints validate required query parameters
"""

import os
import sys
from dataclasses import dataclass

import pytest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))

from fastapi.testclient import TestClient
from fastapi import FastAPI

from api.feedback_routes import create_feedback_router


@dataclass
class _FakeFeedback:
    """Minimal stand-in for Feedback returned by record_feedback."""
    feedback_id: str = "fb-001"


def _make_app():
    """Create a minimal FastAPI app with the feedback router."""
    mock_collector = MagicMock()
    mock_collector.record_feedback.return_value = _FakeFeedback(feedback_id="fb-test-001")

    app = FastAPI()
    router = create_feedback_router(mock_collector, db_tool=None)
    app.include_router(router)
    return app, mock_collector


class TestAcceptEndpoint:
    """Tests for the GET /api/feedback/accept convenience endpoint."""

    def test_accept_returns_html_confirmation(self):
        """GET /accept should return HTML containing 'Accepted'."""
        app, _ = _make_app()
        client = TestClient(app)

        response = client.get(
            "/api/feedback/accept",
            params={
                "ticket_id": "CS-100",
                "recommendation_id": "rec-001",
            },
        )

        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "Accepted" in response.text
        assert "CS-100" in response.text

    def test_accept_calls_record_feedback_with_accepted(self):
        """GET /accept should record feedback with type 'accepted'."""
        app, mock_collector = _make_app()
        client = TestClient(app)

        client.get(
            "/api/feedback/accept",
            params={
                "ticket_id": "CS-200",
                "recommendation_id": "rec-002",
            },
        )

        mock_collector.record_feedback.assert_called_once()
        call_kwargs = mock_collector.record_feedback.call_args
        assert call_kwargs.kwargs["feedback_type"] == "accepted"
        assert call_kwargs.kwargs["ticket_id"] == "CS-200"
        assert call_kwargs.kwargs["recommendation_id"] == "rec-002"

    def test_accept_passes_optional_responder(self):
        """GET /accept should forward the responder query param."""
        app, mock_collector = _make_app()
        client = TestClient(app)

        client.get(
            "/api/feedback/accept",
            params={
                "ticket_id": "CS-300",
                "recommendation_id": "rec-003",
                "responder": "analyst@example.com",
            },
        )

        call_kwargs = mock_collector.record_feedback.call_args
        assert call_kwargs.kwargs["responder"] == "analyst@example.com"

    def test_accept_requires_ticket_id(self):
        """GET /accept without ticket_id should return 422."""
        app, _ = _make_app()
        client = TestClient(app)

        response = client.get(
            "/api/feedback/accept",
            params={"recommendation_id": "rec-001"},
        )

        assert response.status_code == 422

    def test_accept_requires_recommendation_id(self):
        """GET /accept without recommendation_id should return 422."""
        app, _ = _make_app()
        client = TestClient(app)

        response = client.get(
            "/api/feedback/accept",
            params={"ticket_id": "CS-100"},
        )

        assert response.status_code == 422


class TestRejectEndpoint:
    """Tests for the GET /api/feedback/reject convenience endpoint."""

    def test_reject_returns_html_confirmation(self):
        """GET /reject should return HTML containing 'Rejected'."""
        app, _ = _make_app()
        client = TestClient(app)

        response = client.get(
            "/api/feedback/reject",
            params={
                "ticket_id": "CS-400",
                "recommendation_id": "rec-004",
            },
        )

        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "Rejected" in response.text
        assert "CS-400" in response.text

    def test_reject_calls_record_feedback_with_rejected(self):
        """GET /reject should record feedback with type 'rejected'."""
        app, mock_collector = _make_app()
        client = TestClient(app)

        client.get(
            "/api/feedback/reject",
            params={
                "ticket_id": "CS-500",
                "recommendation_id": "rec-005",
            },
        )

        mock_collector.record_feedback.assert_called_once()
        call_kwargs = mock_collector.record_feedback.call_args
        assert call_kwargs.kwargs["feedback_type"] == "rejected"
        assert call_kwargs.kwargs["ticket_id"] == "CS-500"
        assert call_kwargs.kwargs["recommendation_id"] == "rec-005"

    def test_reject_passes_optional_responder(self):
        """GET /reject should forward the responder query param."""
        app, mock_collector = _make_app()
        client = TestClient(app)

        client.get(
            "/api/feedback/reject",
            params={
                "ticket_id": "CS-600",
                "recommendation_id": "rec-006",
                "responder": "manager@example.com",
            },
        )

        call_kwargs = mock_collector.record_feedback.call_args
        assert call_kwargs.kwargs["responder"] == "manager@example.com"

    def test_reject_requires_ticket_id(self):
        """GET /reject without ticket_id should return 422."""
        app, _ = _make_app()
        client = TestClient(app)

        response = client.get(
            "/api/feedback/reject",
            params={"recommendation_id": "rec-004"},
        )

        assert response.status_code == 422

    def test_reject_requires_recommendation_id(self):
        """GET /reject without recommendation_id should return 422."""
        app, _ = _make_app()
        client = TestClient(app)

        response = client.get(
            "/api/feedback/reject",
            params={"ticket_id": "CS-400"},
        )

        assert response.status_code == 422
