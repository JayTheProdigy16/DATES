"""Tests for the executive narrative API endpoint."""

import json
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.dashboard_redesign_routes import create_dashboard_redesign_router


def _make_client(tickets=None):
    """Build a TestClient with a mocked db_manager."""
    db = MagicMock()
    db.get_tickets.return_value = tickets or []
    db.get_dashboard_stats.return_value = {
        "total_tickets": 0,
        "active_threats": 0,
        "pending_analysis": 0,
        "analyzed_count": 0,
    }
    db.get_sla_risk_count.return_value = 0
    db.get_ticket_trend.return_value = []
    db.get_statistics.return_value = {"severity_counts": {}, "status_counts": {}}

    app = FastAPI()
    router = create_dashboard_redesign_router(db)
    app.include_router(router)
    return TestClient(app)


def _make_ticket(case_number="CA-001", severity="high", status="analyzed",
                 days_ago=1, has_analysis=True, verdict="true_positive",
                 confidence=0.78):
    """Build a realistic ticket dict."""
    created = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()
    analysis = {}
    if has_analysis:
        analysis = {
            "confidence_score": confidence,
            "verdict": {"verdict": verdict},
            "risk_level": "HIGH",
        }
    return {
        "case_number": case_number,
        "title": f"Test ticket {case_number}",
        "severity": severity,
        "status": status,
        "created": created,
        "created_at": created,
        "updated_at": created,
        "priority_score": 75,
        "analysis_results": json.dumps(analysis) if analysis else None,
    }


# --------------------------------------------------------------------------
# Test: endpoint exists and returns 200
# --------------------------------------------------------------------------
class TestExecutiveNarrativeEndpoint:
    """Tests for GET /api/dashboard/executive-narrative."""

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_returns_200(self, mock_narrative):
        mock_narrative.return_value = "Test narrative."
        client = _make_client()
        resp = client.get("/api/dashboard/executive-narrative")
        assert resp.status_code == 200

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_response_shape(self, mock_narrative):
        mock_narrative.return_value = "Period summary."
        client = _make_client()
        resp = client.get("/api/dashboard/executive-narrative")
        data = resp.json()
        assert "narrative" in data
        assert "generated_at" in data
        assert "metrics" in data
        assert "period_days" in data
        assert "cached" in data

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_metrics_keys(self, mock_narrative):
        """Response metrics contain the expected keys."""
        mock_narrative.return_value = "All good."
        tickets = [
            _make_ticket("CA-001", severity="critical", verdict="true_positive"),
            _make_ticket("CA-002", severity="high", verdict="false_positive"),
            _make_ticket("CA-003", severity="medium", verdict="true_positive"),
        ]
        client = _make_client(tickets)
        resp = client.get("/api/dashboard/executive-narrative")
        metrics = resp.json()["metrics"]
        expected_keys = {
            "tickets_processed",
            "fps_caught",
            "hours_saved",
            "roi_pct",
            "accuracy_pct",
        }
        assert expected_keys.issubset(set(metrics.keys())), (
            f"Missing keys: {expected_keys - set(metrics.keys())}"
        )

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_days_query_param(self, mock_narrative):
        """The days param changes period_days in the response."""
        mock_narrative.return_value = "30-day summary."
        client = _make_client()
        resp = client.get("/api/dashboard/executive-narrative?days=30")
        data = resp.json()
        assert data["period_days"] == 30

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_fallback_on_llm_failure(self, mock_narrative):
        """When _generate_narrative raises, the endpoint still returns a narrative."""
        mock_narrative.side_effect = Exception("LLM unavailable")
        tickets = [
            _make_ticket("CA-010", severity="high", days_ago=2),
        ]
        client = _make_client(tickets)
        resp = client.get("/api/dashboard/executive-narrative")
        assert resp.status_code == 200
        data = resp.json()
        assert len(data["narrative"]) > 0
        # Fallback should contain some basic stats
        assert "ticket" in data["narrative"].lower() or "processed" in data["narrative"].lower()

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_narrative_called_with_metrics_and_days(self, mock_narrative):
        """Ensure _generate_narrative is called with the metrics dict and days int."""
        mock_narrative.return_value = "Executive brief."
        client = _make_client()
        client.get("/api/dashboard/executive-narrative?days=14")
        mock_narrative.assert_called_once()
        args = mock_narrative.call_args
        assert args[0][1] == 14  # second positional arg = days
        assert isinstance(args[0][0], dict)  # first positional arg = metrics dict

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_metrics_calculation_with_tickets(self, mock_narrative):
        """Verify derived metrics (hours_saved, labor_savings, roi) are calculated."""
        mock_narrative.return_value = "Summary."
        tickets = [
            _make_ticket(f"CA-{i:03d}", severity="high", days_ago=i % 5,
                         verdict="true_positive" if i % 3 != 0 else "false_positive")
            for i in range(10)
        ]
        client = _make_client(tickets)
        resp = client.get("/api/dashboard/executive-narrative?days=7")
        metrics = resp.json()["metrics"]
        assert metrics["tickets_processed"] >= 0
        assert metrics["hours_saved"] >= 0
        assert isinstance(metrics["roi_pct"], (int, float))
        assert isinstance(metrics["accuracy_pct"], (int, float))

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_zero_tickets_produces_valid_response(self, mock_narrative):
        """Endpoint works when no tickets exist in the time window."""
        mock_narrative.return_value = "No activity."
        client = _make_client(tickets=[])
        resp = client.get("/api/dashboard/executive-narrative")
        data = resp.json()
        assert data["metrics"]["tickets_processed"] == 0
        assert data["metrics"]["hours_saved"] == 0

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_days_param_default_is_7(self, mock_narrative):
        """Without query param, default is 7 days."""
        mock_narrative.return_value = "Default period."
        client = _make_client()
        resp = client.get("/api/dashboard/executive-narrative")
        assert resp.json()["period_days"] == 7

    @patch("src.api.dashboard_redesign_routes._generate_narrative", new_callable=AsyncMock)
    def test_days_param_out_of_range(self, mock_narrative):
        """days < 1 or > 90 should be rejected with 422."""
        mock_narrative.return_value = "n/a"
        client = _make_client()
        resp = client.get("/api/dashboard/executive-narrative?days=0")
        assert resp.status_code == 422
        resp = client.get("/api/dashboard/executive-narrative?days=91")
        assert resp.status_code == 422
