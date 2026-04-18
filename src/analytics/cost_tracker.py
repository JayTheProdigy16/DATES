"""
Cost tracking for EVAA.

Tracks LLM token usage, API costs, and calculates ROI.
"""

import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Pricing constants (as of 2026-02-10)
PRICING = {
    "gpt-4o": {"input": 0.005, "output": 0.015},  # per 1K tokens
    "gpt-4o-mini": {"input": 0.00015, "output": 0.0006},
    "gpt-4-turbo": {"input": 0.01, "output": 0.03},
    "gpt-3.5-turbo": {"input": 0.0005, "output": 0.0015},
}

API_PRICING = {
    "tavily": 5.0,  # $5 per 1000 searches
    "virustotal": 0.0,  # Free tier (4 requests/min)
    "endpoint_central": 0.0,  # Internal tool
}

# Labor cost assumptions
ANALYST_HOURLY_RATE = 36.0  # Tier 1 analyst hourly rate
MANUAL_TRIAGE_MINUTES = 22.5  # Avg time per ticket without AI (15-30 min range)


class CostTracker:
    """
    Tracks costs associated with AI-powered ticket analysis.

    Tracks:
    - LLM token usage and costs
    - Third-party API costs (Tavily, VirusTotal)
    - Estimated time savings and ROI
    """

    def __init__(self, metrics_collector=None, db_manager=None):
        """
        Initialize the cost tracker.

        Args:
            metrics_collector: MetricsCollector instance for usage data.
            db_manager: Database manager for historical cost data.
        """
        self.metrics = metrics_collector
        self.db_manager = db_manager
        logger.info("CostTracker initialized")

    def calculate_token_cost(
        self, model: str, input_tokens: int, output_tokens: int
    ) -> float:
        """
        Calculate cost for LLM token usage.

        Args:
            model: Model name (e.g., "gpt-4o-mini").
            input_tokens: Number of input tokens.
            output_tokens: Number of output tokens.

        Returns:
            Cost in USD.
        """
        # Normalize model name
        model_key = model.lower()
        for key in PRICING:
            if key in model_key:
                model_key = key
                break

        if model_key not in PRICING:
            logger.warning(f"Unknown model {model}, using gpt-4o-mini pricing")
            model_key = "gpt-4o-mini"

        pricing = PRICING[model_key]
        input_cost = (input_tokens / 1000.0) * pricing["input"]
        output_cost = (output_tokens / 1000.0) * pricing["output"]

        return input_cost + output_cost

    def calculate_api_cost(self, api_name: str, call_count: int) -> float:
        """
        Calculate cost for third-party API usage.

        Args:
            api_name: API name (tavily, virustotal).
            call_count: Number of API calls.

        Returns:
            Cost in USD.
        """
        if api_name not in API_PRICING:
            return 0.0

        price_per_1k = API_PRICING[api_name]
        return (call_count / 1000.0) * price_per_1k

    def estimate_time_saved(self, tickets_processed: int) -> float:
        """
        Estimate analyst time saved by automation.

        Args:
            tickets_processed: Number of tickets processed by AI.

        Returns:
            Hours saved.
        """
        manual_minutes = tickets_processed * MANUAL_TRIAGE_MINUTES
        # AI processes in ~2-3 minutes per ticket (avg)
        ai_minutes = tickets_processed * 2.5

        minutes_saved = manual_minutes - ai_minutes
        return minutes_saved / 60.0

    def calculate_labor_savings(self, hours_saved: float) -> float:
        """
        Calculate labor cost savings.

        Args:
            hours_saved: Hours of analyst time saved.

        Returns:
            Cost savings in USD.
        """
        return hours_saved * ANALYST_HOURLY_RATE

    def get_cost_summary(
        self, days: int = 30, model: str = "gpt-4o-mini"
    ) -> Dict[str, Any]:
        """
        Get comprehensive cost summary.

        Args:
            days: Number of days to analyze.
            model: Default model name for estimation.

        Returns:
            Dict with cost breakdown and ROI.
        """
        if not self.metrics:
            return self._empty_summary()

        try:
            # Get efficiency metrics
            eff_summary = self.metrics.get_efficiency_summary()
            tickets_processed = (
                eff_summary.get("auto_recommend_count", 0)
                + eff_summary.get("escalation_count", 0)
            )

            # Estimate token usage (if not tracked)
            # Average: ~1500 input tokens, ~500 output tokens per ticket
            avg_input_tokens = 1500
            avg_output_tokens = 500
            total_input = tickets_processed * avg_input_tokens
            total_output = tickets_processed * avg_output_tokens

            # Calculate LLM costs
            llm_cost = self.calculate_token_cost(model, total_input, total_output)

            # Estimate API costs
            # Avg 2 Tavily searches per ticket
            tavily_cost = self.calculate_api_cost("tavily", tickets_processed * 2)
            # Avg 1 VirusTotal lookup per 5 tickets
            vt_cost = self.calculate_api_cost("virustotal", tickets_processed // 5)

            total_api_cost = tavily_cost + vt_cost
            total_cost = llm_cost + total_api_cost

            # Calculate savings
            hours_saved = self.estimate_time_saved(tickets_processed)
            labor_savings = self.calculate_labor_savings(hours_saved)

            # Calculate ROI
            roi = ((labor_savings - total_cost) / total_cost * 100) if total_cost > 0 else 0.0
            net_savings = labor_savings - total_cost
            cost_per_ticket = total_cost / tickets_processed if tickets_processed > 0 else 0.0

            return {
                "period_days": days,
                "tickets_processed": tickets_processed,
                "costs": {
                    "llm": round(llm_cost, 2),
                    "tavily": round(tavily_cost, 2),
                    "virustotal": round(vt_cost, 2),
                    "total_api": round(total_api_cost, 2),
                    "total": round(total_cost, 2),
                },
                "token_usage": {
                    "model": model,
                    "input_tokens": total_input,
                    "output_tokens": total_output,
                    "total_tokens": total_input + total_output,
                },
                "savings": {
                    "hours_saved": round(hours_saved, 1),
                    "labor_savings": round(labor_savings, 2),
                    "net_savings": round(net_savings, 2),
                },
                "roi": {
                    "percentage": round(roi, 1),
                    "cost_per_ticket": round(cost_per_ticket, 4),
                    "savings_per_ticket": round(
                        labor_savings / tickets_processed, 2
                    ) if tickets_processed > 0 else 0.0,
                },
                "assumptions": {
                    "analyst_hourly_rate": ANALYST_HOURLY_RATE,
                    "manual_triage_minutes": MANUAL_TRIAGE_MINUTES,
                    "ai_triage_minutes": 2.5,
                    "avg_input_tokens": avg_input_tokens,
                    "avg_output_tokens": avg_output_tokens,
                },
            }

        except Exception as e:
            logger.error(f"Error calculating cost summary: {e}", exc_info=True)
            return self._empty_summary()

    def get_cost_trend(self, days: int = 30) -> Dict[str, List[float]]:
        """
        Get daily cost trend data.

        Args:
            days: Number of days to analyze.

        Returns:
            Dict with daily cost arrays.
        """
        if not self.metrics:
            return {"dates": [], "costs": [], "savings": []}

        try:
            from analytics.metrics_collector import MetricType

            # Get daily ticket counts
            daily_tickets = self.metrics.get_daily_totals(
                MetricType.TICKET_PROCESSED, days=days
            )

            dates = []
            costs = []
            savings = []

            for date in sorted(daily_tickets.keys()):
                ticket_count = daily_tickets[date]

                # Calculate daily cost
                input_tokens = ticket_count * 1500
                output_tokens = ticket_count * 500
                daily_llm = self.calculate_token_cost("gpt-4o-mini", input_tokens, output_tokens)
                daily_api = self.calculate_api_cost("tavily", ticket_count * 2)
                daily_cost = daily_llm + daily_api

                # Calculate daily savings
                daily_hours = self.estimate_time_saved(ticket_count)
                daily_savings = self.calculate_labor_savings(daily_hours) - daily_cost

                dates.append(date)
                costs.append(round(daily_cost, 2))
                savings.append(round(daily_savings, 2))

            return {
                "dates": dates,
                "costs": costs,
                "savings": savings,
                "net_savings": [s for s in savings],  # Net = savings (already includes cost)
            }

        except Exception as e:
            logger.error(f"Error calculating cost trend: {e}", exc_info=True)
            return {"dates": [], "costs": [], "savings": []}

    def _empty_summary(self) -> Dict[str, Any]:
        """Return empty cost summary structure."""
        return {
            "period_days": 0,
            "tickets_processed": 0,
            "costs": {
                "llm": 0.0,
                "tavily": 0.0,
                "virustotal": 0.0,
                "total_api": 0.0,
                "total": 0.0,
            },
            "token_usage": {
                "model": "unknown",
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
            },
            "savings": {
                "hours_saved": 0.0,
                "labor_savings": 0.0,
                "net_savings": 0.0,
            },
            "roi": {
                "percentage": 0.0,
                "cost_per_ticket": 0.0,
                "savings_per_ticket": 0.0,
            },
            "assumptions": {
                "analyst_hourly_rate": ANALYST_HOURLY_RATE,
                "manual_triage_minutes": MANUAL_TRIAGE_MINUTES,
                "ai_triage_minutes": 2.5,
                "avg_input_tokens": 1500,
                "avg_output_tokens": 500,
            },
        }
