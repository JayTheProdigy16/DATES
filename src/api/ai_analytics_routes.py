"""
AI Analytics API routes for EVAA.

Provides endpoints for AI-specific analytics and insights from intelligent_analysis data.
"""

import json
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Query, HTTPException
from fastapi.responses import JSONResponse

from api.security_middleware import sanitize_error_message

logger = logging.getLogger(__name__)


def _convert_decimals(obj: Any) -> Any:
    """
    Recursively convert Decimal types to float for JSON serialization.
    """
    if isinstance(obj, Decimal):
        return float(obj)
    elif isinstance(obj, dict):
        return {k: _convert_decimals(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [_convert_decimals(item) for item in obj]
    elif isinstance(obj, tuple):
        return tuple(_convert_decimals(item) for item in obj)
    return obj


def _parse_analysis(ticket: Dict[str, Any]) -> Dict[str, Any]:
    """Parse analysis_results from a ticket dict, handling string or dict."""
    analysis = ticket.get("analysis_results")
    if isinstance(analysis, str):
        try:
            return json.loads(analysis)
        except (json.JSONDecodeError, TypeError):
            return {}
    return analysis if isinstance(analysis, dict) else {}


def _extract_confidence(analysis: Dict[str, Any]) -> Optional[float]:
    """
    Extract confidence score from analysis, handling both storage formats:
    - Legacy: top-level 'confidence_score' (0-1 float)
    - IA nested: 'confidence_assessment.overall_confidence' (0-100 int)
    Returns value in 0-100 scale, or None.
    """
    # Try legacy flat format first (most common)
    score = analysis.get("confidence_score")
    if score is not None:
        try:
            score = float(score)
            # Normalize: if <= 1.0, it's 0-1 scale → convert to 0-100
            if score <= 1.0:
                return score * 100
            return score
        except (ValueError, TypeError):
            pass

    # Try nested IA format
    ca = analysis.get("confidence_assessment")
    if isinstance(ca, dict):
        oc = ca.get("overall_confidence")
        if oc is not None:
            try:
                return float(oc)
            except (ValueError, TypeError):
                pass

    return None


def _extract_verdict(analysis: Dict[str, Any]) -> str:
    """
    Extract verdict string from analysis, handling all storage formats:
    - Dict: 'verdict' is {'verdict': 'benign_activity', 'confidence': {...}}
    - String: 'verdict' is 'false_positive' / 'true_positive' etc.
    - Nested: 'threat_legitimacy' as string or dict
    Returns lowercased verdict string or empty string.
    """
    # Try top-level verdict first (most common)
    verdict = analysis.get("verdict")
    if isinstance(verdict, dict):
        v = verdict.get("verdict", "")
        if isinstance(v, str) and v:
            return v.lower()
    elif isinstance(verdict, str) and verdict:
        return verdict.lower()

    # Try threat_legitimacy
    tl = analysis.get("threat_legitimacy")
    if isinstance(tl, str) and tl:
        return tl.lower()
    if isinstance(tl, dict):
        v = tl.get("verdict", "")
        if isinstance(v, str):
            return v.lower()

    # Try fp_assessment
    fp = analysis.get("fp_assessment")
    if isinstance(fp, dict):
        v = fp.get("verdict", "") or fp.get("assessment", "")
        if isinstance(v, str) and v:
            return v.lower()

    return ""


def _extract_actions(analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Extract recommended actions from analysis, handling both formats:
    - Legacy: 'recommended_actions' (list of dicts with action/reasoning/urgency)
    - IA nested: 'immediate_actions'
    """
    actions = analysis.get("recommended_actions")
    if isinstance(actions, list) and actions:
        return actions

    actions = analysis.get("immediate_actions")
    if isinstance(actions, list) and actions:
        return actions

    return []


def _extract_severity(analysis: Dict[str, Any]) -> str:
    """
    Extract severity string from analysis, handling both formats:
    - Legacy: top-level 'severity' string
    - IA nested: 'severity_assessment.severity'
    """
    sev = analysis.get("severity")
    if isinstance(sev, str) and sev:
        return sev.upper()

    sa = analysis.get("severity_assessment")
    if isinstance(sa, dict):
        s = sa.get("severity", "")
        if isinstance(s, str):
            return s.upper()

    return "MEDIUM"


def _fetch_tickets_with_analysis(db_manager) -> List[Dict[str, Any]]:
    """
    Fetch all tickets with their analysis in a single query.

    Uses get_tickets() (SELECT *) which includes analysis_results,
    avoiding the N+1 pattern of get_tickets_summary() + per-ticket get_analysis_results().
    """
    all_tickets = db_manager.get_tickets(limit=1000)
    result = []
    for ticket in all_tickets:
        analysis = _parse_analysis(ticket)
        if analysis:
            result.append({"ticket": ticket, "analysis": analysis})
    return result


def create_ai_analytics_router(db_manager) -> APIRouter:
    """
    Create the AI analytics API router.

    Args:
        db_manager: DatabaseManager instance for querying tickets and analysis

    Returns:
        FastAPI APIRouter with AI analytics endpoints
    """
    router = APIRouter(prefix="/api/ai-analytics", tags=["ai-analytics"])

    @router.get("/confidence-distribution")
    async def get_confidence_distribution(
        days: int = Query(30, ge=1, le=365, description="Number of days to analyze")
    ):
        """
        Get distribution of AI confidence scores across tickets.
        """
        try:
            analyzed_tickets = _fetch_tickets_with_analysis(db_manager)

            confidence_scores = []
            high_confidence = 0
            medium_confidence = 0
            low_confidence = 0
            confidence_by_day = {}

            for entry in analyzed_tickets:
                ticket = entry["ticket"]
                analysis = entry["analysis"]

                overall_confidence = _extract_confidence(analysis)
                if overall_confidence is None:
                    continue

                confidence_scores.append(overall_confidence)

                if overall_confidence >= 80:
                    high_confidence += 1
                elif overall_confidence >= 60:
                    medium_confidence += 1
                else:
                    low_confidence += 1

                created_date = ticket.get("created_at") or ticket.get("created", "")
                if created_date:
                    day_key = created_date[:10]
                    if day_key not in confidence_by_day:
                        confidence_by_day[day_key] = []
                    confidence_by_day[day_key].append(overall_confidence)

            # Calculate histogram (10% buckets)
            histogram = {f"{i}-{i+9}": 0 for i in range(0, 100, 10)}
            for score in confidence_scores:
                bucket = min((int(score) // 10) * 10, 90)
                bucket_key = f"{bucket}-{bucket+9}"
                histogram[bucket_key] = histogram.get(bucket_key, 0) + 1

            # Calculate trend (average per day)
            trend_data = []
            for day, scores in sorted(confidence_by_day.items()):
                avg_confidence = sum(scores) / len(scores) if scores else 0
                trend_data.append({
                    "date": day,
                    "avg_confidence": round(avg_confidence, 1),
                    "count": len(scores)
                })

            return JSONResponse(content=_convert_decimals({
                "total_analyzed": len(confidence_scores),
                "average_confidence": round(sum(confidence_scores) / len(confidence_scores), 1) if confidence_scores else 0,
                "high_confidence_count": high_confidence,
                "medium_confidence_count": medium_confidence,
                "low_confidence_count": low_confidence,
                "histogram": histogram,
                "trend": trend_data[-30:]
            }))
        except Exception as e:
            logger.error(f"Confidence distribution error: {e}", exc_info=True)
            return JSONResponse(
                {"error": sanitize_error_message(e)},
                status_code=500
            )

    @router.get("/threat-legitimacy")
    async def get_threat_legitimacy(
        days: int = Query(30, ge=1, le=365, description="Number of days to analyze")
    ):
        """
        Get threat legitimacy verdict distribution.
        """
        try:
            analyzed_tickets = _fetch_tickets_with_analysis(db_manager)

            real_threat = 0
            false_positive = 0
            unclear = 0
            verdict_by_day = {}
            false_positive_tickets = []

            def _classify_verdict(v: str) -> str:
                if not v:
                    return "unclear"
                if any(k in v for k in ("true_positive", "real_threat", "malicious", "confirmed_threat")):
                    return "real"
                if any(k in v for k in ("false_positive", "benign", "legitimate", "non_malicious", "not_malicious")):
                    return "false"
                if any(k in v for k in ("suspicious", "inconclusive", "needs_review", "requires_investigation")):
                    return "unclear"
                return "unclear"

            for entry in analyzed_tickets:
                ticket = entry["ticket"]
                analysis = entry["analysis"]

                verdict = _extract_verdict(analysis)
                classification = _classify_verdict(verdict)

                if classification == "real":
                    real_threat += 1
                elif classification == "false":
                    false_positive += 1
                    false_positive_tickets.append({
                        "case_number": ticket.get("case_number"),
                        "title": ticket.get("title", "")[:100],
                        "created": ticket.get("created_at") or ticket.get("created", "")
                    })
                else:
                    unclear += 1

                created_date = ticket.get("created_at") or ticket.get("created", "")
                if created_date:
                    day_key = created_date[:10]
                    if day_key not in verdict_by_day:
                        verdict_by_day[day_key] = {"real": 0, "false": 0, "unclear": 0}
                    verdict_by_day[day_key][classification if classification in ("real", "false") else "unclear"] += 1

            total = real_threat + false_positive + unclear

            trend_data = []
            for day, counts in sorted(verdict_by_day.items()):
                day_total = counts["real"] + counts["false"] + counts["unclear"]
                fp_rate = (counts["false"] / day_total * 100) if day_total > 0 else 0
                trend_data.append({
                    "date": day,
                    "false_positive_rate": round(fp_rate, 1),
                    "real_threats": counts["real"],
                    "false_positives": counts["false"],
                    "unclear": counts["unclear"]
                })

            return JSONResponse(content=_convert_decimals({
                "total_analyzed": total,
                "real_threat_count": real_threat,
                "false_positive_count": false_positive,
                "unclear_count": unclear,
                "real_threat_percentage": round(real_threat / total * 100, 1) if total > 0 else 0,
                "false_positive_percentage": round(false_positive / total * 100, 1) if total > 0 else 0,
                "unclear_percentage": round(unclear / total * 100, 1) if total > 0 else 0,
                "false_positive_tickets": false_positive_tickets[:20],
                "trend": trend_data[-30:]
            }))
        except Exception as e:
            logger.error(f"Threat legitimacy error: {e}", exc_info=True)
            return JSONResponse(
                {"error": sanitize_error_message(e)},
                status_code=500
            )

    @router.get("/actions-summary")
    async def get_actions_summary(
        days: int = Query(30, ge=1, le=365, description="Number of days to analyze")
    ):
        """
        Get summary of AI-recommended actions across all tickets.
        """
        try:
            analyzed_tickets = _fetch_tickets_with_analysis(db_manager)

            total_actions = 0
            urgent_immediate = []
            urgent_high = []
            urgent_medium = []
            urgent_low = []
            action_texts = []

            for entry in analyzed_tickets:
                ticket = entry["ticket"]
                analysis = entry["analysis"]

                actions = _extract_actions(analysis)

                for action in actions:
                    total_actions += 1

                    # Handle both dict and string actions
                    if isinstance(action, str):
                        action_text = action
                        urgency = "MEDIUM"
                        reasoning = ""
                    elif isinstance(action, dict):
                        action_text = action.get("action", "")
                        urgency = action.get("urgency", "MEDIUM").upper()
                        reasoning = action.get("reasoning", "")
                    else:
                        continue

                    action_entry = {
                        "case_number": ticket.get("case_number"),
                        "action": action_text[:200],
                        "urgency": urgency,
                        "reasoning": reasoning[:100] if reasoning else ""
                    }

                    if "IMMEDIATE" in urgency or "CRITICAL" in urgency:
                        urgent_immediate.append(action_entry)
                    elif "HIGH" in urgency:
                        urgent_high.append(action_entry)
                    elif "LOW" in urgency:
                        urgent_low.append(action_entry)
                    else:
                        urgent_medium.append(action_entry)

                    if action_text:
                        action_texts.append(action_text.lower())

            # Find most common actions (simple keyword analysis)
            common_keywords = {}
            for text in action_texts:
                keywords = ["isolate", "investigate", "verify", "disable", "block",
                           "escalate", "monitor", "scan", "reset", "notify",
                           "review", "confirm", "validate", "update", "patch"]
                for keyword in keywords:
                    if keyword in text:
                        common_keywords[keyword] = common_keywords.get(keyword, 0) + 1

            most_common = sorted(
                [{"action": k, "count": v} for k, v in common_keywords.items()],
                key=lambda x: x["count"],
                reverse=True
            )[:10]

            tickets_with_actions = len(analyzed_tickets)

            return JSONResponse(content=_convert_decimals({
                "total_actions": total_actions,
                "immediate_count": len(urgent_immediate),
                "high_count": len(urgent_high),
                "medium_count": len(urgent_medium),
                "low_count": len(urgent_low),
                "immediate_actions": urgent_immediate[:10],
                "high_actions": urgent_high[:10],
                "medium_actions": urgent_medium[:10],
                "most_common_actions": most_common,
                "average_actions_per_ticket": round(total_actions / tickets_with_actions, 1) if tickets_with_actions > 0 else 0
            }))
        except Exception as e:
            logger.error(f"Actions summary error: {e}", exc_info=True)
            return JSONResponse(
                {"error": sanitize_error_message(e)},
                status_code=500
            )

    @router.get("/performance")
    async def get_ai_performance(
        days: int = Query(30, ge=1, le=365, description="Number of days to analyze")
    ):
        """
        Get AI performance metrics.
        """
        try:
            analyzed_tickets = _fetch_tickets_with_analysis(db_manager)

            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            confidence_scores = []
            feedback_stats = {"accepted": 0, "modified": 0, "rejected": 0}

            for entry in analyzed_tickets:
                analysis = entry["analysis"]

                severity = _extract_severity(analysis)
                if severity in severity_counts:
                    severity_counts[severity] += 1

                overall_confidence = _extract_confidence(analysis)
                if overall_confidence is not None:
                    confidence_scores.append(overall_confidence)

            # Calculate confidence percentiles
            if confidence_scores:
                confidence_scores_sorted = sorted(confidence_scores)
                n = len(confidence_scores_sorted)
                p25 = confidence_scores_sorted[n // 4]
                p50 = confidence_scores_sorted[n // 2]
                p75 = confidence_scores_sorted[3 * n // 4]
            else:
                p25 = p50 = p75 = 0

            total_analyzed = len(analyzed_tickets)

            return JSONResponse(content=_convert_decimals({
                "total_analyzed": total_analyzed,
                "average_confidence": round(sum(confidence_scores) / len(confidence_scores), 1) if confidence_scores else 0,
                "confidence_p25": round(p25, 1),
                "confidence_median": round(p50, 1),
                "confidence_p75": round(p75, 1),
                "severity_distribution": severity_counts,
                "feedback_stats": feedback_stats,
                "agreement_rate": None
            }))
        except Exception as e:
            logger.error(f"AI performance error: {e}", exc_info=True)
            return JSONResponse(
                {"error": sanitize_error_message(e)},
                status_code=500
            )

    return router
