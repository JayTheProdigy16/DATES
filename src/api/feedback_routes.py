"""
Feedback API routes for EVAA.

Provides endpoints for:
- Teams button callbacks
- Email link clicks
- UI feedback submission
- Feedback statistics
"""

import html
import logging
import re
from enum import Enum
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator

from api.security_middleware import sanitize_error_message

logger = logging.getLogger(__name__)


class FeedbackTypeEnum(str, Enum):
    """Valid feedback types."""
    accepted = "accepted"
    rejected = "rejected"
    modified = "modified"


class FeedbackSubmission(BaseModel):
    """Request body for feedback submission."""
    ticket_id: str = Field(..., min_length=1, max_length=100)
    recommendation_id: str = Field(..., min_length=1, max_length=100)
    feedback: FeedbackTypeEnum  # Use enum for validation
    actual_action: Optional[str] = Field(None, max_length=500)
    notes: Optional[str] = Field(None, max_length=2000)

    @field_validator('ticket_id', 'recommendation_id')
    @classmethod
    def validate_id(cls, v: str) -> str:
        """Validate IDs contain only safe characters."""
        if not re.match(r'^[a-zA-Z0-9_\-]+$', v):
            raise ValueError('ID must contain only alphanumeric characters, underscores, and hyphens')
        return v


class FeedbackResponse(BaseModel):
    """Response for feedback submission."""
    success: bool
    feedback_id: Optional[str] = None
    message: str


def create_feedback_router(feedback_collector, db_tool=None, metrics_collector=None) -> APIRouter:
    """
    Create the feedback API router.

    Args:
        feedback_collector: The FeedbackCollector instance.
        db_tool: Optional database tool for fetching recommendations.
        metrics_collector: Optional MetricsCollector for accuracy tracking.

    Returns:
        FastAPI APIRouter with feedback endpoints.
    """
    router = APIRouter(prefix="/api/feedback", tags=["feedback"])

    @router.get("/")
    async def feedback_callback(
        request: Request,
        ticket_id: str = Query(..., description="Ticket case number", min_length=1, max_length=100),
        recommendation_id: str = Query(..., description="Recommendation ID", min_length=1, max_length=100),
        feedback: str = Query(..., description="Feedback type: accepted, rejected, modified"),
        responder: Optional[str] = Query(None, description="Responder email or ID", max_length=200),
    ):
        """
        Handle feedback callback from Teams/Email links.

        This endpoint is called when a user clicks a feedback button in Teams
        or a feedback link in an email.

        Returns an HTML page confirming the feedback was recorded.
        """
        try:
            # Validate feedback type
            feedback_lower = feedback.lower()
            if feedback_lower not in ("accepted", "rejected", "modified"):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid feedback type: {feedback}. Must be: accepted, rejected, or modified"
                )

            # Validate IDs contain only safe characters
            id_pattern = re.compile(r'^[a-zA-Z0-9_\-]+$')
            if not id_pattern.match(ticket_id):
                raise HTTPException(status_code=400, detail="Invalid ticket_id format")
            if not id_pattern.match(recommendation_id):
                raise HTTPException(status_code=400, detail="Invalid recommendation_id format")
            if responder and not re.match(r'^[a-zA-Z0-9@._\-+]+$', responder):
                raise HTTPException(status_code=400, detail="Invalid responder format")

            # Get recommended action from DB if available
            recommended_action = "unknown"
            recommendation_created_at = None

            if db_tool and hasattr(db_tool, 'get_recommendations_for_ticket'):
                try:
                    rec_result = db_tool.get_recommendations_for_ticket(ticket_id)
                    if rec_result.get("success") and rec_result.get("recommendations"):
                        for rec in rec_result["recommendations"]:
                            if rec.get("recommendation_id") == recommendation_id:
                                recommended_action = rec.get("action", "unknown")
                                recommendation_created_at = rec.get("created_at")
                                break
                except Exception as e:
                    logger.warning(f"Failed to get recommendation: {e}")

            # Determine source from request
            user_agent = request.headers.get("user-agent", "").lower()
            if "teams" in user_agent or "microsoft" in user_agent:
                source = "teams"
            elif "mail" in user_agent or "outlook" in user_agent:
                source = "email"
            else:
                source = "api"

            # Record the feedback
            fb = feedback_collector.record_feedback(
                ticket_id=ticket_id,
                recommendation_id=recommendation_id,
                feedback_type=feedback_lower,
                recommended_action=recommended_action,
                responder=responder,
                source=source,
                recommendation_created_at=recommendation_created_at,
            )

            # Return HTML confirmation page
            feedback_display = {
                "accepted": ("Accepted", "\u2705", "#28a745"),
                "rejected": ("Rejected", "\u274C", "#dc3545"),
                "modified": ("Modified", "\u270F\uFE0F", "#fd7e14"),
            }
            display = feedback_display.get(feedback_lower, ("Recorded", "\u2139\uFE0F", "#6c757d"))

            html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>EVAA - Feedback Recorded</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            background-color: #f5f5f5;
        }}
        .container {{
            text-align: center;
            background: white;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            max-width: 400px;
        }}
        .icon {{
            font-size: 64px;
            margin-bottom: 20px;
        }}
        h1 {{
            color: {display[2]};
            margin-bottom: 10px;
        }}
        .details {{
            color: #666;
            margin-top: 20px;
            font-size: 14px;
        }}
        .close-btn {{
            margin-top: 30px;
            padding: 10px 30px;
            background: {display[2]};
            color: white;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-size: 16px;
        }}
        .close-btn:hover {{
            opacity: 0.9;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="icon">{display[1]}</div>
        <h1>Feedback {display[0]}</h1>
        <p>Thank you for your response!</p>
        <div class="details">
            <p><strong>Ticket:</strong> {html.escape(ticket_id)}</p>
            <p><strong>Feedback ID:</strong> {html.escape(fb.feedback_id)}</p>
        </div>
        <button class="close-btn" onclick="window.close()">Close</button>
    </div>
</body>
</html>
"""
            return HTMLResponse(content=html_content)

        except Exception as e:
            logger.error(f"Feedback callback error: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail=sanitize_error_message(e))

    @router.get("/accept")
    async def feedback_accept(
        request: Request,
        ticket_id: str = Query(..., min_length=1, max_length=100),
        recommendation_id: str = Query(..., min_length=1, max_length=100),
        responder: Optional[str] = Query(None, max_length=200),
    ):
        """Convenience endpoint for Teams/email Accept buttons."""
        return await feedback_callback(
            request=request,
            ticket_id=ticket_id,
            recommendation_id=recommendation_id,
            feedback="accepted",
            responder=responder,
        )

    @router.get("/reject")
    async def feedback_reject(
        request: Request,
        ticket_id: str = Query(..., min_length=1, max_length=100),
        recommendation_id: str = Query(..., min_length=1, max_length=100),
        responder: Optional[str] = Query(None, max_length=200),
    ):
        """Convenience endpoint for Teams/email Reject buttons."""
        return await feedback_callback(
            request=request,
            ticket_id=ticket_id,
            recommendation_id=recommendation_id,
            feedback="rejected",
            responder=responder,
        )

    @router.post("/", response_model=FeedbackResponse)
    async def submit_feedback(
        request: Request,
        submission: FeedbackSubmission,
    ):
        """
        Submit feedback via API (for UI integration).

        This endpoint is called by the web UI when a user clicks
        feedback buttons on the ticket detail page.
        """
        try:
            # Get recommended action from DB if available
            recommended_action = "unknown"
            recommendation_created_at = None

            if db_tool and hasattr(db_tool, 'get_recommendations_for_ticket'):
                try:
                    rec_result = db_tool.get_recommendations_for_ticket(submission.ticket_id)
                    if rec_result.get("success") and rec_result.get("recommendations"):
                        for rec in rec_result["recommendations"]:
                            if rec.get("recommendation_id") == submission.recommendation_id:
                                recommended_action = rec.get("action", "unknown")
                                recommendation_created_at = rec.get("created_at")
                                break
                except Exception as e:
                    logger.warning(f"Failed to get recommendation: {e}")

            # Record the feedback
            fb = feedback_collector.record_feedback(
                ticket_id=submission.ticket_id,
                recommendation_id=submission.recommendation_id,
                feedback_type=submission.feedback.value,  # Convert enum to string
                recommended_action=recommended_action,
                actual_action=submission.actual_action,
                source="ui",
                notes=submission.notes,
                recommendation_created_at=recommendation_created_at,
            )

            # Feed to metrics collector for accuracy tracking
            if metrics_collector:
                try:
                    metrics_collector.record_feedback(
                        ticket_id=submission.ticket_id,
                        feedback_type=submission.feedback.value,
                    )
                except Exception as e:
                    logger.warning(f"Failed to record feedback metric: {e}")

            return FeedbackResponse(
                success=True,
                feedback_id=fb.feedback_id,
                message=f"Feedback recorded: {submission.feedback}",
            )

        except Exception as e:
            logger.error(f"Feedback submission error: {e}", exc_info=True)
            return JSONResponse(
                status_code=500,
                content={
                    "success": False,
                    "feedback_id": None,
                    "message": sanitize_error_message(e),
                },
            )

    @router.get("/stats")
    async def get_feedback_stats():
        """
        Get feedback statistics.

        Returns acceptance rates, response times, and breakdowns.
        """
        try:
            stats = feedback_collector.get_statistics()
            return JSONResponse(stats)
        except Exception as e:
            logger.error(f"Feedback stats error: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail=sanitize_error_message(e))

    @router.get("/ticket/{ticket_id}")
    async def get_ticket_feedback(ticket_id: str):
        """
        Get all feedback for a specific ticket.
        """
        try:
            feedback_list = feedback_collector.get_feedback_for_ticket(ticket_id)
            return {
                "ticket_id": ticket_id,
                "feedback": [fb.to_dict() for fb in feedback_list],
                "count": len(feedback_list),
            }
        except Exception as e:
            logger.error(f"Get ticket feedback error: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail=sanitize_error_message(e))

    @router.get("/recommendation/{recommendation_id}")
    async def get_recommendation_feedback(recommendation_id: str):
        """
        Get all feedback for a specific recommendation.
        """
        try:
            feedback_list = feedback_collector.get_feedback_for_recommendation(recommendation_id)
            return {
                "recommendation_id": recommendation_id,
                "feedback": [fb.to_dict() for fb in feedback_list],
                "count": len(feedback_list),
            }
        except Exception as e:
            logger.error(f"Get recommendation feedback error: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail=sanitize_error_message(e))

    return router
