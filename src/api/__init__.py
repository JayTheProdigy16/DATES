"""
API routes for EVAA.

Contains FastAPI routers for:
- Feedback collection
"""

from api.feedback_routes import create_feedback_router

__all__ = [
    "create_feedback_router",
]
