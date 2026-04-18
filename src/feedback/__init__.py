"""
Feedback collection and processing for EVAA.

Collects feedback from Teams, Email, and UI to improve recommendations.
"""

from feedback.feedback_collector import FeedbackCollector, Feedback, FeedbackType

__all__ = [
    "FeedbackCollector",
    "Feedback",
    "FeedbackType",
]
