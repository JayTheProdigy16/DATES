"""
Feedback collector for EVAA.

Collects and processes feedback from multiple sources (Teams, Email, UI)
to improve recommendation accuracy over time.
"""

import logging
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class FeedbackType(Enum):
    """Types of feedback responses."""
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    MODIFIED = "modified"


class FeedbackSource(Enum):
    """Sources of feedback."""
    TEAMS = "teams"
    EMAIL = "email"
    UI = "ui"
    API = "api"


@dataclass
class Feedback:
    """Feedback record for a recommendation."""
    feedback_id: str
    ticket_id: str
    recommendation_id: str
    recommended_action: str
    feedback_type: FeedbackType
    actual_action: Optional[str] = None  # If modified, what action was taken
    responder: Optional[str] = None  # Email or ID of person who responded
    source: FeedbackSource = FeedbackSource.API
    response_time_seconds: Optional[float] = None  # Time from recommendation to feedback
    notes: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage."""
        result = asdict(self)
        result["feedback_type"] = self.feedback_type.value
        result["source"] = self.source.value
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Feedback":
        """Create Feedback from dictionary."""
        data = data.copy()
        if isinstance(data.get("feedback_type"), str):
            data["feedback_type"] = FeedbackType(data["feedback_type"])
        if isinstance(data.get("source"), str):
            data["source"] = FeedbackSource(data["source"])
        return cls(**data)


class FeedbackCollector:
    """
    Collects and stores feedback from various sources.

    Supports:
    - Teams button callbacks
    - Email link clicks
    - UI button interactions
    - Direct API calls
    """

    def __init__(self, db_manager=None):
        """
        Initialize the feedback collector.

        Args:
            db_manager: Database manager for storing feedback (optional).
        """
        self.db_manager = db_manager
        self._feedback_cache: Dict[str, Feedback] = {}
        logger.info("FeedbackCollector initialized")

    def record_feedback(
        self,
        ticket_id: str,
        recommendation_id: str,
        feedback_type: str,
        recommended_action: str,
        actual_action: Optional[str] = None,
        responder: Optional[str] = None,
        source: str = "api",
        notes: Optional[str] = None,
        recommendation_created_at: Optional[str] = None,
    ) -> Feedback:
        """
        Record feedback for a recommendation.

        Args:
            ticket_id: The ticket case number.
            recommendation_id: The recommendation ID.
            feedback_type: One of 'accepted', 'rejected', 'modified'.
            recommended_action: The action that was recommended.
            actual_action: The action actually taken (if different).
            responder: Email or ID of the responder.
            source: Source of feedback (teams, email, ui, api).
            notes: Optional notes from the responder.
            recommendation_created_at: When the recommendation was created.

        Returns:
            The created Feedback object.
        """
        import uuid

        feedback_id = f"fb_{uuid.uuid4().hex[:12]}"

        # Calculate response time if possible
        response_time = None
        if recommendation_created_at:
            try:
                rec_time = datetime.fromisoformat(recommendation_created_at.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                response_time = max(0.0, (now - rec_time).total_seconds())
            except (ValueError, TypeError):
                pass

        # Parse enums
        try:
            fb_type = FeedbackType(feedback_type.lower())
        except ValueError:
            logger.warning(f"Invalid feedback type '{feedback_type}', defaulting to ACCEPTED")
            fb_type = FeedbackType.ACCEPTED

        try:
            fb_source = FeedbackSource(source.lower())
        except ValueError:
            fb_source = FeedbackSource.API

        feedback = Feedback(
            feedback_id=feedback_id,
            ticket_id=ticket_id,
            recommendation_id=recommendation_id,
            recommended_action=recommended_action,
            feedback_type=fb_type,
            actual_action=actual_action,
            responder=responder,
            source=fb_source,
            response_time_seconds=response_time,
            notes=notes,
        )

        # Store in cache
        self._feedback_cache[feedback_id] = feedback

        # Store in database if available
        if self.db_manager:
            try:
                self._store_feedback_db(feedback)
            except Exception as e:
                logger.error(f"Failed to store feedback in DB: {e}")

        logger.info(
            f"Recorded feedback: ticket={ticket_id}, recommendation={recommendation_id}, "
            f"type={fb_type.value}, source={fb_source.value}"
        )

        return feedback

    def _store_feedback_db(self, feedback: Feedback) -> bool:
        """
        Store feedback in the database.

        Args:
            feedback: The feedback to store.

        Returns:
            True if stored successfully.
        """
        if not self.db_manager:
            return False

        try:
            # Check if db_manager has store_feedback method (DynamoDB)
            if hasattr(self.db_manager, "store_feedback"):
                return self.db_manager.store_feedback(feedback.to_dict())

            # Fallback: store as part of recommendation update (DynamoDB)
            if hasattr(self.db_manager, "update_recommendation_status"):
                return self.db_manager.update_recommendation_status(
                    ticket_id=feedback.ticket_id,
                    recommendation_id=feedback.recommendation_id,
                    status=feedback.feedback_type.value,
                    feedback=feedback.to_dict(),
                )

            # SQLite fallback: store feedback in analysis_results JSON
            if hasattr(self.db_manager, "get_analysis_results") and hasattr(self.db_manager, "store_analysis_results"):
                try:
                    existing = self.db_manager.get_analysis_results(feedback.ticket_id) or {}
                    feedback_list = existing.get("feedback_history", [])
                    feedback_list.append(feedback.to_dict())
                    existing["feedback_history"] = feedback_list
                    existing["last_feedback"] = feedback.to_dict()
                    return self.db_manager.store_analysis_results(feedback.ticket_id, existing)
                except Exception as e:
                    logger.warning(f"SQLite feedback storage fallback failed: {e}")

            logger.warning("No suitable method found to store feedback in database")
            return False
        except Exception as e:
            logger.error(f"DB storage error: {e}")
            return False

    def get_feedback(self, feedback_id: str) -> Optional[Feedback]:
        """
        Get feedback by ID.

        Args:
            feedback_id: The feedback ID.

        Returns:
            Feedback if found, None otherwise.
        """
        return self._feedback_cache.get(feedback_id)

    def get_feedback_for_recommendation(
        self, recommendation_id: str
    ) -> List[Feedback]:
        """
        Get all feedback for a recommendation.

        Args:
            recommendation_id: The recommendation ID.

        Returns:
            List of Feedback objects.
        """
        results = [
            fb for fb in self._feedback_cache.values()
            if fb.recommendation_id == recommendation_id
        ]

        # Also try database
        if self.db_manager and hasattr(self.db_manager, "get_feedback_for_recommendation"):
            try:
                db_results = self.db_manager.get_feedback_for_recommendation(recommendation_id)
                for data in db_results:
                    if data.get("feedback_id") not in self._feedback_cache:
                        results.append(Feedback.from_dict(data))
            except Exception as e:
                logger.warning(f"Failed to get feedback from DB: {e}")

        return results

    def get_feedback_for_ticket(self, ticket_id: str) -> List[Feedback]:
        """
        Get all feedback for a ticket.

        Args:
            ticket_id: The ticket case number.

        Returns:
            List of Feedback objects.
        """
        return [
            fb for fb in self._feedback_cache.values()
            if fb.ticket_id == ticket_id
        ]

    def get_recent_feedback(self, limit: int = 10) -> List[Feedback]:
        """
        Get recent feedback entries sorted by creation time.

        Args:
            limit: Maximum number of entries to return.

        Returns:
            List of most recent Feedback objects.
        """
        all_feedback = list(self._feedback_cache.values())
        # Sort by created_at descending (most recent first)
        all_feedback.sort(key=lambda fb: fb.created_at, reverse=True)
        return all_feedback[:limit]

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get feedback statistics.

        Returns:
            Dict with acceptance rates, response times, etc.
        """
        all_feedback = list(self._feedback_cache.values())

        if not all_feedback:
            return {
                "total_feedback": 0,
                "acceptance_rate": 0.0,
                "rejection_rate": 0.0,
                "modification_rate": 0.0,
                "avg_response_time_seconds": 0.0,
            }

        total = len(all_feedback)
        accepted = sum(1 for fb in all_feedback if fb.feedback_type == FeedbackType.ACCEPTED)
        rejected = sum(1 for fb in all_feedback if fb.feedback_type == FeedbackType.REJECTED)
        modified = sum(1 for fb in all_feedback if fb.feedback_type == FeedbackType.MODIFIED)

        response_times = [
            fb.response_time_seconds
            for fb in all_feedback
            if fb.response_time_seconds is not None
        ]
        avg_response_time = sum(response_times) / len(response_times) if response_times else 0.0

        # Source breakdown
        source_counts = {}
        for fb in all_feedback:
            source = fb.source.value
            source_counts[source] = source_counts.get(source, 0) + 1

        return {
            "total_feedback": total,
            "acceptance_rate": accepted / total if total > 0 else 0.0,
            "rejection_rate": rejected / total if total > 0 else 0.0,
            "modification_rate": modified / total if total > 0 else 0.0,
            "avg_response_time_seconds": avg_response_time,
            "by_source": source_counts,
            "accepted_count": accepted,
            "rejected_count": rejected,
            "modified_count": modified,
        }

    def get_accuracy_by_threat_type(
        self,
        recommendations: List[Dict[str, Any]],
    ) -> Dict[str, Dict[str, float]]:
        """
        Calculate accuracy metrics by threat type.

        Args:
            recommendations: List of recommendation dicts (with threat_type).

        Returns:
            Dict mapping threat_type to accuracy metrics.
        """
        # Group recommendations by threat type
        by_type: Dict[str, List[Dict[str, Any]]] = {}
        for rec in recommendations:
            threat_type = rec.get("threat_type", "unknown")
            if threat_type not in by_type:
                by_type[threat_type] = []
            by_type[threat_type].append(rec)

        # Calculate metrics per type
        results = {}
        for threat_type, recs in by_type.items():
            total = len(recs)
            accepted = 0
            rejected = 0

            for rec in recs:
                rec_id = rec.get("recommendation_id")
                feedback = self.get_feedback_for_recommendation(rec_id) if rec_id else []
                for fb in feedback:
                    if fb.feedback_type == FeedbackType.ACCEPTED:
                        accepted += 1
                        break
                    elif fb.feedback_type == FeedbackType.REJECTED:
                        rejected += 1
                        break

            results[threat_type] = {
                "total_recommendations": total,
                "accepted": accepted,
                "rejected": rejected,
                "no_feedback": total - accepted - rejected,
                "acceptance_rate": accepted / total if total > 0 else 0.0,
            }

        return results
