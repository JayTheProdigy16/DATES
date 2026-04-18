"""
Confidence Calibration for EVAA MDR System.

Measures and improves the accuracy of AI confidence scores by correlating them
with actual analyst acceptance rates.

Phase 1: Analysis Engine Boost - Priority 3
"""

import logging
import math
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class CalibrationBin:
    """Represents a confidence bin for calibration analysis."""
    bin_min: float  # e.g., 0.7
    bin_max: float  # e.g., 0.8
    bin_center: float  # e.g., 0.75
    expected_accuracy: float  # Same as bin_center (0.75 = 75% expected)
    actual_accuracy: float  # Measured from feedback
    sample_count: int  # Number of predictions in this bin
    accepted_count: int
    rejected_count: int

    def is_well_calibrated(self, tolerance: float = 0.10) -> bool:
        """Check if bin is well calibrated (within tolerance)."""
        return abs(self.expected_accuracy - self.actual_accuracy) <= tolerance

    def get_calibration_error(self) -> float:
        """Get absolute calibration error."""
        return abs(self.expected_accuracy - self.actual_accuracy)


class ConfidenceCalibrator:
    """
    Measure and improve confidence score accuracy.

    Features:
    - Calculate calibration curve (expected vs actual accuracy)
    - Compute correlation between confidence and acceptance rate
    - Recommend severity threshold adjustments
    - Identify under/over-confident predictions
    """

    def __init__(self, db_manager=None, num_bins: int = 10):
        """
        Initialize the confidence calibrator.

        Args:
            db_manager: Database manager for accessing tickets and feedback
            num_bins: Number of confidence bins (default: 10 for 0.0-1.0 range)
        """
        self.db_manager = db_manager
        self.num_bins = num_bins
        self.bin_width = 1.0 / num_bins
        logger.info(f"ConfidenceCalibrator initialized with {num_bins} bins")

    def calculate_calibration_curve(
        self,
        time_window_days: int = 90,
        min_samples_per_bin: int = 5
    ) -> Dict[str, Any]:
        """
        Calculate calibration curve comparing expected vs actual accuracy.

        The calibration curve plots:
        - X-axis: Expected accuracy (confidence score)
        - Y-axis: Actual accuracy (acceptance rate)
        - Perfect calibration: y = x (diagonal line)

        Args:
            time_window_days: Number of days to analyze
            min_samples_per_bin: Minimum samples required for a bin to be included

        Returns:
            Dict with:
                - calibration_bins: List of CalibrationBin objects
                - expected_accuracy: List of expected accuracies
                - actual_accuracy: List of measured accuracies
                - sample_counts: List of sample counts per bin
                - overall_calibration_error: Mean absolute calibration error
                - well_calibrated_bins: Number of well-calibrated bins
        """
        if not self.db_manager:
            logger.warning("No database manager configured for calibration calculation")
            return self._empty_calibration_result()

        try:
            # Get tickets with feedback from time window
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=time_window_days)
            tickets_with_feedback = self._get_tickets_with_feedback(cutoff_date)

            if not tickets_with_feedback:
                logger.warning("No tickets with feedback found for calibration")
                return self._empty_calibration_result()

            # Group tickets by confidence bins
            bins_data = defaultdict(lambda: {"accepted": 0, "rejected": 0, "samples": []})

            for ticket_data in tickets_with_feedback:
                confidence = ticket_data.get("confidence")
                feedback_type = ticket_data.get("feedback_type")
                ticket_id = ticket_data.get("ticket_id")

                if confidence is None or feedback_type is None:
                    continue

                # Determine which bin this confidence falls into
                bin_idx = min(int(confidence / self.bin_width), self.num_bins - 1)

                if feedback_type == "accepted":
                    bins_data[bin_idx]["accepted"] += 1
                elif feedback_type == "rejected":
                    bins_data[bin_idx]["rejected"] += 1

                bins_data[bin_idx]["samples"].append({
                    "ticket_id": ticket_id,
                    "confidence": confidence,
                    "feedback": feedback_type,
                })

            # Build CalibrationBin objects
            calibration_bins = []
            expected_accuracy_list = []
            actual_accuracy_list = []
            sample_counts = []

            for bin_idx in range(self.num_bins):
                bin_min = bin_idx * self.bin_width
                bin_max = (bin_idx + 1) * self.bin_width
                bin_center = (bin_min + bin_max) / 2.0

                data = bins_data[bin_idx]
                total_samples = data["accepted"] + data["rejected"]

                # Skip bins with insufficient samples
                if total_samples < min_samples_per_bin:
                    continue

                actual_accuracy = data["accepted"] / total_samples if total_samples > 0 else 0.0

                calibration_bin = CalibrationBin(
                    bin_min=bin_min,
                    bin_max=bin_max,
                    bin_center=bin_center,
                    expected_accuracy=bin_center,
                    actual_accuracy=actual_accuracy,
                    sample_count=total_samples,
                    accepted_count=data["accepted"],
                    rejected_count=data["rejected"],
                )

                calibration_bins.append(calibration_bin)
                expected_accuracy_list.append(bin_center)
                actual_accuracy_list.append(actual_accuracy)
                sample_counts.append(total_samples)

            # Calculate overall calibration error (ECE - Expected Calibration Error)
            if calibration_bins:
                total_samples = sum(b.sample_count for b in calibration_bins)
                weighted_errors = [
                    (b.get_calibration_error() * b.sample_count) for b in calibration_bins
                ]
                overall_calibration_error = sum(weighted_errors) / total_samples

                well_calibrated_count = sum(1 for b in calibration_bins if b.is_well_calibrated())
            else:
                overall_calibration_error = 0.0
                well_calibrated_count = 0

            return {
                "calibration_bins": [
                    {
                        "bin_min": b.bin_min,
                        "bin_max": b.bin_max,
                        "bin_center": b.bin_center,
                        "expected_accuracy": b.expected_accuracy,
                        "actual_accuracy": b.actual_accuracy,
                        "sample_count": b.sample_count,
                        "calibration_error": b.get_calibration_error(),
                        "well_calibrated": b.is_well_calibrated(),
                    }
                    for b in calibration_bins
                ],
                "expected_accuracy": expected_accuracy_list,
                "actual_accuracy": actual_accuracy_list,
                "sample_counts": sample_counts,
                "overall_calibration_error": round(overall_calibration_error, 4),
                "well_calibrated_bins": well_calibrated_count,
                "total_bins": len(calibration_bins),
                "calibration_quality": self._assess_calibration_quality(overall_calibration_error),
            }

        except Exception as e:
            logger.error(f"Error calculating calibration curve: {e}")
            return self._empty_calibration_result()

    def get_correlation_score(self, time_window_days: int = 90) -> float:
        """
        Calculate Pearson correlation between confidence and acceptance rate.

        A correlation of 1.0 means perfect positive correlation:
        - Higher confidence = higher acceptance rate

        Target: >0.7 for good calibration

        Args:
            time_window_days: Number of days to analyze

        Returns:
            Pearson correlation coefficient (-1.0 to 1.0)
        """
        if not self.db_manager:
            logger.warning("No database manager configured for correlation calculation")
            return 0.0

        try:
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=time_window_days)
            tickets_with_feedback = self._get_tickets_with_feedback(cutoff_date)

            if len(tickets_with_feedback) < 10:  # Need at least 10 samples
                logger.warning("Insufficient samples for correlation calculation")
                return 0.0

            # Extract confidence and acceptance pairs
            confidence_values = []
            acceptance_values = []  # 1 for accepted, 0 for rejected

            for ticket_data in tickets_with_feedback:
                confidence = ticket_data.get("confidence")
                feedback_type = ticket_data.get("feedback_type")

                if confidence is None or feedback_type is None:
                    continue

                confidence_values.append(confidence)
                acceptance_values.append(1 if feedback_type == "accepted" else 0)

            if len(confidence_values) < 10:
                return 0.0

            # Calculate Pearson correlation
            correlation = self._pearson_correlation(confidence_values, acceptance_values)

            return round(correlation, 3)

        except Exception as e:
            logger.error(f"Error calculating correlation: {e}")
            return 0.0

    def recommend_threshold_adjustments(
        self,
        time_window_days: int = 90,
        target_fp_rate: float = 0.15  # 15% target FP rate
    ) -> Dict[str, Dict[str, Any]]:
        """
        Recommend severity threshold adjustments based on calibration data.

        Analyzes current severity assignments and suggests threshold changes to:
        - Reduce false positives (tickets downgraded by analysts)
        - Improve accuracy of severity classification

        Args:
            time_window_days: Number of days to analyze
            target_fp_rate: Target false positive rate (0.15 = 15%)

        Returns:
            Dict mapping severity level to adjustment recommendations
        """
        if not self.db_manager:
            logger.warning("No database manager configured for threshold recommendations")
            return {}

        try:
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=time_window_days)
            tickets_with_feedback = self._get_tickets_with_feedback(cutoff_date)

            # Group by severity level
            severity_stats = defaultdict(lambda: {
                "total": 0,
                "accepted": 0,
                "rejected": 0,
                "avg_confidence": [],
                "score_distribution": [],
            })

            for ticket_data in tickets_with_feedback:
                severity = ticket_data.get("severity")
                feedback_type = ticket_data.get("feedback_type")
                confidence = ticket_data.get("confidence")
                severity_score = ticket_data.get("severity_score")

                if not severity or not feedback_type:
                    continue

                severity_stats[severity]["total"] += 1

                if feedback_type == "accepted":
                    severity_stats[severity]["accepted"] += 1
                elif feedback_type == "rejected":
                    severity_stats[severity]["rejected"] += 1

                if confidence is not None:
                    severity_stats[severity]["avg_confidence"].append(confidence)

                if severity_score is not None:
                    severity_stats[severity]["score_distribution"].append(severity_score)

            # Generate recommendations
            recommendations = {}

            for severity, stats in severity_stats.items():
                total = stats["total"]
                if total == 0:
                    continue

                fp_rate = stats["rejected"] / total
                avg_confidence = (
                    sum(stats["avg_confidence"]) / len(stats["avg_confidence"])
                    if stats["avg_confidence"]
                    else 0.5
                )

                # Calculate current threshold (from score distribution)
                scores = stats["score_distribution"]
                current_threshold = min(scores) if scores else 0.0
                avg_score = sum(scores) / len(scores) if scores else 0.0

                # Determine if adjustment is needed
                adjustment_needed = fp_rate > target_fp_rate
                adjustment_direction = "increase" if adjustment_needed else "maintain"

                # Calculate recommended threshold
                if adjustment_needed:
                    # Increase threshold to reduce false positives
                    # Rule of thumb: increase by 0.5 points for every 5% over target
                    fp_excess = fp_rate - target_fp_rate
                    adjustment_amount = (fp_excess / 0.05) * 0.5
                    recommended_threshold = current_threshold + adjustment_amount
                else:
                    recommended_threshold = current_threshold

                recommendations[severity] = {
                    "current_threshold": round(current_threshold, 1),
                    "recommended_threshold": round(recommended_threshold, 1),
                    "adjustment_direction": adjustment_direction,
                    "adjustment_amount": round(recommended_threshold - current_threshold, 1),
                    "current_fp_rate": round(fp_rate * 100, 2),
                    "target_fp_rate": round(target_fp_rate * 100, 2),
                    "sample_count": total,
                    "avg_confidence": round(avg_confidence, 2),
                    "reasoning": self._generate_threshold_reasoning(
                        severity, fp_rate, target_fp_rate, stats
                    ),
                }

            return recommendations

        except Exception as e:
            logger.error(f"Error recommending threshold adjustments: {e}")
            return {}

    def get_confidence_distribution(
        self,
        time_window_days: int = 90
    ) -> Dict[str, Any]:
        """
        Get distribution of confidence scores.

        Returns:
            Dict with histogram data for visualization
        """
        if not self.db_manager:
            return {"bins": [], "counts": [], "total_predictions": 0}

        try:
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=time_window_days)
            tickets_with_feedback = self._get_tickets_with_feedback(cutoff_date)

            # Build histogram
            bin_counts = [0] * self.num_bins

            for ticket_data in tickets_with_feedback:
                confidence = ticket_data.get("confidence")
                if confidence is None:
                    continue

                bin_idx = min(int(confidence / self.bin_width), self.num_bins - 1)
                bin_counts[bin_idx] += 1

            # Build bin labels
            bin_labels = [
                f"{i * self.bin_width:.1f}-{(i + 1) * self.bin_width:.1f}"
                for i in range(self.num_bins)
            ]

            return {
                "bins": bin_labels,
                "counts": bin_counts,
                "total_predictions": len(tickets_with_feedback),
            }

        except Exception as e:
            logger.error(f"Error calculating confidence distribution: {e}")
            return {"bins": [], "counts": [], "total_predictions": 0}

    # -------------------------------------------------------------------------
    # PRIVATE HELPER METHODS
    # -------------------------------------------------------------------------

    def _get_tickets_with_feedback(
        self,
        cutoff_date: datetime
    ) -> List[Dict[str, Any]]:
        """
        Get tickets with confidence scores and feedback.

        Returns:
            List of dicts with ticket_id, confidence, feedback_type, severity, severity_score
        """
        if not self.db_manager:
            return []

        # This is implementation-specific based on database schema
        tickets_with_feedback = []

        try:
            # Get all tickets (this could be optimized with a date filter)
            if hasattr(self.db_manager, "get_tickets"):
                tickets = self.db_manager.get_tickets(filters={})

                for ticket in tickets:
                    analysis = ticket.get("analysis_results")
                    if not analysis:
                        continue

                    # Extract confidence score
                    confidence = analysis.get("confidence")
                    if confidence is None:
                        continue

                    # Extract feedback
                    feedback_history = analysis.get("feedback_history", [])
                    if not feedback_history:
                        continue

                    # Use most recent feedback
                    latest_feedback = feedback_history[-1]
                    fb_date_str = latest_feedback.get("created_at")

                    if fb_date_str:
                        try:
                            fb_date = datetime.fromisoformat(fb_date_str.replace("Z", "+00:00"))
                            if fb_date < cutoff_date:
                                continue
                        except (ValueError, TypeError):
                            continue

                    tickets_with_feedback.append({
                        "ticket_id": ticket.get("case_number"),
                        "confidence": confidence,
                        "feedback_type": latest_feedback.get("feedback_type"),
                        "severity": ticket.get("severity"),
                        "severity_score": analysis.get("severity_score"),
                    })

        except Exception as e:
            logger.warning(f"Error retrieving tickets with feedback: {e}")

        return tickets_with_feedback

    def _pearson_correlation(self, x: List[float], y: List[float]) -> float:
        """Calculate Pearson correlation coefficient."""
        if len(x) != len(y) or len(x) == 0:
            return 0.0

        n = len(x)
        mean_x = sum(x) / n
        mean_y = sum(y) / n

        numerator = sum((x[i] - mean_x) * (y[i] - mean_y) for i in range(n))
        denominator_x = math.sqrt(sum((x[i] - mean_x) ** 2 for i in range(n)))
        denominator_y = math.sqrt(sum((y[i] - mean_y) ** 2 for i in range(n)))

        if denominator_x == 0 or denominator_y == 0:
            return 0.0

        return numerator / (denominator_x * denominator_y)

    def _assess_calibration_quality(self, calibration_error: float) -> str:
        """Assess calibration quality based on error."""
        if calibration_error <= 0.05:
            return "excellent"
        elif calibration_error <= 0.10:
            return "good"
        elif calibration_error <= 0.15:
            return "fair"
        else:
            return "poor"

    def _generate_threshold_reasoning(
        self,
        severity: str,
        fp_rate: float,
        target_fp_rate: float,
        stats: Dict[str, Any]
    ) -> str:
        """Generate human-readable reasoning for threshold adjustment."""
        if fp_rate <= target_fp_rate:
            return f"Current FP rate ({fp_rate*100:.1f}%) is within target. No adjustment needed."

        percent_over = ((fp_rate - target_fp_rate) / target_fp_rate) * 100

        return (
            f"{fp_rate*100:.1f}% of {severity} tickets were downgraded by analysts "
            f"({percent_over:.0f}% over target). Recommend raising threshold to "
            f"reduce false positives."
        )

    def _empty_calibration_result(self) -> Dict[str, Any]:
        """Return empty calibration result structure."""
        return {
            "calibration_bins": [],
            "expected_accuracy": [],
            "actual_accuracy": [],
            "sample_counts": [],
            "overall_calibration_error": 0.0,
            "well_calibrated_bins": 0,
            "total_bins": 0,
            "calibration_quality": "unknown",
        }
