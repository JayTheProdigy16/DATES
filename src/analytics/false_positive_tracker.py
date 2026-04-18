"""
False Positive Tracker for EVAA MDR System.

Tracks and learns from analyst feedback to identify false positive patterns and
improve detection accuracy over time.

Phase 1: Analysis Engine Boost - Priority 2
"""

import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field, asdict
from enum import Enum

logger = logging.getLogger(__name__)


class PatternType(Enum):
    """Types of false positive patterns."""
    IOC_TYPE = "ioc_type"  # Pattern by IOC type (IP, domain, hash)
    THREAT_TYPE = "threat_type"  # Pattern by threat classification
    SEVERITY = "severity"  # Pattern by severity level
    SOURCE_DOMAIN = "source_domain"  # Pattern by source domain (e.g., microsoft.com)
    DETECTION_METHOD = "detection_method"  # Pattern by how threat was detected


@dataclass
class FalsePositivePattern:
    """Represents a false positive pattern detected in analyst feedback."""
    pattern_id: str
    pattern_type: PatternType
    pattern_value: str  # e.g., "office365.com", "phishing", "medium"

    # Statistics
    total_occurrences: int = 0
    rejected_count: int = 0
    accepted_count: int = 0
    rejection_rate: float = 0.0

    # Metadata
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    sample_ticket_ids: List[str] = field(default_factory=list)

    # Auto-flagging
    should_auto_flag: bool = False
    whitelisted: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage."""
        result = asdict(self)
        result["pattern_type"] = self.pattern_type.value
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FalsePositivePattern":
        """Create from dictionary."""
        data = data.copy()
        if isinstance(data.get("pattern_type"), str):
            data["pattern_type"] = PatternType(data["pattern_type"])
        return cls(**data)


class FalsePositiveTracker:
    """
    Track and analyze false positive patterns from analyst feedback.

    Features:
    - Calculate FP rate over time windows
    - Identify high-rejection patterns by IOC type, threat type, severity
    - Generate auto-flagging rules for known false positives
    - Track FP rate trends for visualization
    """

    def __init__(self, db_manager=None):
        """
        Initialize the FP tracker.

        Args:
            db_manager: Database manager for accessing feedback and tickets.
        """
        self.db_manager = db_manager
        self._pattern_cache: Dict[str, FalsePositivePattern] = {}
        self._whitelist: List[str] = []  # Patterns to ignore
        logger.info("FalsePositiveTracker initialized")

    def calculate_fp_rate(
        self,
        time_window_days: int = 30,
        filters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, float]:
        """
        Calculate false positive rate over a time window.

        Formula: FP Rate = rejected / (rejected + accepted)

        Args:
            time_window_days: Number of days to look back
            filters: Optional filters (threat_type, severity, etc.)

        Returns:
            Dict with overall_fp_rate, accepted_count, rejected_count, total_feedback
        """
        if not self.db_manager:
            logger.warning("No database manager configured for FP rate calculation")
            return {
                "overall_fp_rate": 0.0,
                "accepted_count": 0,
                "rejected_count": 0,
                "total_feedback": 0,
                "time_window_days": time_window_days,
            }

        try:
            # Get feedback from time window
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=time_window_days)

            # This assumes db_manager has a method to get feedback
            # For SQLite, we'd query analysis_results.feedback_history
            # For DynamoDB, we'd query the Feedback table
            feedback_list = self._get_feedback_in_window(cutoff_date, filters)

            accepted_count = sum(1 for fb in feedback_list if fb.get("feedback_type") == "accepted")
            rejected_count = sum(1 for fb in feedback_list if fb.get("feedback_type") == "rejected")
            modified_count = sum(1 for fb in feedback_list if fb.get("feedback_type") == "modified")
            total_feedback = accepted_count + rejected_count + modified_count

            # Rejection rate: analyst rejected or modified AI recommendation
            # Note: This measures analyst disagreement, not strictly false positives.
            # True FP rate requires ground-truth labels (AI said threat, analyst confirmed benign).
            rejection_rate = (rejected_count + modified_count) / total_feedback if total_feedback > 0 else 0.0

            return {
                "overall_fp_rate": round(rejection_rate * 100, 2),  # Percentage (analyst disagreement rate)
                "accepted_count": accepted_count,
                "rejected_count": rejected_count,
                "modified_count": modified_count,
                "total_feedback": total_feedback,
                "time_window_days": time_window_days,
                "cutoff_date": cutoff_date.isoformat(),
            }

        except Exception as e:
            logger.error(f"Error calculating FP rate: {e}")
            return {
                "overall_fp_rate": 0.0,
                "accepted_count": 0,
                "rejected_count": 0,
                "total_feedback": 0,
                "time_window_days": time_window_days,
                "error": str(e),
            }

    def track_rejection_patterns(
        self,
        time_window_days: int = 90,
        min_occurrences: int = 3
    ) -> Dict[str, List[FalsePositivePattern]]:
        """
        Identify patterns in rejected recommendations.

        Analyzes feedback to find common patterns:
        - IOC types (IPs, domains, hashes)
        - Threat types (malware, phishing, etc.)
        - Severity levels
        - Source domains (office365.com, microsoft.com, etc.)

        Args:
            time_window_days: Number of days to analyze
            min_occurrences: Minimum occurrences to be considered a pattern

        Returns:
            Dict mapping pattern_type to list of FalsePositivePattern objects
        """
        if not self.db_manager:
            logger.warning("No database manager configured for pattern tracking")
            return {}

        try:
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=time_window_days)
            feedback_list = self._get_feedback_in_window(cutoff_date)

            # Group feedback by pattern types
            patterns_by_type = {
                PatternType.IOC_TYPE: defaultdict(lambda: {"accepted": 0, "rejected": 0, "tickets": []}),
                PatternType.THREAT_TYPE: defaultdict(lambda: {"accepted": 0, "rejected": 0, "tickets": []}),
                PatternType.SEVERITY: defaultdict(lambda: {"accepted": 0, "rejected": 0, "tickets": []}),
                PatternType.SOURCE_DOMAIN: defaultdict(lambda: {"accepted": 0, "rejected": 0, "tickets": []}),
            }

            for fb in feedback_list:
                ticket_id = fb.get("ticket_id")
                feedback_type = fb.get("feedback_type")

                # Get ticket metadata to extract patterns
                ticket_data = self._get_ticket_metadata(ticket_id)

                if not ticket_data:
                    continue

                # Track by IOC type
                ioc_type = ticket_data.get("ioc_type")
                if ioc_type:
                    if feedback_type == "accepted":
                        patterns_by_type[PatternType.IOC_TYPE][ioc_type]["accepted"] += 1
                    elif feedback_type == "rejected":
                        patterns_by_type[PatternType.IOC_TYPE][ioc_type]["rejected"] += 1
                    patterns_by_type[PatternType.IOC_TYPE][ioc_type]["tickets"].append(ticket_id)

                # Track by threat type
                threat_type = ticket_data.get("threat_type")
                if threat_type:
                    if feedback_type == "accepted":
                        patterns_by_type[PatternType.THREAT_TYPE][threat_type]["accepted"] += 1
                    elif feedback_type == "rejected":
                        patterns_by_type[PatternType.THREAT_TYPE][threat_type]["rejected"] += 1
                    patterns_by_type[PatternType.THREAT_TYPE][threat_type]["tickets"].append(ticket_id)

                # Track by severity
                severity = ticket_data.get("severity")
                if severity:
                    if feedback_type == "accepted":
                        patterns_by_type[PatternType.SEVERITY][severity]["accepted"] += 1
                    elif feedback_type == "rejected":
                        patterns_by_type[PatternType.SEVERITY][severity]["rejected"] += 1
                    patterns_by_type[PatternType.SEVERITY][severity]["tickets"].append(ticket_id)

                # Track by source domain (extract from IOCs in ticket)
                source_domains = ticket_data.get("source_domains", [])
                for domain in source_domains:
                    if feedback_type == "accepted":
                        patterns_by_type[PatternType.SOURCE_DOMAIN][domain]["accepted"] += 1
                    elif feedback_type == "rejected":
                        patterns_by_type[PatternType.SOURCE_DOMAIN][domain]["rejected"] += 1
                    patterns_by_type[PatternType.SOURCE_DOMAIN][domain]["tickets"].append(ticket_id)

            # Build FalsePositivePattern objects
            result = {}

            for pattern_type, patterns_dict in patterns_by_type.items():
                pattern_list = []

                for pattern_value, stats in patterns_dict.items():
                    total = stats["accepted"] + stats["rejected"]

                    # Filter by minimum occurrences
                    if total < min_occurrences:
                        continue

                    rejection_rate = stats["rejected"] / total if total > 0 else 0.0

                    pattern = FalsePositivePattern(
                        pattern_id=f"{pattern_type.value}_{pattern_value}",
                        pattern_type=pattern_type,
                        pattern_value=pattern_value,
                        total_occurrences=total,
                        rejected_count=stats["rejected"],
                        accepted_count=stats["accepted"],
                        rejection_rate=round(rejection_rate * 100, 2),
                        sample_ticket_ids=stats["tickets"][:5],  # First 5 samples
                        should_auto_flag=rejection_rate >= 0.80,  # 80% threshold
                    )

                    pattern_list.append(pattern)

                    # Cache the pattern
                    self._pattern_cache[pattern.pattern_id] = pattern

                # Sort by rejection rate (highest first)
                pattern_list.sort(key=lambda p: p.rejection_rate, reverse=True)
                result[pattern_type.value] = pattern_list

            return result

        except Exception as e:
            logger.error(f"Error tracking rejection patterns: {e}")
            return {}

    def get_auto_flagging_rules(
        self,
        threshold: float = 0.80,
        min_occurrences: int = 5
    ) -> List[Dict[str, Any]]:
        """
        Get patterns that should be auto-flagged as likely false positives.

        Returns patterns with rejection rate >= threshold and sufficient occurrences.

        Args:
            threshold: Minimum rejection rate (0.0-1.0)
            min_occurrences: Minimum number of occurrences

        Returns:
            List of auto-flagging rules
        """
        auto_flag_rules = []

        for pattern in self._pattern_cache.values():
            if pattern.whitelisted:
                continue

            if pattern.rejection_rate >= (threshold * 100) and pattern.total_occurrences >= min_occurrences:
                auto_flag_rules.append({
                    "pattern_id": pattern.pattern_id,
                    "pattern_type": pattern.pattern_type.value,
                    "pattern_value": pattern.pattern_value,
                    "rejection_rate": pattern.rejection_rate,
                    "occurrences": pattern.total_occurrences,
                    "confidence": "high" if pattern.rejection_rate >= 90 else "medium",
                    "action": "auto_flag",
                    "reason": f"{pattern.rejection_rate}% rejection rate over {pattern.total_occurrences} occurrences",
                })

        # Sort by rejection rate (highest first)
        auto_flag_rules.sort(key=lambda r: r["rejection_rate"], reverse=True)

        return auto_flag_rules

    def get_fp_trend(
        self,
        days: int = 90,
        granularity: str = "daily"
    ) -> List[Dict[str, Any]]:
        """
        Get false positive rate trend over time for visualization.

        Args:
            days: Number of days to analyze
            granularity: 'daily' or 'weekly'

        Returns:
            List of dicts with date, fp_rate, accepted_count, rejected_count
        """
        if not self.db_manager:
            logger.warning("No database manager configured for FP trend calculation")
            return []

        try:
            trend_data = []
            cutoff_date = datetime.now(timezone.utc) - timedelta(days=days)
            feedback_list = self._get_feedback_in_window(cutoff_date)

            # Group feedback by date
            feedback_by_date = defaultdict(lambda: {"accepted": 0, "rejected": 0})

            for fb in feedback_list:
                created_at = fb.get("created_at")
                feedback_type = fb.get("feedback_type")

                if not created_at:
                    continue

                # Parse date
                try:
                    fb_date = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                except (ValueError, TypeError):
                    continue

                # Group by day or week
                if granularity == "daily":
                    date_key = fb_date.strftime("%Y-%m-%d")
                else:  # weekly
                    date_key = fb_date.strftime("%Y-W%W")

                if feedback_type == "accepted":
                    feedback_by_date[date_key]["accepted"] += 1
                elif feedback_type == "rejected":
                    feedback_by_date[date_key]["rejected"] += 1

            # Build trend list
            for date_key in sorted(feedback_by_date.keys()):
                stats = feedback_by_date[date_key]
                total = stats["accepted"] + stats["rejected"]
                fp_rate = stats["rejected"] / total if total > 0 else 0.0

                trend_data.append({
                    "date": date_key,
                    "fp_rate": round(fp_rate * 100, 2),
                    "accepted_count": stats["accepted"],
                    "rejected_count": stats["rejected"],
                    "total_feedback": total,
                })

            return trend_data

        except Exception as e:
            logger.error(f"Error calculating FP trend: {e}")
            return []

    def add_to_whitelist(self, pattern_id: str) -> bool:
        """
        Add a pattern to the whitelist to prevent auto-flagging.

        Args:
            pattern_id: The pattern ID to whitelist

        Returns:
            True if successful
        """
        if pattern_id in self._pattern_cache:
            self._pattern_cache[pattern_id].whitelisted = True
            if pattern_id not in self._whitelist:
                self._whitelist.append(pattern_id)
            logger.info(f"Pattern {pattern_id} added to whitelist")
            return True

        logger.warning(f"Pattern {pattern_id} not found in cache")
        return False

    def remove_from_whitelist(self, pattern_id: str) -> bool:
        """
        Remove a pattern from the whitelist.

        Args:
            pattern_id: The pattern ID to remove from whitelist

        Returns:
            True if successful
        """
        if pattern_id in self._pattern_cache:
            self._pattern_cache[pattern_id].whitelisted = False

        if pattern_id in self._whitelist:
            self._whitelist.remove(pattern_id)
            logger.info(f"Pattern {pattern_id} removed from whitelist")
            return True

        return False

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get overall statistics for false positive tracking.

        Returns:
            Dict with pattern counts, whitelist size, etc.
        """
        pattern_counts = defaultdict(int)
        auto_flag_count = 0

        for pattern in self._pattern_cache.values():
            pattern_counts[pattern.pattern_type.value] += 1
            if pattern.should_auto_flag and not pattern.whitelisted:
                auto_flag_count += 1

        return {
            "total_patterns": len(self._pattern_cache),
            "patterns_by_type": dict(pattern_counts),
            "auto_flag_rules": auto_flag_count,
            "whitelisted_patterns": len(self._whitelist),
        }

    # -------------------------------------------------------------------------
    # PRIVATE HELPER METHODS
    # -------------------------------------------------------------------------

    def _get_feedback_in_window(
        self,
        cutoff_date: datetime,
        filters: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Get feedback from database within time window.

        Args:
            cutoff_date: Earliest date to include
            filters: Optional filters

        Returns:
            List of feedback dicts
        """
        # This is a stub - actual implementation depends on database schema
        # For SQLite: query analysis_results.feedback_history
        # For DynamoDB: query Feedback table with date filter

        if not self.db_manager:
            return []

        # Try DynamoDB first
        if hasattr(self.db_manager, "query_feedback"):
            try:
                return self.db_manager.query_feedback(
                    start_date=cutoff_date.isoformat(),
                    filters=filters
                )
            except Exception as e:
                logger.warning(f"DynamoDB feedback query failed: {e}")

        # Fallback to SQLite - get all tickets and extract feedback
        if hasattr(self.db_manager, "get_tickets"):
            try:
                tickets_result = self.db_manager.get_tickets(filters={})
                feedback_list = []

                for ticket in tickets_result:
                    analysis = ticket.get("analysis_results")
                    if not analysis:
                        continue

                    # Extract feedback from analysis_results JSON
                    feedback_history = analysis.get("feedback_history", [])
                    for fb in feedback_history:
                        fb_date_str = fb.get("created_at")
                        if fb_date_str:
                            try:
                                fb_date = datetime.fromisoformat(fb_date_str.replace("Z", "+00:00"))
                                if fb_date >= cutoff_date:
                                    feedback_list.append(fb)
                            except (ValueError, TypeError):
                                continue

                return feedback_list
            except Exception as e:
                logger.warning(f"SQLite feedback extraction failed: {e}")

        return []

    def _get_ticket_metadata(self, ticket_id: str) -> Optional[Dict[str, Any]]:
        """
        Get ticket metadata for pattern extraction.

        Args:
            ticket_id: Ticket case number

        Returns:
            Dict with ioc_type, threat_type, severity, source_domains
        """
        if not self.db_manager:
            return None

        try:
            # Get ticket from database
            if hasattr(self.db_manager, "get_ticket_by_case_number"):
                ticket = self.db_manager.get_ticket_by_case_number(ticket_id)

                if not ticket:
                    return None

                # Extract metadata
                analysis = ticket.get("analysis_results", {})

                return {
                    "ioc_type": analysis.get("primary_ioc_type"),
                    "threat_type": analysis.get("threat_type"),
                    "severity": ticket.get("severity"),
                    "source_domains": analysis.get("source_domains", []),
                }
        except Exception as e:
            logger.warning(f"Error getting ticket metadata for {ticket_id}: {e}")

        return None
