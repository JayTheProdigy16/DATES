"""
Tests for False Positive Tracker integration into the production pipeline.

Validates:
- FP tracker initializes in _init_analytics() when module is available
- FP tracker is None when module import fails
- _check_fp_patterns() returns None when no tracker
- _check_fp_patterns() returns None when no matching rules
- _check_fp_patterns() returns warning when severity matches FP pattern
- _check_fp_patterns() returns warning when threat_type matches FP pattern
- _check_fp_patterns() handles exceptions gracefully
- self.fp_tracker = None exists in __init__
"""

import os
import sys

import pytest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))


def _build_analyst():
    """Build a ProductionSecurityAnalyst with heavy mocking to avoid real init."""
    with patch("main_production_enhanced.DatabaseManager"), \
         patch("main_production_enhanced.DatabaseTool"), \
         patch("main_production_enhanced.WebSearchTool"), \
         patch("main_production_enhanced.ResearchTriageAgent"), \
         patch("main_production_enhanced.StateManager"), \
         patch("main_production_enhanced.DecisionEngine"), \
         patch("main_production_enhanced.load_dotenv"):

        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = ProductionSecurityAnalyst.__new__(ProductionSecurityAnalyst)
        # Manually set the minimal attributes the methods under test need
        analyst.fp_tracker = None
        return analyst


class TestFPTrackerAttribute:
    """Verify self.fp_tracker = None is declared during __init__."""

    @patch("main_production_enhanced.DatabaseManager")
    @patch("main_production_enhanced.DatabaseTool")
    @patch("main_production_enhanced.WebSearchTool")
    @patch("main_production_enhanced.ResearchTriageAgent")
    @patch("main_production_enhanced.StateManager")
    @patch("main_production_enhanced.DecisionEngine")
    @patch("main_production_enhanced.load_dotenv")
    def test_fp_tracker_attribute_exists_in_init(self, *mocks):
        """fp_tracker should be set to None before _init_analytics runs."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = ProductionSecurityAnalyst()
        # After __init__ completes, fp_tracker must exist as an attribute
        assert hasattr(analyst, "fp_tracker")


class TestFPTrackerInitialization:
    """Tests for FP tracker initialization inside _init_analytics."""

    def test_fp_tracker_initialized_when_module_available(self):
        """FP tracker should be created when the import succeeds."""
        analyst = _build_analyst()
        analyst.use_dynamo = False
        analyst.db_manager = MagicMock()
        analyst.metrics_collector = None
        analyst.cost_tracker = None
        analyst.fp_tracker = None

        mock_metrics = MagicMock()

        with patch("main_production_enhanced.MetricsCollector", return_value=mock_metrics):
            # Patch FalsePositiveTracker at the import target inside _init_analytics
            mock_fp_cls = MagicMock()
            mock_fp_instance = MagicMock()
            mock_fp_cls.return_value = mock_fp_instance

            with patch.dict("sys.modules", {
                "analytics.false_positive_tracker": MagicMock(
                    FalsePositiveTracker=mock_fp_cls,
                ),
            }):
                analyst._init_analytics()

        assert analyst.fp_tracker is mock_fp_instance

    def test_fp_tracker_none_when_import_fails(self):
        """FP tracker should remain None when the module cannot be imported."""
        analyst = _build_analyst()
        analyst.use_dynamo = False
        analyst.db_manager = MagicMock()
        analyst.metrics_collector = None
        analyst.cost_tracker = None
        analyst.fp_tracker = None

        mock_metrics = MagicMock()

        with patch("main_production_enhanced.MetricsCollector", return_value=mock_metrics):
            # Make the import inside _init_analytics raise ImportError
            original_import = __builtins__.__import__ if hasattr(__builtins__, '__import__') else __import__

            def failing_import(name, *args, **kwargs):
                if name == "analytics.false_positive_tracker":
                    raise ImportError("Module not found")
                return original_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=failing_import):
                analyst._init_analytics()

        assert analyst.fp_tracker is None


class TestCheckFPPatterns:
    """Tests for the _check_fp_patterns helper method."""

    def test_returns_none_when_no_tracker(self):
        """Should return None immediately when fp_tracker is not available."""
        analyst = _build_analyst()
        analyst.fp_tracker = None

        result = analyst._check_fp_patterns(
            {"case_number": "CS-1", "title": "Test"},
            {"severity": "medium", "threat_type": "malware"},
        )
        assert result is None

    def test_returns_none_when_no_rules(self):
        """Should return None when tracker has no auto-flagging rules."""
        analyst = _build_analyst()
        mock_tracker = MagicMock()
        mock_tracker.track_rejection_patterns.return_value = {}
        mock_tracker.get_auto_flagging_rules.return_value = []
        analyst.fp_tracker = mock_tracker

        result = analyst._check_fp_patterns(
            {"case_number": "CS-2"},
            {"severity": "high", "threat_type": "phishing"},
        )
        assert result is None
        mock_tracker.track_rejection_patterns.assert_called_once()
        mock_tracker.get_auto_flagging_rules.assert_called_once_with(
            threshold=0.80, min_occurrences=5,
        )

    def test_returns_warning_on_severity_match(self):
        """Should return a warning when ticket severity matches an FP rule."""
        analyst = _build_analyst()
        mock_tracker = MagicMock()
        mock_tracker.track_rejection_patterns.return_value = {}
        mock_tracker.get_auto_flagging_rules.return_value = [
            {
                "pattern_type": "severity",
                "pattern_value": "low",
                "rejection_rate": 92.0,
                "occurrences": 12,
            },
        ]
        analyst.fp_tracker = mock_tracker

        result = analyst._check_fp_patterns(
            {"case_number": "CS-3"},
            {"severity": "low", "threat_type": "unknown"},
        )

        assert result is not None
        assert result["fp_warning"] is True
        assert result["highest_rejection_rate"] == 92.0
        assert len(result["matched_patterns"]) == 1
        assert "advisory" in result

    def test_returns_warning_on_threat_type_match(self):
        """Should return a warning when ticket threat_type matches an FP rule."""
        analyst = _build_analyst()
        mock_tracker = MagicMock()
        mock_tracker.track_rejection_patterns.return_value = {}
        mock_tracker.get_auto_flagging_rules.return_value = [
            {
                "pattern_type": "threat_type",
                "pattern_value": "adware",
                "rejection_rate": 85.0,
                "occurrences": 7,
            },
        ]
        analyst.fp_tracker = mock_tracker

        result = analyst._check_fp_patterns(
            {"case_number": "CS-4"},
            {"severity": "medium", "threat_type": "adware"},
        )

        assert result is not None
        assert result["fp_warning"] is True
        assert result["highest_rejection_rate"] == 85.0
        assert len(result["matched_patterns"]) == 1

    def test_returns_none_when_no_attributes_match(self):
        """Should return None when rules exist but no ticket attributes match."""
        analyst = _build_analyst()
        mock_tracker = MagicMock()
        mock_tracker.track_rejection_patterns.return_value = {}
        mock_tracker.get_auto_flagging_rules.return_value = [
            {
                "pattern_type": "severity",
                "pattern_value": "low",
                "rejection_rate": 95.0,
                "occurrences": 20,
            },
        ]
        analyst.fp_tracker = mock_tracker

        result = analyst._check_fp_patterns(
            {"case_number": "CS-5"},
            {"severity": "critical", "threat_type": "ransomware"},
        )

        assert result is None

    def test_returns_highest_rejection_rate_across_multiple_matches(self):
        """When multiple rules match, highest_rejection_rate should be the max."""
        analyst = _build_analyst()
        mock_tracker = MagicMock()
        mock_tracker.track_rejection_patterns.return_value = {}
        mock_tracker.get_auto_flagging_rules.return_value = [
            {
                "pattern_type": "severity",
                "pattern_value": "low",
                "rejection_rate": 82.0,
                "occurrences": 6,
            },
            {
                "pattern_type": "threat_type",
                "pattern_value": "adware",
                "rejection_rate": 95.0,
                "occurrences": 15,
            },
        ]
        analyst.fp_tracker = mock_tracker

        result = analyst._check_fp_patterns(
            {"case_number": "CS-6"},
            {"severity": "low", "threat_type": "adware"},
        )

        assert result is not None
        assert result["highest_rejection_rate"] == 95.0
        assert len(result["matched_patterns"]) == 2

    def test_handles_tracker_exception_gracefully(self):
        """Should return None and log a warning when tracker raises."""
        analyst = _build_analyst()
        mock_tracker = MagicMock()
        mock_tracker.track_rejection_patterns.side_effect = RuntimeError("DB down")
        analyst.fp_tracker = mock_tracker

        result = analyst._check_fp_patterns(
            {"case_number": "CS-7"},
            {"severity": "high"},
        )

        assert result is None

    def test_case_insensitive_matching(self):
        """Matching should be case-insensitive for both severity and threat_type."""
        analyst = _build_analyst()
        mock_tracker = MagicMock()
        mock_tracker.track_rejection_patterns.return_value = {}
        mock_tracker.get_auto_flagging_rules.return_value = [
            {
                "pattern_type": "severity",
                "pattern_value": "LOW",
                "rejection_rate": 88.0,
                "occurrences": 10,
            },
            {
                "pattern_type": "threat_type",
                "pattern_value": "Phishing",
                "rejection_rate": 90.0,
                "occurrences": 8,
            },
        ]
        analyst.fp_tracker = mock_tracker

        result = analyst._check_fp_patterns(
            {"case_number": "CS-8"},
            {"severity": "low", "threat_type": "phishing"},
        )

        assert result is not None
        assert len(result["matched_patterns"]) == 2
