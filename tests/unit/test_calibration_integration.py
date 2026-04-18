"""
Tests for Confidence Calibrator integration into the production pipeline.

Validates:
- self.calibrator = None exists in __init__
- Calibrator initializes when module is available
- Calibrator is None when import fails
- Calibrator is reset in outer exception handler of _init_analytics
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
        analyst.calibrator = None
        return analyst


class TestCalibratorAttribute:
    """Verify self.calibrator = None is declared during __init__."""

    @patch("main_production_enhanced.DatabaseManager")
    @patch("main_production_enhanced.DatabaseTool")
    @patch("main_production_enhanced.WebSearchTool")
    @patch("main_production_enhanced.ResearchTriageAgent")
    @patch("main_production_enhanced.StateManager")
    @patch("main_production_enhanced.DecisionEngine")
    @patch("main_production_enhanced.load_dotenv")
    def test_calibrator_attribute_exists_in_init(self, *mocks):
        """calibrator should be set to None before _init_analytics runs."""
        from main_production_enhanced import ProductionSecurityAnalyst

        analyst = ProductionSecurityAnalyst()
        assert hasattr(analyst, "calibrator")


class TestCalibratorInitialization:
    """Tests for calibrator initialization inside _init_analytics."""

    def test_calibrator_initialized_when_module_available(self):
        """Calibrator should be created when the import succeeds."""
        analyst = _build_analyst()
        analyst.use_dynamo = False
        analyst.db_manager = MagicMock()
        analyst.metrics_collector = None
        analyst.cost_tracker = None
        analyst.fp_tracker = None
        analyst.calibrator = None

        mock_metrics = MagicMock()

        with patch("main_production_enhanced.MetricsCollector", return_value=mock_metrics):
            mock_calibrator_cls = MagicMock()
            mock_calibrator_instance = MagicMock()
            mock_calibrator_cls.return_value = mock_calibrator_instance

            with patch.dict("sys.modules", {
                "analytics.confidence_calibration": MagicMock(
                    ConfidenceCalibrator=mock_calibrator_cls,
                ),
            }):
                analyst._init_analytics()

        assert analyst.calibrator is mock_calibrator_instance

    def test_calibrator_none_when_import_fails(self):
        """Calibrator should remain None when the module cannot be imported."""
        analyst = _build_analyst()
        analyst.use_dynamo = False
        analyst.db_manager = MagicMock()
        analyst.metrics_collector = None
        analyst.cost_tracker = None
        analyst.fp_tracker = None
        analyst.calibrator = None

        mock_metrics = MagicMock()

        with patch("main_production_enhanced.MetricsCollector", return_value=mock_metrics):
            original_import = __builtins__.__import__ if hasattr(__builtins__, '__import__') else __import__

            def failing_import(name, *args, **kwargs):
                if name == "analytics.confidence_calibration":
                    raise ImportError("Module not found")
                return original_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=failing_import):
                analyst._init_analytics()

        assert analyst.calibrator is None

    def test_calibrator_reset_in_outer_exception_handler(self):
        """Calibrator should be reset to None when _init_analytics outer try fails."""
        analyst = _build_analyst()
        analyst.use_dynamo = False
        analyst.db_manager = MagicMock()
        analyst.metrics_collector = None
        analyst.cost_tracker = None
        analyst.fp_tracker = None
        analyst.calibrator = MagicMock()  # Set to non-None so we can verify reset

        # Make MetricsCollector raise to trigger outer exception handler
        with patch(
            "main_production_enhanced.MetricsCollector",
            side_effect=RuntimeError("Total failure"),
        ):
            analyst._init_analytics()

        assert analyst.metrics_collector is None
        assert analyst.cost_tracker is None
        assert analyst.fp_tracker is None
        assert analyst.calibrator is None
