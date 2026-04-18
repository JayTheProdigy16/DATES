"""Tests for dashboard data transformation correctness."""
import json
import pytest


class TestVerdictExtraction:
    """C1: _verdict must be extracted from analysis_results."""

    def _extract_verdict(self, analysis_results_str):
        """Simulate the verdict extraction logic."""
        if not analysis_results_str:
            return ""
        try:
            analysis = json.loads(analysis_results_str) if isinstance(analysis_results_str, str) else analysis_results_str
        except (json.JSONDecodeError, TypeError):
            return ""
        if not isinstance(analysis, dict):
            return ""
        verdict_data = analysis.get("verdict", {})
        if isinstance(verdict_data, dict):
            return verdict_data.get("verdict", "").lower()
        elif isinstance(verdict_data, str):
            return verdict_data.lower()
        return ""

    def test_extracts_true_positive(self):
        ar = json.dumps({"verdict": {"verdict": "true_positive", "severity": "HIGH"}})
        assert self._extract_verdict(ar) == "true_positive"

    def test_extracts_false_positive(self):
        ar = json.dumps({"verdict": {"verdict": "false_positive"}})
        assert self._extract_verdict(ar) == "false_positive"

    def test_extracts_benign(self):
        ar = json.dumps({"verdict": {"verdict": "benign_activity"}})
        assert self._extract_verdict(ar) == "benign_activity"

    def test_handles_string_verdict(self):
        ar = json.dumps({"verdict": "true_positive"})
        assert self._extract_verdict(ar) == "true_positive"

    def test_handles_missing_verdict(self):
        ar = json.dumps({"iocs": []})
        assert self._extract_verdict(ar) == ""

    def test_handles_none_analysis(self):
        assert self._extract_verdict(None) == ""

    def test_handles_empty_string(self):
        assert self._extract_verdict("") == ""

    def test_handles_malformed_json(self):
        assert self._extract_verdict("{bad json") == ""


class TestConfidenceNormalization:
    """I2: Confidence scores must normalize consistently to 0-100."""

    def _normalize(self, value):
        if not isinstance(value, (int, float)):
            return 0
        if value < 0:
            return 0
        if value <= 1.0:
            return int(round(value * 100))
        return int(round(min(value, 100)))

    def test_percentage_stays(self):
        assert self._normalize(85) == 85

    def test_decimal_converts(self):
        assert self._normalize(0.85) == 85

    def test_zero(self):
        assert self._normalize(0) == 0

    def test_one_is_100(self):
        assert self._normalize(1.0) == 100

    def test_over_100_capped(self):
        assert self._normalize(150) == 100

    def test_none_returns_zero(self):
        assert self._normalize(None) == 0

    def test_string_returns_zero(self):
        assert self._normalize("85") == 0

    def test_negative_clamped_to_zero(self):
        assert self._normalize(-0.5) == 0

    def test_negative_int_clamped_to_zero(self):
        assert self._normalize(-10) == 0
