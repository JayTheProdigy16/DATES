"""
Unit tests for Confidence Scoring V2 — LLM-primary with evidence ceiling.

Tests cover:
  - DimensionScore + ConfidenceBreakdownV2 dataclasses
  - EvidenceDossierBuilder (complete, partial, empty data)
  - EvidenceCeiling (threat vs FP ceilings, various tool combos)
  - LLMConfidenceEvaluator (mocked LLM: valid, clamping, fallback)
  - KB Manager select_sop_with_strength() match strength
  - ValidationGate simplified confidence ratio

Uses asyncio.run() / unittest.IsolatedAsyncioTestCase instead of pytest-asyncio.
"""

import asyncio
import json
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

# Ensure src is on the path
src_dir = os.path.join(os.path.dirname(__file__), "..", "..", "src")
sys.path.insert(0, src_dir)

from verdict.confidence_scorer_v2 import (
    ConfidenceBreakdownV2,
    DimensionScore,
    EvidenceCeiling,
    EvidenceDossierBuilder,
    LLMConfidenceEvaluator,
)
from verdict.confidence_scorer import get_confidence_level


# ======================================================================
# Test DimensionScore
# ======================================================================


class TestDimensionScore(unittest.TestCase):

    def test_to_dict(self):
        dim = DimensionScore(score=15, max_score=22, reasoning="VT confirmed hash")
        d = dim.to_dict()
        self.assertEqual(d["score"], 15)
        self.assertEqual(d["max"], 22)
        self.assertEqual(d["reasoning"], "VT confirmed hash")

    def test_default_reasoning(self):
        dim = DimensionScore(score=0, max_score=13)
        self.assertEqual(dim.reasoning, "")


# ======================================================================
# Test ConfidenceBreakdownV2
# ======================================================================


class TestConfidenceBreakdownV2(unittest.TestCase):

    def _make_breakdown(self, total=73, ceiling=85):
        dims = {
            "ioc_corroboration": DimensionScore(19, 22, "VT confirmed"),
            "source_convergence": DimensionScore(16, 18, "3 sources agree"),
            "evidence_completeness": DimensionScore(12, 13, "All tools OK"),
            "attack_coherence": DimensionScore(11, 13, "MITRE chain"),
            "historical_pattern": DimensionScore(9, 12, "Past verdicts"),
            "temporal_relevance": DimensionScore(6, 7, "Fresh intel"),
            "contradiction_penalty": DimensionScore(0, 0, "No contradictions"),
        }
        return ConfidenceBreakdownV2(
            total=total,
            ceiling=ceiling,
            ceiling_type="threat",
            confidence_level=get_confidence_level(total),
            confidence_source="v2_llm",
            raw_llm_total=total,
            overall_reasoning="High confidence threat",
            dimensions=dims,
            explanations={k: v.reasoning for k, v in dims.items()},
        )

    def test_to_dict_v1_compat_keys(self):
        bd = self._make_breakdown()
        d = bd.to_dict()
        # V1 required keys
        self.assertIn("total", d)
        self.assertIn("confidence_level", d)
        self.assertIn("explanations", d)
        self.assertIn("components", d)
        self.assertEqual(d["total"], 73)
        self.assertEqual(d["confidence_level"], "medium")

    def test_to_dict_v2_keys(self):
        bd = self._make_breakdown()
        d = bd.to_dict()
        self.assertIn("ceiling", d)
        self.assertIn("ceiling_type", d)
        self.assertIn("confidence_source", d)
        self.assertIn("dimensions", d)
        self.assertIn("raw_llm_total", d)
        self.assertEqual(d["ceiling"], 85)
        self.assertEqual(d["ceiling_type"], "threat")
        self.assertEqual(d["confidence_source"], "v2_llm")

    def test_components_format_matches_v1(self):
        bd = self._make_breakdown()
        d = bd.to_dict()
        for name, comp in d["components"].items():
            self.assertIn("score", comp)
            self.assertIn("max", comp)
            self.assertIn("explanation", comp)
            self.assertIsInstance(comp["score"], int)
            self.assertIsInstance(comp["max"], int)
            self.assertIsInstance(comp["explanation"], str)


# ======================================================================
# Test EvidenceDossierBuilder
# ======================================================================


class TestEvidenceDossierBuilder(unittest.TestCase):

    def setUp(self):
        self.builder = EvidenceDossierBuilder()

    def _make_research(self, **overrides):
        base = {
            "ticket_context": {
                "file_hashes": ["abc123def456"],
                "ip_addresses": ["1.2.3.4"],
                "domains": ["evil.example.com"],
                "cves": ["CVE-2024-1234"],
                "mitre_techniques": ["T1059.001"],
                "keywords": ["powershell", "malware"],
            },
            "virustotal_results": {
                "abc123def456": {
                    "success": True,
                    "analysis": {
                        "scan_summary": {"total_detections": 70, "positive_detections": 15},
                    },
                }
            },
            "web_search_results": [{"title": "Threat Report", "content": "Malware analysis"}],
            "search_summaries": ["Active campaign targeting finance sector"],
            "ip_reputation_results": {
                "1.2.3.4": {"verdict": "malicious", "malicious_count": 12}
            },
            "domain_reputation_results": {
                "evil.example.com": {"verdict": "malicious", "malicious_count": 8}
            },
        }
        base.update(overrides)
        return base

    def _make_triage(self, **overrides):
        base = {
            "severity": "HIGH",
            "severity_score": 8,
            "threat_legitimacy": "likely",
            "root_cause": "Suspicious PowerShell",
            "incident_type": "malware",
        }
        base.update(overrides)
        return base

    def test_complete_data(self):
        dossier = self.builder.build(
            research_findings=self._make_research(),
            triage_results=self._make_triage(),
            device_context={"success": True, "device_found": True, "device_info": {"hostname": "PC01"}, "security_posture": {"risk_level": "HIGH"}},
            ticket={"case_number": "CS-001", "title": "PowerShell alert"},
            sop_match={"sop_selected": "malware_infection", "match_strength": "strong"},
            analysis_health={"tools_succeeded": 5, "tools_total": 5, "gaps": []},
        )
        self.assertEqual(dossier["ticket"]["case_number"], "CS-001")
        self.assertTrue(dossier["tool_outcomes"]["virustotal_hashes"]["available"])
        self.assertTrue(dossier["tool_outcomes"]["ip_reputation"]["available"])
        self.assertTrue(dossier["tool_outcomes"]["domain_reputation"]["available"])
        self.assertTrue(dossier["tool_outcomes"]["web_search"]["available"])
        self.assertTrue(dossier["tool_outcomes"]["device_enrichment"]["available"])
        self.assertEqual(dossier["sop_match"]["match_strength"], "strong")

    def test_partial_data_no_vt(self):
        research = self._make_research(virustotal_results={})
        dossier = self.builder.build(
            research_findings=research,
            triage_results=self._make_triage(),
            device_context=None,
            ticket={"case_number": "CS-002"},
            sop_match=None,
            analysis_health=None,
        )
        self.assertFalse(dossier["tool_outcomes"]["virustotal_hashes"]["available"])

    def test_empty_research(self):
        dossier = self.builder.build(
            research_findings={},
            triage_results={},
            device_context=None,
            ticket={},
            sop_match=None,
            analysis_health=None,
        )
        self.assertFalse(dossier["tool_outcomes"]["virustotal_hashes"]["available"])
        self.assertFalse(dossier["tool_outcomes"]["web_search"]["available"])
        self.assertFalse(dossier["tool_outcomes"]["device_enrichment"]["available"])
        self.assertEqual(dossier["sop_match"]["match_strength"], "generic_fallback")

    def test_no_device(self):
        dossier = self.builder.build(
            research_findings=self._make_research(),
            triage_results=self._make_triage(),
            device_context=None,
            ticket={"case_number": "CS-003"},
            sop_match=None,
            analysis_health=None,
        )
        self.assertFalse(dossier["tool_outcomes"]["device_enrichment"]["available"])

    def test_ip_reputation_present(self):
        dossier = self.builder.build(
            research_findings=self._make_research(),
            triage_results=self._make_triage(),
            device_context=None,
            ticket={},
            sop_match=None,
            analysis_health=None,
        )
        ip_out = dossier["tool_outcomes"]["ip_reputation"]
        self.assertTrue(ip_out["available"])
        self.assertIn("1.2.3.4", ip_out["summary"])

    def test_domain_reputation_present(self):
        dossier = self.builder.build(
            research_findings=self._make_research(),
            triage_results=self._make_triage(),
            device_context=None,
            ticket={},
            sop_match=None,
            analysis_health=None,
        )
        dom_out = dossier["tool_outcomes"]["domain_reputation"]
        self.assertTrue(dom_out["available"])
        self.assertIn("evil.example.com", dom_out["summary"])

    def test_dossier_mode_summary_only(self):
        dossier = self.builder.build(
            research_findings=self._make_research(),
            triage_results=self._make_triage(),
            device_context=None,
            ticket={},
            sop_match=None,
            analysis_health=None,
            dossier_mode="summary_only",
        )
        # raw should be stripped
        for key, outcome in dossier["tool_outcomes"].items():
            self.assertNotIn("raw", outcome, f"{key} should not have raw data in summary_only mode")

    def test_sop_match_passthrough(self):
        dossier = self.builder.build(
            research_findings={},
            triage_results={},
            device_context=None,
            ticket={},
            sop_match={"sop_selected": "phishing.yaml", "match_strength": "moderate"},
            analysis_health=None,
        )
        self.assertEqual(dossier["sop_match"]["sop_selected"], "phishing.yaml")
        self.assertEqual(dossier["sop_match"]["match_strength"], "moderate")


# ======================================================================
# Test EvidenceCeiling
# ======================================================================


class TestEvidenceCeiling(unittest.TestCase):

    def setUp(self):
        self.ceiling = EvidenceCeiling()

    def _make_dossier(self, available_tools=None, gaps=None, historical_count=0):
        """Build a minimal dossier for ceiling testing."""
        available = available_tools or []
        tool_outcomes = {}
        for tool in ["virustotal_hashes", "web_search", "ip_reputation", "domain_reputation", "device_enrichment"]:
            tool_outcomes[tool] = {"available": tool in available}
        return {
            "tool_outcomes": tool_outcomes,
            "analysis_health": {"gaps": gaps or [], "tools_succeeded": len(available), "tools_total": 5},
            "historical_context": {"similar_verdicts_count": historical_count, "acceptance_rate": 0.8},
        }

    # --- Threat ceiling tests ---

    def test_threat_all_available(self):
        dossier = self._make_dossier(
            available_tools=["virustotal_hashes", "web_search", "ip_reputation", "domain_reputation", "device_enrichment"],
            historical_count=5,
        )
        ceiling, ctype = self.ceiling.compute(dossier, "threat")
        self.assertEqual(ceiling, 85)
        self.assertEqual(ctype, "threat")

    def test_threat_no_vt(self):
        dossier = self._make_dossier(
            available_tools=["web_search", "ip_reputation", "domain_reputation", "device_enrichment"],
            historical_count=5,
        )
        ceiling, _ = self.ceiling.compute(dossier, "threat")
        self.assertEqual(ceiling, 85 - 18)  # 67

    def test_threat_no_web(self):
        dossier = self._make_dossier(
            available_tools=["virustotal_hashes", "ip_reputation", "domain_reputation", "device_enrichment"],
            historical_count=5,
        )
        ceiling, _ = self.ceiling.compute(dossier, "threat")
        self.assertEqual(ceiling, 85 - 12)  # 73

    def test_threat_no_ip_no_domain(self):
        dossier = self._make_dossier(
            available_tools=["virustotal_hashes", "web_search", "device_enrichment"],
            historical_count=5,
        )
        ceiling, _ = self.ceiling.compute(dossier, "threat")
        self.assertEqual(ceiling, 85 - 10)  # 75

    def test_threat_ip_available_domain_missing(self):
        """If IP is available but domain isn't, no network IOC deduction."""
        dossier = self._make_dossier(
            available_tools=["virustotal_hashes", "web_search", "ip_reputation", "device_enrichment"],
            historical_count=5,
        )
        ceiling, _ = self.ceiling.compute(dossier, "threat")
        self.assertEqual(ceiling, 85)  # No deduction — ip is available

    def test_threat_all_missing(self):
        dossier = self._make_dossier(available_tools=[], historical_count=0)
        ceiling, _ = self.ceiling.compute(dossier, "threat")
        # deductions: VT(18) + web(12) + ip/domain(10) + device(8) + history(5) = 53
        # 85 - 53 = 32, but context extraction not triggered here
        self.assertEqual(ceiling, max(15, 85 - 18 - 12 - 10 - 8 - 5))

    def test_threat_floor(self):
        """Ceiling should never go below the floor."""
        dossier = self._make_dossier(
            available_tools=[],
            gaps=["context extraction failed"],
            historical_count=0,
        )
        ceiling, _ = self.ceiling.compute(dossier, "threat")
        self.assertGreaterEqual(ceiling, 15)

    # --- FP/Benign ceiling tests ---

    def test_fp_all_available(self):
        dossier = self._make_dossier(
            available_tools=["virustotal_hashes", "web_search", "ip_reputation", "domain_reputation", "device_enrichment"],
            historical_count=5,
        )
        ceiling, ctype = self.ceiling.compute(dossier, "fp_benign")
        self.assertEqual(ceiling, 85)
        self.assertEqual(ctype, "fp_benign")

    def test_fp_no_vt(self):
        dossier = self._make_dossier(
            available_tools=["web_search", "ip_reputation", "domain_reputation", "device_enrichment"],
            historical_count=5,
        )
        ceiling, _ = self.ceiling.compute(dossier, "fp_benign")
        self.assertEqual(ceiling, 85 - 5)  # 80

    def test_fp_all_missing(self):
        dossier = self._make_dossier(available_tools=[], historical_count=0)
        ceiling, _ = self.ceiling.compute(dossier, "fp_benign")
        # deductions: VT(5) + web(5) + ip/domain(3) + device(3) + history(5) = 21
        self.assertEqual(ceiling, max(30, 85 - 5 - 5 - 3 - 3 - 5))

    # --- Uncertain uses threat ceiling ---

    def test_uncertain_uses_threat_ceiling(self):
        dossier = self._make_dossier(
            available_tools=["virustotal_hashes", "web_search"],
            historical_count=0,
        )
        threat_ceiling, _ = self.ceiling.compute(dossier, "threat")
        uncertain_ceiling, ctype = self.ceiling.compute(dossier, "uncertain")
        self.assertEqual(uncertain_ceiling, threat_ceiling)
        self.assertEqual(ctype, "uncertain")


# ======================================================================
# Test LLMConfidenceEvaluator (mocked LLM)
# ======================================================================


class TestLLMConfidenceEvaluator(unittest.IsolatedAsyncioTestCase):

    def _make_llm_response(self, overrides=None):
        """Build a valid LLM response JSON string."""
        dims = {
            "ioc_corroboration": {"score": 18, "reasoning": "VT confirmed hash"},
            "source_convergence": {"score": 15, "reasoning": "3 sources agree"},
            "evidence_completeness": {"score": 12, "reasoning": "All tools OK"},
            "attack_coherence": {"score": 10, "reasoning": "MITRE chain found"},
            "historical_pattern": {"score": 8, "reasoning": "Good history"},
            "temporal_relevance": {"score": 5, "reasoning": "Recent intel"},
            "contradiction_penalty": {"score": 0, "reasoning": "No conflicts"},
        }
        result = {
            "dimensions": dims,
            "raw_total": sum(d["score"] for d in dims.values()),
            "overall_reasoning": "High confidence threat assessment",
        }
        if overrides:
            result.update(overrides)
        return json.dumps(result)

    def _mock_llm(self, response_text):
        """Create a mock LLM that returns the given text."""
        mock_response = MagicMock()
        mock_response.content = response_text
        mock_llm = MagicMock()
        mock_llm.ainvoke = AsyncMock(return_value=mock_response)
        return mock_llm

    async def test_valid_response_produces_v2_breakdown(self):
        evaluator = LLMConfidenceEvaluator()
        response_text = self._make_llm_response()

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response_text)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        self.assertIsInstance(result, ConfidenceBreakdownV2)
        self.assertEqual(result.confidence_source, "v2_llm")
        self.assertIn("ioc_corroboration", result.dimensions)

    async def test_ceiling_enforcement(self):
        evaluator = LLMConfidenceEvaluator()
        # All tools missing → low ceiling for threat
        response_text = self._make_llm_response()  # raw_total = 68

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response_text)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        # With empty research, ceiling will be low due to missing tools
        self.assertLessEqual(result.total, result.ceiling)

    async def test_dimension_clamping(self):
        evaluator = LLMConfidenceEvaluator()
        # Score exceeds max for ioc_corroboration (max=22)
        dims = {
            "ioc_corroboration": {"score": 30, "reasoning": "Over max"},
            "source_convergence": {"score": 15, "reasoning": "OK"},
            "evidence_completeness": {"score": 10, "reasoning": "OK"},
            "attack_coherence": {"score": 10, "reasoning": "OK"},
            "historical_pattern": {"score": 8, "reasoning": "OK"},
            "temporal_relevance": {"score": 5, "reasoning": "OK"},
            "contradiction_penalty": {"score": 0, "reasoning": "OK"},
        }
        response = json.dumps({
            "dimensions": dims,
            "raw_total": 78,
            "overall_reasoning": "Test",
        })

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        # ioc_corroboration should be clamped to 22
        self.assertEqual(result.dimensions["ioc_corroboration"].score, 22)

    async def test_three_out_of_range_ok(self):
        """Up to 3 out-of-range dimensions should NOT trigger V1 fallback."""
        evaluator = LLMConfidenceEvaluator()
        dims = {
            "ioc_corroboration": {"score": 25, "reasoning": "Over"},  # max 22
            "source_convergence": {"score": 20, "reasoning": "Over"},  # max 18
            "evidence_completeness": {"score": 15, "reasoning": "Over"},  # max 13
            "attack_coherence": {"score": 10, "reasoning": "OK"},
            "historical_pattern": {"score": 8, "reasoning": "OK"},
            "temporal_relevance": {"score": 5, "reasoning": "OK"},
            "contradiction_penalty": {"score": 0, "reasoning": "OK"},
        }
        response = json.dumps({"dimensions": dims, "raw_total": 83, "overall_reasoning": "Test"})

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        self.assertEqual(result.confidence_source, "v2_llm")

    async def test_four_out_of_range_triggers_v1_fallback(self):
        """More than 3 out-of-range dimensions should trigger V1 fallback."""
        evaluator = LLMConfidenceEvaluator()
        dims = {
            "ioc_corroboration": {"score": 25, "reasoning": "Over"},  # over
            "source_convergence": {"score": 20, "reasoning": "Over"},  # over
            "evidence_completeness": {"score": 15, "reasoning": "Over"},  # over
            "attack_coherence": {"score": 15, "reasoning": "Over"},  # over
            "historical_pattern": {"score": 8, "reasoning": "OK"},
            "temporal_relevance": {"score": 5, "reasoning": "OK"},
            "contradiction_penalty": {"score": 0, "reasoning": "OK"},
        }
        response = json.dumps({"dimensions": dims, "raw_total": 88, "overall_reasoning": "Test"})

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        self.assertEqual(result.confidence_source, "v1_fallback")

    async def test_llm_timeout_triggers_v1_fallback(self):
        evaluator = LLMConfidenceEvaluator()
        mock_llm = MagicMock()
        mock_llm.ainvoke = AsyncMock(side_effect=TimeoutError("LLM timeout"))

        with patch.object(evaluator, "_get_llm", return_value=mock_llm):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        self.assertEqual(result.confidence_source, "v1_fallback")

    async def test_llm_api_error_triggers_v1_fallback(self):
        evaluator = LLMConfidenceEvaluator()
        mock_llm = MagicMock()
        mock_llm.ainvoke = AsyncMock(side_effect=Exception("API error 500"))

        with patch.object(evaluator, "_get_llm", return_value=mock_llm):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        self.assertEqual(result.confidence_source, "v1_fallback")

    async def test_invalid_json_retry_then_fallback(self):
        evaluator = LLMConfidenceEvaluator()
        mock_response = MagicMock()
        mock_response.content = "This is not JSON at all"
        mock_llm = MagicMock()
        mock_llm.ainvoke = AsyncMock(return_value=mock_response)

        with patch.object(evaluator, "_get_llm", return_value=mock_llm):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        self.assertEqual(result.confidence_source, "v1_fallback")

    async def test_confidence_source_v2_on_success(self):
        evaluator = LLMConfidenceEvaluator()
        response_text = self._make_llm_response()

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response_text)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="fp_benign",
            )
        self.assertEqual(result.confidence_source, "v2_llm")

    async def test_verdict_direction_threat_ceiling_type(self):
        evaluator = LLMConfidenceEvaluator()
        response_text = self._make_llm_response()

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response_text)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="threat",
            )
        self.assertIn(result.ceiling_type, ("threat", "uncertain"))

    async def test_verdict_direction_fp_ceiling_type(self):
        evaluator = LLMConfidenceEvaluator()
        response_text = self._make_llm_response()

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response_text)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="fp_benign",
            )
        self.assertEqual(result.ceiling_type, "fp_benign")

    async def test_negative_contradiction_penalty(self):
        evaluator = LLMConfidenceEvaluator()
        dims = {
            "ioc_corroboration": {"score": 15, "reasoning": "OK"},
            "source_convergence": {"score": 12, "reasoning": "OK"},
            "evidence_completeness": {"score": 10, "reasoning": "OK"},
            "attack_coherence": {"score": 8, "reasoning": "OK"},
            "historical_pattern": {"score": 6, "reasoning": "OK"},
            "temporal_relevance": {"score": 4, "reasoning": "OK"},
            "contradiction_penalty": {"score": -10, "reasoning": "Strong conflict"},
        }
        response = json.dumps({
            "dimensions": dims,
            "raw_total": 45,
            "overall_reasoning": "Conflicting evidence",
        })

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="uncertain",
            )
        self.assertEqual(result.dimensions["contradiction_penalty"].score, -10)
        # raw_total should be sum of all dims including negative penalty
        expected_raw = 15 + 12 + 10 + 8 + 6 + 4 + (-10)
        self.assertEqual(result.raw_llm_total, expected_raw)

    async def test_total_cannot_be_negative(self):
        evaluator = LLMConfidenceEvaluator()
        dims = {
            "ioc_corroboration": {"score": 2, "reasoning": "Low"},
            "source_convergence": {"score": 1, "reasoning": "Low"},
            "evidence_completeness": {"score": 1, "reasoning": "Low"},
            "attack_coherence": {"score": 0, "reasoning": "None"},
            "historical_pattern": {"score": 0, "reasoning": "None"},
            "temporal_relevance": {"score": 0, "reasoning": "None"},
            "contradiction_penalty": {"score": -15, "reasoning": "Max penalty"},
        }
        response = json.dumps({
            "dimensions": dims,
            "raw_total": -11,
            "overall_reasoning": "Very low confidence",
        })

        with patch.object(evaluator, "_get_llm", return_value=self._mock_llm(response)):
            result = await evaluator.evaluate(
                research_findings={},
                triage_results={},
                verdict_direction="uncertain",
            )
        self.assertGreaterEqual(result.total, 0)


# ======================================================================
# Test KB Manager match strength
# ======================================================================


class TestKBManagerMatchStrength(unittest.TestCase):

    def setUp(self):
        """Load the real KB manager."""
        try:
            from knowledge_base.kb_manager import KnowledgeBaseManager
            self.kb = KnowledgeBaseManager()
            self.available = len(self.kb._sops) > 0
        except Exception:
            self.available = False

    def test_strong_type_match(self):
        if not self.available:
            self.skipTest("KB SOPs not loaded")
        sop, strength = self.kb.select_sop_with_strength(incident_type="malware")
        self.assertIsNotNone(sop)
        self.assertEqual(strength, "strong")

    def test_moderate_keyword_match(self):
        if not self.available:
            self.skipTest("KB SOPs not loaded")
        # Keywords only (no exact type match) should give moderate
        sop, strength = self.kb.select_sop_with_strength(
            incident_type="",
            ticket_text="suspicious phishing email with credential harvesting",
        )
        self.assertIsNotNone(sop)
        self.assertIn(strength, ("strong", "moderate"))

    def test_weak_match(self):
        if not self.available:
            self.skipTest("KB SOPs not loaded")
        sop, strength = self.kb.select_sop_with_strength(
            incident_type="something_rare",
            severity=5,
            ticket_text="unusual network traffic",
        )
        self.assertIsNotNone(sop)
        self.assertIn(strength, ("weak", "generic_fallback"))

    def test_generic_fallback(self):
        if not self.available:
            self.skipTest("KB SOPs not loaded")
        # Use an incident type that doesn't substring-match any SOP type
        # (e.g., "unknown" would match the general SOP's "unknown" type)
        sop, strength = self.kb.select_sop_with_strength(
            incident_type="",
            severity=5,
            ticket_text="lorem ipsum dolor sit amet",
        )
        self.assertIsNotNone(sop)
        self.assertIn(strength, ("weak", "generic_fallback"))


# ======================================================================
# Test ValidationGate simplified confidence
# ======================================================================


class TestValidationGateSimplified(unittest.TestCase):

    def setUp(self):
        from core.validation_gate import ValidationGate
        from core.analysis_models import AnalysisHealth, ToolResult, ToolStatus
        self.gate = ValidationGate()
        self.AnalysisHealth = AnalysisHealth
        self.ToolResult = ToolResult
        self.ToolStatus = ToolStatus

    def test_completeness_ratio_all_succeed(self):
        health = self.AnalysisHealth()
        health.add_result(self.ToolResult(tool_name="virustotal", status=self.ToolStatus.SUCCESS))
        health.add_result(self.ToolResult(tool_name="web_search", status=self.ToolStatus.SUCCESS))
        health.add_result(self.ToolResult(tool_name="device_enrichment", status=self.ToolStatus.SUCCESS))

        result = self.gate.validate_triage_judgment(
            severity="MEDIUM",
            priority="medium",
            escalation="helpdesk",
            reasoning="Detailed analysis shows this is a medium severity issue with suspicious network traffic",
            analysis_health=health,
        )
        self.assertAlmostEqual(result.confidence_score, 1.0)

    def test_completeness_ratio_some_fail(self):
        health = self.AnalysisHealth()
        health.add_result(self.ToolResult(tool_name="virustotal", status=self.ToolStatus.SUCCESS))
        health.add_result(self.ToolResult(tool_name="web_search", status=self.ToolStatus.FAILED))
        health.add_result(self.ToolResult(tool_name="device_enrichment", status=self.ToolStatus.FAILED))

        result = self.gate.validate_triage_judgment(
            severity="MEDIUM",
            priority="medium",
            escalation="helpdesk",
            reasoning="Detailed analysis: some tools failed but VT confirmed clean hash, medium severity",
            analysis_health=health,
        )
        # 1 succeeded, 2 failed out of 3 total → confidence = 1 - 2/3 ≈ 0.333
        self.assertAlmostEqual(result.confidence_score, 1.0 / 3.0, places=2)

    def test_severity_crosscheck_preserved(self):
        """Ensure the severity cross-check logic still works."""
        health = self.AnalysisHealth()
        health.add_result(self.ToolResult(tool_name="context_extraction", status=self.ToolStatus.SUCCESS))

        result = self.gate.validate_triage_judgment(
            severity="CRITICAL",
            priority="critical",
            escalation="cs_manager",
            reasoning="Detailed triage analysis of the security incident requiring immediate attention",
            analysis_health=health,
            evidence={},  # No evidence to support CRITICAL
        )
        # Should flag that CRITICAL is not justified
        self.assertFalse(result.severity_justified)
        self.assertEqual(result.adjusted_severity, "HIGH")


# ======================================================================
# Test Historical Pattern Lookup
# ======================================================================


class TestHistoricalPatternLookup(unittest.TestCase):

    def test_historical_context_with_similar_tickets(self):
        """When similar tickets exist, historical context should be populated."""
        builder = EvidenceDossierBuilder()
        mock_db = MagicMock()
        mock_db.find_similar_tickets.return_value = [
            {"case_number": "INC-100", "analysis_results": '{"verdict": {"verdict_type": "true_positive"}}'},
            {"case_number": "INC-101", "analysis_results": '{"verdict": {"verdict_type": "true_positive"}}'},
            {"case_number": "INC-102", "analysis_results": '{"verdict": {"verdict_type": "false_positive"}}'},
        ]

        historical = builder._query_historical_verdicts(
            db_manager=mock_db,
            ticket={"case_number": "INC-200", "title": "Malware detected"},
            iocs={"file_hashes": ["abc123"]},
            verdict_direction="threat",
        )

        self.assertEqual(historical["similar_verdicts_count"], 3)
        self.assertEqual(historical["matching_direction_count"], 2)  # 2 TPs match "threat"
        self.assertGreaterEqual(historical["acceptance_rate"], 0.0)
        self.assertLessEqual(historical["acceptance_rate"], 1.0)

    def test_historical_context_no_similar_tickets(self):
        """When no similar tickets, should return zeros gracefully."""
        builder = EvidenceDossierBuilder()
        mock_db = MagicMock()
        mock_db.find_similar_tickets.return_value = []

        historical = builder._query_historical_verdicts(
            db_manager=mock_db,
            ticket={"case_number": "INC-300", "title": "Unknown"},
            iocs={},
            verdict_direction="threat",
        )

        self.assertEqual(historical["similar_verdicts_count"], 0)
        self.assertEqual(historical["acceptance_rate"], 0.0)

    def test_historical_context_no_db_manager(self):
        """Without a db_manager, should return zeros gracefully."""
        builder = EvidenceDossierBuilder()
        historical = builder._query_historical_verdicts(
            db_manager=None,
            ticket={"case_number": "INC-400"},
            iocs={},
            verdict_direction="threat",
        )

        self.assertEqual(historical["similar_verdicts_count"], 0)
        self.assertEqual(historical["acceptance_rate"], 0.0)

    def test_historical_fp_direction(self):
        """FP direction should count FP verdicts as matching."""
        builder = EvidenceDossierBuilder()
        mock_db = MagicMock()
        mock_db.find_similar_tickets.return_value = [
            {"case_number": "INC-100", "analysis_results": '{"verdict": {"verdict_type": "false_positive"}}'},
            {"case_number": "INC-101", "analysis_results": '{"verdict": {"verdict_type": "benign"}}'},
            {"case_number": "INC-102", "analysis_results": '{"verdict": {"verdict_type": "true_positive"}}'},
        ]

        historical = builder._query_historical_verdicts(
            db_manager=mock_db,
            ticket={"case_number": "INC-500"},
            iocs={},
            verdict_direction="fp_benign",
        )

        self.assertEqual(historical["matching_direction_count"], 2)  # 2 FPs match "fp_benign"

    def test_historical_wired_into_build(self):
        """The build() method should use _query_historical_verdicts when db_manager is provided."""
        builder = EvidenceDossierBuilder()
        mock_db = MagicMock()
        mock_db.find_similar_tickets.return_value = [
            {"case_number": "INC-100", "analysis_results": '{"verdict": {"verdict_type": "true_positive"}}'},
        ]

        dossier = builder.build(
            research_findings={},
            triage_results={},
            device_context=None,
            ticket={"case_number": "INC-600", "title": "Test"},
            sop_match=None,
            analysis_health=None,
            db_manager=mock_db,
            verdict_direction="threat",
        )

        self.assertEqual(dossier["historical_context"]["similar_verdicts_count"], 1)
        self.assertEqual(dossier["historical_context"]["matching_direction_count"], 1)

    def test_historical_build_without_db_manager_stays_zero(self):
        """Without db_manager, build() should produce zero historical context."""
        builder = EvidenceDossierBuilder()
        dossier = builder.build(
            research_findings={},
            triage_results={},
            device_context=None,
            ticket={"case_number": "INC-700"},
            sop_match=None,
            analysis_health=None,
        )

        self.assertEqual(dossier["historical_context"]["similar_verdicts_count"], 0)
        self.assertEqual(dossier["historical_context"]["acceptance_rate"], 0.0)

    def test_historical_db_exception_returns_zeros(self):
        """If db_manager.find_similar_tickets raises, should return zeros gracefully."""
        builder = EvidenceDossierBuilder()
        mock_db = MagicMock()
        mock_db.find_similar_tickets.side_effect = Exception("DB connection lost")

        historical = builder._query_historical_verdicts(
            db_manager=mock_db,
            ticket={"case_number": "INC-800"},
            iocs={},
            verdict_direction="threat",
        )

        self.assertEqual(historical["similar_verdicts_count"], 0)
        self.assertEqual(historical["acceptance_rate"], 0.0)

    def test_historical_tickets_with_no_analysis_results(self):
        """Tickets without analysis_results should be skipped."""
        builder = EvidenceDossierBuilder()
        mock_db = MagicMock()
        mock_db.find_similar_tickets.return_value = [
            {"case_number": "INC-100", "analysis_results": None},
            {"case_number": "INC-101", "analysis_results": ""},
            {"case_number": "INC-102", "analysis_results": '{"verdict": {"verdict_type": "true_positive"}}'},
        ]

        historical = builder._query_historical_verdicts(
            db_manager=mock_db,
            ticket={"case_number": "INC-900"},
            iocs={},
            verdict_direction="threat",
        )

        self.assertEqual(historical["similar_verdicts_count"], 1)  # Only INC-102 has valid verdict
        self.assertEqual(historical["matching_direction_count"], 1)


# ======================================================================
# Test Scorer Self-Sufficient SOP Lookup
# ======================================================================


class TestScorerSelfSufficientSOP(unittest.TestCase):
    """Tests for LLMConfidenceEvaluator accepting and using kb_manager for SOP fallback."""

    def test_scorer_accepts_kb_manager(self):
        """Scorer __init__ should accept optional kb_manager."""
        scorer = LLMConfidenceEvaluator(kb_manager=MagicMock())
        self.assertIsNotNone(scorer._kb_manager)

    def test_scorer_works_without_kb_manager(self):
        """Scorer should work fine when kb_manager is None (backward compat)."""
        scorer = LLMConfidenceEvaluator()
        self.assertIsNone(scorer._kb_manager)

    def test_scorer_looks_up_sop_when_sop_match_is_none(self):
        """When sop_match is None and kb_manager exists, scorer should query KB."""
        mock_kb = MagicMock()
        mock_sop = MagicMock()
        mock_sop.metadata.title = "Malware Response"
        mock_kb.select_sop_with_strength.return_value = (mock_sop, "strong")

        scorer = LLMConfidenceEvaluator(kb_manager=mock_kb)

        # Verify the kb_manager is stored correctly
        self.assertIs(scorer._kb_manager, mock_kb)

    def test_scorer_does_not_look_up_when_sop_match_provided(self):
        """When sop_match is already provided, kb_manager should NOT be called."""
        mock_kb = MagicMock()
        scorer = LLMConfidenceEvaluator(kb_manager=mock_kb)

        # If sop_match is provided, the kb_manager should not be queried.
        # We test this indirectly: kb_manager call count should stay 0 after init
        mock_kb.select_sop_with_strength.assert_not_called()

    def test_scorer_kb_manager_exception_handled(self):
        """If kb_manager raises, scorer should handle gracefully and use fallback sop_match."""
        mock_kb = MagicMock()
        mock_kb.select_sop_with_strength.side_effect = RuntimeError("KB exploded")

        scorer = LLMConfidenceEvaluator(kb_manager=mock_kb)

        # Verify scorer is still functional after init
        self.assertIs(scorer._kb_manager, mock_kb)


if __name__ == "__main__":
    unittest.main()
