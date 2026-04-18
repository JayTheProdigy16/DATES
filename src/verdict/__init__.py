"""
EVAA Verdict System - LLM-driven triage with evidence-based confidence.

Core modules:
- verdict_engine: Structured verdict production (TRUE_POSITIVE/FALSE_POSITIVE/BENIGN/NEEDS_INVESTIGATION)
- confidence_scorer: Evidence-based confidence scoring (not LLM self-assessment)
- investigation_logger: Full audit trail of every investigation step
- fp_detector: Three-layer false positive detection
- action_resolver: Maps actions to concrete tool operations
- execution_gate: Confidence threshold gating for future auto-remediation
"""

from verdict.verdict_engine import VerdictEngine, TicketVerdict, VerdictType, ConfidenceBreakdown
from verdict.confidence_scorer import ConfidenceScorer
from verdict.confidence_scorer_v2 import (
    LLMConfidenceEvaluator, ConfidenceBreakdownV2,
    EvidenceDossierBuilder, EvidenceCeiling, DimensionScore,
)
from verdict.investigation_logger import InvestigationLogger, InvestigationStep
from verdict.fp_detector import FalsePositiveDetector, FPAssessment
from verdict.action_resolver import ActionResolver, ResolvedAction
from verdict.execution_gate import ExecutionGate, GatedAction, ExecutionMode

__all__ = [
    "VerdictEngine", "TicketVerdict", "VerdictType", "ConfidenceBreakdown",
    "ConfidenceScorer",
    "LLMConfidenceEvaluator", "ConfidenceBreakdownV2",
    "EvidenceDossierBuilder", "EvidenceCeiling", "DimensionScore",
    "InvestigationLogger", "InvestigationStep",
    "FalsePositiveDetector", "FPAssessment",
    "ActionResolver", "ResolvedAction",
    "ExecutionGate", "GatedAction", "ExecutionMode",
]
