"""
Analysis health tracking models for EVAA MDR System.

Provides structured types for tracking tool outcomes, analysis health,
and validation results across the ticket processing pipeline.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class ToolStatus(str, Enum):
    """Outcome status for a tool invocation."""
    SUCCESS = "success"
    FAILED = "failed"
    PARTIAL = "partial"
    SKIPPED = "skipped"


class HealthStatus(str, Enum):
    """Overall health status of an analysis run."""
    COMPLETE = "complete"       # All tools succeeded
    PARTIAL = "partial"         # Some tools failed but analysis continued
    FAILED = "failed"           # Critical failure — analysis could not complete


@dataclass
class ToolResult:
    """Outcome of a single tool invocation during analysis.

    Every tool call (web search, VirusTotal, Endpoint Central, LLM extraction)
    produces a ToolResult instead of silently returning empty dicts on failure.
    """
    tool_name: str
    status: ToolStatus
    data: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    duration_ms: int = 0
    retries: int = 0
    gap_description: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "status": self.status.value,
            "error": self.error,
            "duration_ms": self.duration_ms,
            "retries": self.retries,
            "gap_description": self.gap_description,
            "has_data": bool(self.data),
        }

    @property
    def succeeded(self) -> bool:
        return self.status in (ToolStatus.SUCCESS, ToolStatus.PARTIAL)

    @property
    def failed(self) -> bool:
        return self.status == ToolStatus.FAILED


@dataclass
class AnalysisHealth:
    """Accumulated health report for a ticket analysis run.

    Built incrementally as each tool is invoked during research and triage.
    Stored alongside analysis_results in the database.
    """
    tool_results: List[ToolResult] = field(default_factory=list)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    def add_result(self, result: ToolResult) -> None:
        self.tool_results.append(result)

    @property
    def overall_status(self) -> HealthStatus:
        if not self.tool_results:
            return HealthStatus.FAILED

        statuses = [r.status for r in self.tool_results]

        # If any critical tool failed with no data, check severity
        failed_critical = [
            r for r in self.tool_results
            if r.status == ToolStatus.FAILED
            and r.tool_name in ("context_extraction", "llm_triage")
        ]
        if failed_critical:
            return HealthStatus.FAILED

        if all(s in (ToolStatus.SUCCESS, ToolStatus.SKIPPED) for s in statuses):
            return HealthStatus.COMPLETE

        if any(s == ToolStatus.FAILED for s in statuses):
            return HealthStatus.PARTIAL

        return HealthStatus.COMPLETE

    @property
    def gaps(self) -> List[str]:
        return [
            r.gap_description
            for r in self.tool_results
            if r.gap_description
        ]

    @property
    def confidence_impact(self) -> str:
        gaps = self.gaps
        if not gaps:
            return "Full analysis completed — no gaps."
        return "Analysis gaps: " + "; ".join(gaps)

    @property
    def tools_succeeded(self) -> int:
        return sum(1 for r in self.tool_results if r.succeeded)

    @property
    def tools_total(self) -> int:
        return sum(1 for r in self.tool_results if r.status != ToolStatus.SKIPPED)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "overall_status": self.overall_status.value,
            "tools_succeeded": self.tools_succeeded,
            "tools_total": self.tools_total,
            "tool_results": [r.to_dict() for r in self.tool_results],
            "gaps": self.gaps,
            "confidence_impact": self.confidence_impact,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> AnalysisHealth:
        health = cls()
        for tr in data.get("tool_results", []):
            health.add_result(ToolResult(
                tool_name=tr["tool_name"],
                status=ToolStatus(tr["status"]),
                error=tr.get("error"),
                duration_ms=tr.get("duration_ms", 0),
                retries=tr.get("retries", 0),
                gap_description=tr.get("gap_description"),
            ))
        if data.get("started_at"):
            health.started_at = datetime.fromisoformat(data["started_at"])
        if data.get("completed_at"):
            health.completed_at = datetime.fromisoformat(data["completed_at"])
        return health


@dataclass
class ValidationResult:
    """Output of the ValidationGate — flags concerns about analysis quality."""
    valid: bool
    severity_justified: bool = True
    issues: List[str] = field(default_factory=list)
    adjusted_severity: Optional[str] = None
    confidence_score: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "severity_justified": self.severity_justified,
            "issues": self.issues,
            "adjusted_severity": self.adjusted_severity,
            "confidence_score": round(self.confidence_score, 2),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ValidationResult:
        return cls(
            valid=data.get("valid", True),
            severity_justified=data.get("severity_justified", True),
            issues=data.get("issues", []),
            adjusted_severity=data.get("adjusted_severity"),
            confidence_score=data.get("confidence_score", 1.0),
        )


@dataclass
class PhaseResult:
    """Result of a processing phase, carrying quality info for downstream phases."""
    phase_name: str
    success: bool
    quality_score: float  # 0-100
    validation: Optional[ValidationResult] = None
    gaps: List[str] = field(default_factory=list)
    duration_ms: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase_name": self.phase_name,
            "success": self.success,
            "quality_score": self.quality_score,
            "validation": self.validation.to_dict() if self.validation else None,
            "gaps": self.gaps,
            "duration_ms": self.duration_ms,
        }
