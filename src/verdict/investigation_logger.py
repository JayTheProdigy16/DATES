"""
Investigation audit trail for EVAA.

Logs every step EVAA takes during ticket analysis so the UI can display
a full, expandable investigation timeline.
"""

import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Generator, List

logger = logging.getLogger(__name__)


@dataclass
class InvestigationStep:
    """A single step in the investigation timeline."""

    timestamp: str
    phase: str
    action: str
    summary: str
    detail: Dict[str, Any]
    duration_ms: int
    findings: List[str]
    status: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "timestamp": self.timestamp,
            "phase": self.phase,
            "action": self.action,
            "summary": self.summary,
            "detail": self.detail,
            "duration_ms": self.duration_ms,
            "findings": list(self.findings),
            "status": self.status,
        }


class StepContext:
    """Context object yielded by InvestigationLogger.step()."""

    def __init__(self, phase: str, action: str):
        self.phase = phase
        self.action = action
        self.summary = ""
        self.detail: Dict[str, Any] = {}
        self.findings: List[str] = []
        self.status = "success"

    def set_summary(self, summary: str) -> None:
        """Set the human-readable one-line summary."""
        self.summary = summary

    def set_detail(self, detail: Dict[str, Any]) -> None:
        """Set the full raw data (expandable in UI)."""
        self.detail = detail

    def add_finding(self, finding: str) -> None:
        """Record a single discovery made during this step."""
        self.findings.append(finding)

    def mark_failed(self, reason: str) -> None:
        """Mark this step as failed with a reason."""
        self.status = "failed"
        self.add_finding(f"Failed: {reason}")

    def mark_skipped(self, reason: str) -> None:
        """Mark this step as skipped with a reason."""
        self.status = "skipped"
        self.add_finding(f"Skipped: {reason}")


class InvestigationLogger:
    """
    Logs investigation steps for a single ticket analysis.

    Usage:
        logger = InvestigationLogger(ticket_id="CASE-001")

        with logger.step("context_extraction", "Analyzing ticket for IOCs") as step:
            # do work...
            step.add_finding("Extracted 2 file hashes and 1 IP address")
            step.set_detail({"iocs": extracted_iocs})

        timeline = logger.get_timeline()
    """

    def __init__(self, ticket_id: str):
        self.ticket_id = ticket_id
        self.steps: List[InvestigationStep] = []
        self._start_time = datetime.now(timezone.utc)

    @contextmanager
    def step(self, phase: str, action: str) -> Generator[StepContext, None, None]:
        """
        Context manager for logging an investigation step.

        Automatically tracks timing and handles errors. If an exception
        occurs inside the block, the step is marked as failed and the
        exception is re-raised.
        """
        ctx = StepContext(phase, action)
        start_ns = time.monotonic_ns()
        timestamp = datetime.now(timezone.utc).isoformat()

        try:
            yield ctx
        except Exception as exc:
            ctx.status = "failed"
            ctx.add_finding(f"Error: {exc}")
            raise
        finally:
            duration_ms = (time.monotonic_ns() - start_ns) // 1_000_000
            summary = ctx.summary if ctx.summary else action

            step_record = InvestigationStep(
                timestamp=timestamp,
                phase=phase,
                action=action,
                summary=summary,
                detail=ctx.detail,
                duration_ms=duration_ms,
                findings=ctx.findings,
                status=ctx.status,
            )
            self.steps.append(step_record)
            logger.debug(
                "Investigation step: ticket=%s phase=%s status=%s duration=%dms",
                self.ticket_id,
                phase,
                ctx.status,
                duration_ms,
            )

    def add_step(
        self,
        phase: str,
        action: str,
        summary: str,
        detail: Dict[str, Any] = None,
        findings: List[str] = None,
        duration_ms: int = 0,
        status: str = "success",
    ) -> InvestigationStep:
        """Manually add a completed step (for cases where the context manager is not convenient)."""
        step_record = InvestigationStep(
            timestamp=datetime.now(timezone.utc).isoformat(),
            phase=phase,
            action=action,
            summary=summary,
            detail=detail if detail is not None else {},
            duration_ms=duration_ms,
            findings=findings if findings is not None else [],
            status=status,
        )
        self.steps.append(step_record)
        logger.debug(
            "Investigation step (manual): ticket=%s phase=%s status=%s",
            self.ticket_id,
            phase,
            status,
        )
        return step_record

    def get_timeline(self) -> List[Dict[str, Any]]:
        """Return all steps as serializable dicts, ordered by timestamp."""
        return [step.to_dict() for step in self.steps]

    def get_summary(self) -> Dict[str, Any]:
        """
        Return a summary of the investigation.

        Includes total_steps, total_duration_ms, phases_completed,
        total_findings, and any_failures.
        """
        total_duration_ms = sum(step.duration_ms for step in self.steps)
        phases_completed = list(dict.fromkeys(step.phase for step in self.steps))
        total_findings = sum(len(step.findings) for step in self.steps)
        any_failures = any(step.status == "failed" for step in self.steps)

        return {
            "ticket_id": self.ticket_id,
            "total_steps": len(self.steps),
            "total_duration_ms": total_duration_ms,
            "phases_completed": phases_completed,
            "total_findings": total_findings,
            "any_failures": any_failures,
        }
