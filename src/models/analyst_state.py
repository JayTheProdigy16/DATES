"""
State models for security analyst operations.
Provides structured state management with clean separation of concerns.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from enum import Enum

from core.state_manager import AgentState
from core.constants import AnalystTier


@dataclass
class WorkflowContext:
    """Core workflow identification and tracking"""
    workflow_id: str
    session_id: str
    user_id: str = "security_analyst"
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class TicketContext:
    """Ticket information and history"""
    current_ticket: Optional[Dict[str, Any]] = None
    ticket_history: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class AnalysisResults:
    """Research and analysis findings"""
    threat_intelligence: Dict[str, Any] = field(default_factory=dict)
    ioc_analysis: Dict[str, Any] = field(default_factory=dict)
    triage_results: Dict[str, Any] = field(default_factory=dict)
    risk_assessment: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ContextManagement:
    """Context window optimization tracking"""
    context_window_usage: int = 0
    max_context_window: int = 8000
    compressed_context: List[str] = field(default_factory=list)


@dataclass
class DecisionTracking:
    """Decision making and escalation tracking"""
    escalation_decision: Optional[AnalystTier] = None
    recommended_actions: List[str] = field(default_factory=list)
    confidence_score: float = 0.0
    decision_reasoning: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PhaseTracking:
    """Phase execution timing and results"""
    phase_start_time: Optional[datetime] = None
    phase_end_time: Optional[datetime] = None
    phase_results: Dict[str, Any] = field(default_factory=dict)
    analysis_start_time: Optional[datetime] = None
    analysis_end_time: Optional[datetime] = None


@dataclass
class ErrorTracking:
    """Error details and recovery information"""
    error_details: Dict[str, Any] = field(default_factory=dict)
    has_errors: bool = False
    error_count: int = 0


@dataclass
class SecurityAnalystState:
    """
    Enhanced state for security analyst operations.
    Aggregates all state components with clean separation of concerns.
    """
    # Core state
    current_state: AgentState

    # Composed state components
    workflow: WorkflowContext
    ticket_context: TicketContext = field(default_factory=TicketContext)
    analysis: AnalysisResults = field(default_factory=AnalysisResults)
    context_mgmt: ContextManagement = field(default_factory=ContextManagement)
    decisions: DecisionTracking = field(default_factory=DecisionTracking)
    phase_tracking: PhaseTracking = field(default_factory=PhaseTracking)
    errors: ErrorTracking = field(default_factory=ErrorTracking)

    def to_dict(self) -> Dict[str, Any]:
        """Convert state to dictionary for serialization"""
        return {
            "current_state": self.current_state.value,
            "workflow": asdict(self.workflow),
            "ticket_context": asdict(self.ticket_context),
            "analysis": asdict(self.analysis),
            "context_management": asdict(self.context_mgmt),
            "decisions": {
                **asdict(self.decisions),
                "escalation_decision": (
                    self.decisions.escalation_decision.value
                    if self.decisions.escalation_decision
                    else None
                )
            },
            "phase_tracking": asdict(self.phase_tracking),
            "errors": asdict(self.errors),
        }

    def update_timestamp(self):
        """Update the workflow updated_at timestamp"""
        self.workflow.updated_at = datetime.now(timezone.utc)

    def record_error(self, error: Exception, context: Optional[Dict[str, Any]] = None):
        """Record an error with context"""
        self.errors.has_errors = True
        self.errors.error_count += 1
        self.errors.error_details = {
            "error_type": type(error).__name__,
            "error_message": str(error),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "context": context or {},
        }
        self.current_state = AgentState.ERROR

    def get_analysis_duration(self) -> float:
        """Calculate total analysis duration in seconds"""
        if self.phase_tracking.analysis_end_time and self.phase_tracking.analysis_start_time:
            return (
                self.phase_tracking.analysis_end_time -
                self.phase_tracking.analysis_start_time
            ).total_seconds()
        return 0.0

    def get_phase_duration(self) -> float:
        """Calculate current phase duration in seconds"""
        if self.phase_tracking.phase_start_time:
            end_time = self.phase_tracking.phase_end_time or datetime.now(timezone.utc)
            return (end_time - self.phase_tracking.phase_start_time).total_seconds()
        return 0.0


@dataclass
class AnalysisProgress:
    """Progress tracking for real-time updates"""
    phase: str
    status: str
    progress_percentage: int
    message: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase": self.phase,
            "status": self.status,
            "progress": self.progress_percentage,
            "message": self.message,
            "timestamp": self.timestamp.isoformat(),
        }
