"""
Execution Gate - Confidence threshold gate between "recommend" and "execute."

Evaluates resolved actions against per-action confidence thresholds to decide
whether each action should be recommended, auto-executed, or blocked. Currently
operates in RECOMMEND_ONLY mode -- all actions produce recommendations with
annotations showing whether they WOULD pass the auto-execution threshold.
"""

import logging
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict, List, Optional

from verdict.action_resolver import ResolvedAction

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Risk level ordering for summary reporting
# ---------------------------------------------------------------------------

RISK_ORDER = {
    "high": 0,
    "medium": 1,
    "low": 2,
}


class ExecutionMode(Enum):
    RECOMMEND_ONLY = "recommend_only"
    SUPERVISED = "supervised"
    AUTONOMOUS = "autonomous"


@dataclass
class GatedAction:
    """An action that has passed through the execution gate."""

    resolved_action: ResolvedAction
    gate_decision: str
    confidence: int
    threshold: int
    meets_threshold: bool
    execution_mode: ExecutionMode
    explanation: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        result = asdict(self)
        result["execution_mode"] = self.execution_mode.value
        return result


class ExecutionGate:
    """
    Gates actions based on confidence thresholds.

    Currently RECOMMEND_ONLY -- shows what would be auto-executed and at what
    threshold. When SUPERVISED or AUTONOMOUS modes are enabled in the future,
    the gate will control actual execution flow.
    """

    DEFAULT_THRESHOLDS: Dict[str, int] = {
        "isolate_endpoint": 95,
        "block_hash": 90,
        "quarantine_email": 85,
        "block_sender": 85,
        "disable_account": 95,
        "force_password_reset": 90,
        "block_ip": 90,
        "block_domain": 90,
        "increase_monitoring": 80,
        "deploy_patch": 85,
        "escalate": 0,
    }

    def __init__(
        self,
        mode: ExecutionMode = ExecutionMode.RECOMMEND_ONLY,
        thresholds: Optional[Dict[str, int]] = None,
    ):
        self.mode = mode
        self.thresholds = thresholds or self.DEFAULT_THRESHOLDS.copy()

    def evaluate(
        self,
        resolved_actions: List[ResolvedAction],
        verdict_confidence: int,
    ) -> List[GatedAction]:
        """
        Evaluate each action against confidence thresholds.

        In RECOMMEND_ONLY mode all actions get a "recommend" gate decision,
        but meets_threshold shows whether auto-execution WOULD be allowed.

        In SUPERVISED mode actions that meet threshold get "ready_for_auto"
        but still require human approval before execution.

        In AUTONOMOUS mode actions that meet threshold get "ready_for_auto"
        and could proceed without human approval. Actions below threshold
        are "blocked" from auto-execution.
        """
        gated: List[GatedAction] = []

        for action in resolved_actions:
            threshold = self._get_threshold(action.action_type)
            meets = verdict_confidence >= threshold

            gate_decision = self._decide(meets)
            explanation = self._build_explanation(
                action, verdict_confidence, threshold, meets
            )

            gated_action = GatedAction(
                resolved_action=action,
                gate_decision=gate_decision,
                confidence=verdict_confidence,
                threshold=threshold,
                meets_threshold=meets,
                execution_mode=self.mode,
                explanation=explanation,
            )
            gated.append(gated_action)

            logger.debug(
                "Gate decision: action=%s type=%s confidence=%d threshold=%d "
                "meets=%s decision=%s",
                action.action_id,
                action.action_type,
                verdict_confidence,
                threshold,
                meets,
                gate_decision,
            )

        return gated

    def get_auto_execution_summary(
        self, gated_actions: List[GatedAction]
    ) -> Dict[str, Any]:
        """
        Summary for UI display.

        Returns a dictionary with:
        - actions_ready: count of actions that meet their threshold
        - actions_blocked: count of actions that do not meet threshold
        - highest_risk_ready: the riskiest action that could auto-execute, or None
        - mode: current execution mode string
        """
        ready = [a for a in gated_actions if a.meets_threshold]
        blocked = [a for a in gated_actions if not a.meets_threshold]

        highest_risk_ready = None
        if ready:
            ready_sorted = sorted(
                ready,
                key=lambda a: RISK_ORDER.get(a.resolved_action.risk_level, 99),
            )
            top = ready_sorted[0]
            highest_risk_ready = {
                "action_id": top.resolved_action.action_id,
                "action_type": top.resolved_action.action_type,
                "risk_level": top.resolved_action.risk_level,
                "tool": top.resolved_action.tool,
                "confidence": top.confidence,
                "threshold": top.threshold,
            }

        return {
            "actions_ready": len(ready),
            "actions_blocked": len(blocked),
            "highest_risk_ready": highest_risk_ready,
            "mode": self.mode.value,
        }

    def _get_threshold(self, action_type: str) -> int:
        """
        Look up the confidence threshold for an action type.

        Falls back to 95 (conservative) for unknown action types.
        """
        default_threshold = 95
        threshold = self.thresholds.get(action_type, default_threshold)

        if action_type not in self.thresholds:
            logger.warning(
                "No threshold configured for action type '%s', "
                "using conservative default of %d",
                action_type,
                default_threshold,
            )

        return threshold

    def _decide(self, meets_threshold: bool) -> str:
        """
        Determine the gate decision based on mode and threshold result.

        RECOMMEND_ONLY: always "recommend"
        SUPERVISED:     "ready_for_auto" if meets, "blocked" if not
        AUTONOMOUS:     "ready_for_auto" if meets, "blocked" if not
        """
        if self.mode == ExecutionMode.RECOMMEND_ONLY:
            return "recommend"

        if meets_threshold:
            return "ready_for_auto"

        return "blocked"

    def _build_explanation(
        self,
        action: ResolvedAction,
        confidence: int,
        threshold: int,
        meets: bool,
    ) -> str:
        """Build a human-readable explanation of the gate decision."""
        if self.mode == ExecutionMode.RECOMMEND_ONLY:
            if meets:
                return (
                    f"Recommended. Confidence {confidence} meets the "
                    f"{threshold} threshold for '{action.action_type}'. "
                    f"Would auto-execute in autonomous mode."
                )
            gap = threshold - confidence
            return (
                f"Recommended. Confidence {confidence} is {gap} points "
                f"below the {threshold} threshold for '{action.action_type}'. "
                f"Would NOT auto-execute in autonomous mode."
            )

        if self.mode == ExecutionMode.SUPERVISED:
            if meets:
                return (
                    f"Ready for supervised execution. Confidence {confidence} "
                    f"meets the {threshold} threshold. Awaiting human approval."
                )
            gap = threshold - confidence
            return (
                f"Blocked. Confidence {confidence} is {gap} points below "
                f"the {threshold} threshold for '{action.action_type}'. "
                f"Requires manual execution."
            )

        # AUTONOMOUS
        if meets:
            return (
                f"Ready for auto-execution. Confidence {confidence} meets "
                f"the {threshold} threshold for '{action.action_type}'."
            )
        gap = threshold - confidence
        return (
            f"Blocked from auto-execution. Confidence {confidence} is "
            f"{gap} points below the {threshold} threshold for "
            f"'{action.action_type}'. Escalating for manual handling."
        )
