import logging
import threading
from enum import Enum
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


class StateTransitionError(Exception):
    """Raised when a state transition fails."""
    pass


class AgentState(Enum):
    """Agent states for finite state management"""
    IDLE = "idle"
    PROCESSING = "processing"
    WAITING_FOR_INPUT = "waiting_for_input"
    GENERATING_RESPONSE = "generating_response"
    ERROR = "error"
    COMPLETED = "completed"

@dataclass
class StateContext:
    """Context data for agent state management"""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = field(default_factory=dict)
    session_id: Optional[str] = None
    user_id: Optional[str] = None
    conversation_id: Optional[str] = None
    task_data: Dict[str, Any] = field(default_factory=dict)

class StateManager:
    """Basic finite state manager for the agent with thread safety"""

    def __init__(self, initial_state: AgentState = AgentState.IDLE):
        self._lock = threading.Lock()
        self.current_state = initial_state
        self.state_history: List[tuple] = []
        self.context = StateContext()
        self.state_transitions: Dict[AgentState, List[AgentState]] = {
            AgentState.IDLE: [AgentState.PROCESSING, AgentState.WAITING_FOR_INPUT],
            AgentState.PROCESSING: [AgentState.GENERATING_RESPONSE, AgentState.ERROR, AgentState.COMPLETED],
            AgentState.WAITING_FOR_INPUT: [AgentState.PROCESSING, AgentState.ERROR],
            AgentState.GENERATING_RESPONSE: [AgentState.COMPLETED, AgentState.ERROR],
            AgentState.ERROR: [AgentState.IDLE, AgentState.PROCESSING],
            AgentState.COMPLETED: [AgentState.IDLE, AgentState.WAITING_FOR_INPUT]
        }

    def transition_to(self, new_state: AgentState, context_data: Optional[Dict[str, Any]] = None) -> bool:
        """Transition to a new state if the transition is valid (thread-safe)"""
        with self._lock:
            if new_state in self.state_transitions.get(self.current_state, []):
                # Record state transition
                self.state_history.append((self.current_state, new_state, datetime.now(timezone.utc)))

                # Update context if provided
                if context_data:
                    self.context.metadata.update(context_data)

                old_state = self.current_state
                # Update current state
                self.current_state = new_state
                logger.debug(f"State transition: {old_state.value} -> {new_state.value}")
                return True

            # Log failed transition
            logger.warning(
                f"Invalid state transition attempted: {self.current_state.value} -> {new_state.value}. "
                f"Valid transitions: {[s.value for s in self.state_transitions.get(self.current_state, [])]}"
            )
            return False

    def transition_to_strict(self, new_state: AgentState, context_data: Optional[Dict[str, Any]] = None) -> None:
        """Transition to a new state, raising exception on failure (thread-safe)"""
        if not self.transition_to(new_state, context_data):
            raise StateTransitionError(
                f"Cannot transition from {self.current_state.value} to {new_state.value}"
            )

    def force_transition(self, new_state: AgentState, context_data: Optional[Dict[str, Any]] = None) -> None:
        """Force transition to a state regardless of validity (for error recovery)"""
        with self._lock:
            old_state = self.current_state
            self.state_history.append((old_state, new_state, datetime.now(timezone.utc)))
            if context_data:
                self.context.metadata.update(context_data)
            self.current_state = new_state
            logger.warning(f"Forced state transition: {old_state.value} -> {new_state.value}")
    
    def get_current_state(self) -> AgentState:
        """Get the current state (thread-safe)"""
        with self._lock:
            return self.current_state

    def get_state_history(self) -> List[tuple]:
        """Get the state transition history (thread-safe)"""
        with self._lock:
            return self.state_history.copy()

    def is_valid_transition(self, target_state: AgentState) -> bool:
        """Check if a transition to the target state is valid (thread-safe)"""
        with self._lock:
            return target_state in self.state_transitions.get(self.current_state, [])

    def get_available_transitions(self) -> List[AgentState]:
        """Get all available transitions from the current state (thread-safe)"""
        with self._lock:
            return self.state_transitions.get(self.current_state, [])

    def update_context(self, **kwargs) -> None:
        """Update the context with new data (thread-safe)"""
        with self._lock:
            for key, value in kwargs.items():
                if hasattr(self.context, key):
                    setattr(self.context, key, value)
                else:
                    self.context.metadata[key] = value

    def get_context(self) -> StateContext:
        """Get the current context (thread-safe)"""
        with self._lock:
            return self.context

    def reset(self) -> None:
        """Reset the state manager to initial state (thread-safe)"""
        with self._lock:
            self.current_state = AgentState.IDLE
            self.state_history = []
            self.context = StateContext()

    def reset_to_idle(self) -> None:
        """Reset state machine to IDLE from any state (thread-safe).

        Use this before starting new operations to ensure the state machine
        is in a valid starting state. Unlike force_transition, this method
        is specifically designed for resetting between operations and records
        the transition in history.
        """
        with self._lock:
            old_state = self.current_state
            if old_state != AgentState.IDLE:
                self.state_history.append((old_state, AgentState.IDLE, datetime.now(timezone.utc)))
                self.current_state = AgentState.IDLE
                logger.debug(f"State reset to IDLE from {old_state.value}")